import asyncio
from uuid import uuid4

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from redis.asyncio import Redis

from app.core.config import settings
from app.main import app
from app.rate_limit import check_limit, client_ip


@pytest.mark.asyncio
async def test_redis_sliding_window_is_atomic_for_concurrent_requests():
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    key = f"test:auth-rate:{uuid4()}"
    try:
        results = await asyncio.gather(*(check_limit(redis, key, 4) for _ in range(20)))
        assert sum(result is None for result in results) == 4
        assert all(result is None or result >= 1 for result in results)
    finally:
        await redis.delete(key)
        await redis.aclose()


@pytest.mark.asyncio
async def test_redis_limit_expires_and_resets(monkeypatch):
    monkeypatch.setattr(settings, "auth_rate_limit_window_seconds", 1)
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    key = f"test:auth-rate:{uuid4()}"
    try:
        assert await check_limit(redis, key, 1) is None
        assert await check_limit(redis, key, 1) is not None
        await asyncio.sleep(1.1)
        assert await check_limit(redis, key, 1) is None
    finally:
        await redis.delete(key)
        await redis.aclose()


def make_request(client_host: str, headers: list[tuple[bytes, bytes]]) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/login",
            "headers": headers,
            "client": (client_host, 1234),
            "server": ("test", 80),
            "scheme": "http",
            "query_string": b"",
        }
    )


def test_forwarded_ip_is_ignored_without_trusted_proxy(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", "")
    request = make_request("203.0.113.10", [(b"x-forwarded-for", b"198.51.100.20")])
    assert client_ip(request) == "203.0.113.10"


def test_forwarded_ip_is_used_only_behind_configured_proxy(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", "10.0.0.0/8")
    request = make_request(
        "10.0.0.5",
        [(b"x-forwarded-for", b"198.51.100.20, 10.0.0.4")],
    )
    assert client_ip(request) == "198.51.100.20"


def test_auth_ip_limit_returns_429_and_retry_after(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 1)
    monkeypatch.setattr(settings, "auth_login_email_limit", 100)
    with TestClient(app, client=("198.51.100.41", 1000)) as client:
        first = client.post(
            "/api/v1/auth/login",
            json={"email": "first@example.com", "password": "wrong-password"},
        )
        second = client.post(
            "/api/v1/auth/login",
            json={"email": "second@example.com", "password": "wrong-password"},
        )
    assert first.status_code == 401
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1


def test_email_limit_returns_429(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 100)
    monkeypatch.setattr(settings, "auth_login_email_limit", 1)
    with TestClient(app, client=("198.51.100.42", 1000)) as client:
        first = client.post(
            "/api/v1/auth/login",
            json={"email": "same@example.com", "password": "wrong-password"},
        )
        second = client.post(
            "/api/v1/auth/login",
            json={"email": "SAME@example.com", "password": "wrong-password"},
        )
    assert first.status_code == 401
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1


def test_registration_ip_limit_returns_429(monkeypatch):
    monkeypatch.setattr(settings, "auth_register_ip_limit", 1)
    monkeypatch.setattr(settings, "auth_register_email_limit", 100)
    with TestClient(app, client=("198.51.100.43", 1000)) as client:
        first = client.post(
            "/api/v1/auth/register",
            json={"email": "one@example.com", "password": "secure-password-123"},
        )
        second = client.post(
            "/api/v1/auth/register",
            json={"email": "two@example.com", "password": "secure-password-123"},
        )
    assert first.status_code == 201
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1


def test_registration_email_limit_returns_429(monkeypatch):
    monkeypatch.setattr(settings, "auth_register_ip_limit", 100)
    monkeypatch.setattr(settings, "auth_register_email_limit", 1)
    email = f"register-limit-{uuid4()}@example.com"
    with TestClient(app, client=("198.51.100.46", 1000)) as client:
        first = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "secure-password-123"},
        )
        second = client.post(
            "/api/v1/auth/register",
            json={"email": email.upper(), "password": "secure-password-123"},
        )
    assert first.status_code == 201
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1


def test_malformed_auth_body_still_consumes_ip_limit(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 1)
    with TestClient(app, client=("198.51.100.44", 1000)) as client:
        malformed = client.post("/api/v1/auth/login", json={"password": "x"})
        blocked = client.post(
            "/api/v1/auth/login",
            json={"email": "next@example.com", "password": "x"},
        )
    assert malformed.status_code == 422
    assert blocked.status_code == 429


def test_redis_failure_fails_closed():
    class BrokenRedis:
        async def eval(self, *args, **kwargs):
            raise ConnectionError("redis unavailable")

        async def aclose(self):
            return None

    with TestClient(app, client=("198.51.100.45", 1000)) as client:
        app.state.redis = BrokenRedis()
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "blocked@example.com", "password": "wrong-password"},
        )
    assert response.status_code == 503
