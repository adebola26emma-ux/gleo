import asyncio
from uuid import uuid4

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from redis.asyncio import Redis

from app.core.config import settings
from app.main import app
from app.rate_limit import (
    _digest,
    account_abuse_delay,
    check_limit,
    client_ip,
    rate_limit_key,
    reserve_login_pair,
    reset_account_abuse,
)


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


def unique_ipv6_address() -> str:
    value = uuid4().hex
    return f"fd00:{value[:4]}:{value[4:8]}:{value[8:12]}::{value[12:16]}"


def make_request(client_host: str, headers: list[tuple[bytes, bytes]]) -> Request:
    return Request(
        {
            "type": "http",
            "app": app,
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


def test_ipv6_addresses_in_same_64_share_rate_limit_identity():
    first = client_ip(make_request("2001:db8:abcd:12::1", []))
    second = client_ip(make_request("2001:db8:abcd:12::beef", []))
    outside = client_ip(make_request("2001:db8:abcd:13::1", []))
    assert first == "2001:db8:abcd:12::/64"
    assert second == first
    assert rate_limit_key("login", "ip", first) == rate_limit_key("login", "ip", second)
    assert outside == "2001:db8:abcd:13::/64"
    assert rate_limit_key("login", "ip", outside) != rate_limit_key("login", "ip", first)


def test_ipv4_addresses_keep_individual_identity():
    assert client_ip(make_request("198.51.100.10", [])) == "198.51.100.10"
    assert client_ip(make_request("198.51.100.11", [])) == "198.51.100.11"


def test_forwarded_ipv6_addresses_are_aggregated_after_trusted_proxy_resolution(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", "10.0.0.0/8")
    request = make_request(
        "10.0.0.5",
        [(b"x-forwarded-for", b"2001:db8:abcd:12::1, 10.0.0.4")],
    )
    assert client_ip(request) == "2001:db8:abcd:12::/64"


@pytest.mark.asyncio
async def test_redis_pair_failure_reservations_are_atomic(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_pair_limit", 4)
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    request = make_request("198.51.100.90", [])
    request.app.state.redis = redis
    email = f"atomic-pair-{uuid4()}@example.com"
    try:
        results = await asyncio.gather(
            *(reserve_login_pair(request, email) for _ in range(20)),
            return_exceptions=True,
        )
        allowed = [result for result in results if isinstance(result, tuple)]
        blocked = [result for result in results if isinstance(result, Exception)]
        assert len(allowed) == 4
        assert len(blocked) == 16
        assert all(getattr(result, "status_code", None) == 429 for result in blocked)
        await redis.delete(allowed[0][0])
    finally:
        await redis.aclose()


@pytest.mark.asyncio
async def test_account_abuse_delay_escalates_and_success_can_reset_it(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_account_delay_threshold", 2)
    monkeypatch.setattr(settings, "auth_login_account_delay_base_ms", 5)
    monkeypatch.setattr(settings, "auth_login_account_delay_max_ms", 20)
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    request = make_request("198.51.100.91", [])
    request.app.state.redis = redis
    email = f"account-delay-{uuid4()}@example.com"
    try:
        delays = [await account_abuse_delay(request, email) for _ in range(5)]
        assert delays == [0, 0, 5, 10, 20]
        await reset_account_abuse(request, email)
        assert await account_abuse_delay(request, email) == 0
    finally:
        await redis.delete(rate_limit_key("login", "account_pressure", email))
        await redis.aclose()


def test_auth_ip_limit_returns_429_and_retry_after(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 1)
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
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
    monkeypatch.setattr(settings, "auth_login_pair_limit", 1)
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        email = f"same-{uuid4()}@example.com"
        first = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "wrong-password"},
        )
        second = client.post(
            "/api/v1/auth/login",
            json={"email": email.upper(), "password": "wrong-password"},
        )
    assert first.status_code == 401
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1


def test_registration_ip_limit_returns_429(monkeypatch):
    monkeypatch.setattr(settings, "auth_register_ip_limit", 1)
    monkeypatch.setattr(settings, "auth_register_email_limit", 100)
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        first = client.post(
            "/api/v1/auth/register",
            json={"email": f"one-{uuid4()}@example.com", "password": "secure-password-123"},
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
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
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
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        malformed = client.post("/api/v1/auth/login", json={"password": "x"})
        blocked = client.post(
            "/api/v1/auth/login",
            json={"email": "next@example.com", "password": "x"},
        )
    assert malformed.status_code == 422
    assert blocked.status_code == 429


def test_identity_digest_uses_the_configured_hmac_secret():
    import hashlib

    identity = "victim@example.com"
    assert _digest(identity) != hashlib.sha256(identity.encode("utf-8")).hexdigest()
    key = rate_limit_key("login", "email", identity)
    assert key.startswith("gleo:auth-rate:login:email:")


def test_auth_rate_limit_response_has_cors_and_exposes_retry_after(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 1)
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        client.post(
            "/api/v1/auth/login",
            headers={"Origin": "http://localhost:5173"},
            json={"email": "cors-one@example.com", "password": "wrong-password"},
        )
        limited = client.post(
            "/api/v1/auth/login",
            headers={"Origin": "http://localhost:5173"},
            json={"email": "cors-two@example.com", "password": "wrong-password"},
        )
    assert limited.status_code == 429
    assert limited.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "retry-after" in limited.headers["access-control-expose-headers"].lower()
    assert int(limited.headers["retry-after"]) >= 1


def test_rate_limit_response_does_not_reflect_untrusted_origin(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 1)
    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        client.post(
            "/api/v1/auth/login",
            headers={"Origin": "https://attacker.example"},
            json={"email": "cors-bad-one@example.com", "password": "wrong-password"},
        )
        limited = client.post(
            "/api/v1/auth/login",
            headers={"Origin": "https://attacker.example"},
            json={"email": "cors-bad-two@example.com", "password": "wrong-password"},
        )
    assert limited.status_code == 429
    assert "access-control-allow-origin" not in limited.headers


def test_redis_failure_response_has_cors_for_allowed_origin():
    class BrokenRedis:
        async def eval(self, *args, **kwargs):
            raise ConnectionError("redis unavailable")

        async def aclose(self):
            return None

    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        app.state.redis = BrokenRedis()
        response = client.post(
            "/api/v1/auth/login",
            headers={"Origin": "http://localhost:5173"},
            json={"email": "cors-503@example.com", "password": "wrong-password"},
        )
        rejected_origin = client.post(
            "/api/v1/auth/login",
            headers={"Origin": "https://attacker.example"},
            json={"email": "cors-503-invalid-origin@example.com", "password": "wrong-password"},
        )
    assert response.status_code == 503
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "access-control-allow-credentials" in response.headers
    assert rejected_origin.status_code == 503
    assert "access-control-allow-origin" not in rejected_origin.headers


def test_redis_failure_fails_closed():
    class BrokenRedis:
        async def eval(self, *args, **kwargs):
            raise ConnectionError("redis unavailable")

        async def aclose(self):
            return None

    with TestClient(app, client=(unique_ipv6_address(), 1000)) as client:
        app.state.redis = BrokenRedis()
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "blocked@example.com", "password": "wrong-password"},
        )
    assert response.status_code == 503


def test_ipv4_mapped_ipv6_addresses_keep_distinct_ipv4_identities():
    first = client_ip(make_request("::ffff:192.0.2.10", []))
    same = client_ip(make_request("::ffff:192.0.2.10", []))
    second = client_ip(make_request("::ffff:198.51.100.20", []))

    assert first == "192.0.2.10"
    assert same == first
    assert second == "198.51.100.20"
    assert second != first
    assert rate_limit_key("login", "ip", first) != rate_limit_key("login", "ip", second)


def test_trusted_proxy_mapped_ipv4_clients_keep_individual_rate_limit_buckets(monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", "10.0.0.0/8")
    monkeypatch.setattr(settings, "auth_login_ip_limit", 3)
    monkeypatch.setattr(settings, "auth_login_pair_limit", 100)

    mapped_clients = [f"::ffff:192.0.2.{host}" for host in range(1, 7)]
    responses = []
    for mapped_ip in mapped_clients:
        request = make_request(
            "10.0.0.5",
            [(b"x-forwarded-for", mapped_ip.encode("ascii"))],
        )
        assert client_ip(request) == mapped_ip.split("::ffff:", maxsplit=1)[1]

    with TestClient(app, client=("10.0.0.5", 1000)) as client:
        for index, mapped_ip in enumerate(mapped_clients, start=1):
            responses.append(
                client.post(
                    "/api/v1/auth/login",
                    headers={"X-Forwarded-For": mapped_ip},
                    json={
                        "email": f"mapped-client-{index}-{uuid4()}@example.com",
                        "password": "wrong-password",
                    },
                )
            )

    # Six independent IPv4 clients each get their own budget. In particular,
    # client four must not inherit a shared ::/64 bucket exhausted by clients 1-3.
    assert [response.status_code for response in responses] == [401] * 6

