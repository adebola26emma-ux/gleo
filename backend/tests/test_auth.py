import asyncio
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.database import Base, get_db
from app.main import app


class MemoryRedis:
    def __init__(self):
        self.events: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    async def eval(self, script, key_count, key, now_ms, window_ms, limit, member):
        now = int(now_ms)
        with self.lock:
            events = [score for score in self.events.get(key, []) if score > now - int(window_ms)]
            if len(events) >= int(limit):
                retry = max(1, int((events[0] + int(window_ms) - now + 999) / 1000))
                self.events[key] = events
                return [0, retry]
            events.append(now)
            self.events[key] = events
            return [1, max(1, int(window_ms) // 1000)]

    async def aclose(self):
        return None


@pytest.fixture
def client(tmp_path):
    database_path = tmp_path / "auth-test.db"
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{database_path}",
        poolclass=NullPool,
    )

    async def create_schema() -> None:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    asyncio.run(create_schema())
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, base_url="https://testserver") as test_client:
            app.state.redis = MemoryRedis()
            yield test_client
    finally:
        app.dependency_overrides.clear()
        asyncio.run(engine.dispose())


def register_user(client: TestClient):
    return client.post(
        "/api/v1/auth/register",
        json={"email": "emma@example.com", "password": "a-secure-password-123"},
    )


def test_registration_creates_user_and_session(client: TestClient) -> None:
    response = register_user(client)

    assert response.status_code == 201
    assert response.json()["email"] == "emma@example.com"
    assert "password_hash" not in response.json()

    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=lax" in cookie
    assert "secure" in cookie


def test_duplicate_registration_returns_conflict(client: TestClient) -> None:
    first = register_user(client)
    duplicate = client.post(
        "/api/v1/auth/register",
        json={"email": "EMMA@example.com", "password": "another-secure-password"},
    )

    assert first.status_code == 201
    assert duplicate.status_code == 409


def test_login_accepts_valid_credentials(client: TestClient) -> None:
    register_user(client)
    client.cookies.clear()

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "emma@example.com", "password": "a-secure-password-123"},
    )

    assert response.status_code == 200
    assert response.json()["email"] == "emma@example.com"
    assert "gleo_session" in client.cookies


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("emma@example.com", "incorrect-password"),
        ("unknown@example.com", "a-secure-password-123"),
    ],
)
def test_login_rejects_invalid_credentials(
    client: TestClient,
    email: str,
    password: str,
) -> None:
    register_user(client)
    client.cookies.clear()

    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


@pytest.mark.asyncio
async def test_failed_login_limit_from_another_ip_cannot_block_valid_user_login(
    client: TestClient, monkeypatch
):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 100)
    monkeypatch.setattr(settings, "auth_login_email_limit", 1)
    email = "lockout-resistance@example.com"
    registered = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "a-secure-password-123"},
    )
    assert registered.status_code == 201
    client.cookies.clear()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("198.51.100.77", 1000)),
        base_url="https://testserver",
    ) as attacker:
        failed = await attacker.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "incorrect-password"},
        )
    assert failed.status_code == 401
    legitimate = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "a-secure-password-123"},
    )
    assert legitimate.status_code == 200


def test_session_restoration_returns_authenticated_user(client: TestClient) -> None:
    registration = register_user(client)
    response = client.get("/api/v1/auth/me")

    assert registration.status_code == 201
    assert response.status_code == 200
    assert response.json()["email"] == "emma@example.com"


def test_logout_revokes_session_and_clears_cookie(client: TestClient) -> None:
    register_user(client)

    logout_response = client.post("/api/v1/auth/logout")
    restored_session = client.get("/api/v1/auth/me")

    assert logout_response.status_code == 204
    assert restored_session.status_code == 401
    assert "gleo_session" not in client.cookies


@pytest.mark.asyncio
async def test_argon2_hashes_and_verifies_passwords():
    from app import auth

    encoded = await auth.hash_password("correct-horse-battery")
    assert encoded.startswith("$argon2id$")
    assert await auth.verify_password("correct-horse-battery", encoded)
    assert not await auth.verify_password("incorrect-password", encoded)


@pytest.mark.asyncio
async def test_argon2_work_is_offloaded_and_concurrency_bounded(monkeypatch):
    from app import auth

    active = 0
    maximum = 0
    lock = threading.Lock()
    original = auth.password_hash.hash

    def slow_hash(password: str) -> str:
        nonlocal active, maximum
        with lock:
            active += 1
            maximum = max(maximum, active)
        time.sleep(0.04)
        result = original(password)
        with lock:
            active -= 1
        return result

    monkeypatch.setattr(auth.password_hash, "hash", slow_hash)
    heartbeat_times = []
    running = True
    loop = asyncio.get_running_loop()

    async def beat():
        while running:
            heartbeat_times.append(loop.time())
            await asyncio.sleep(0.005)

    beat_task = asyncio.create_task(beat())
    await asyncio.gather(*(auth.hash_password(f"password-{i}") for i in range(6)))
    running = False
    await beat_task

    intervals_ms = [
        (later - earlier) * 1000
        for earlier, later in zip(heartbeat_times, heartbeat_times[1:], strict=False)
    ]
    max_interval_ms = max(intervals_ms, default=0.0)
    print(
        "ARGON2_EVENT_LOOP_BENCHMARK "
        f"heartbeat_ticks={len(heartbeat_times)} "
        f"max_heartbeat_interval_ms={max_interval_ms:.2f} "
        f"max_concurrent_hashes={maximum}"
    )

    assert maximum <= auth.settings.password_hash_concurrency
    assert max_interval_ms < 100
