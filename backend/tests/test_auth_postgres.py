import asyncio
from datetime import UTC, datetime
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import func, select

from app import auth
from app.core.config import settings
from app.database import SessionLocal
from app.main import app
from app.models import AuthSession, User


@pytest.mark.asyncio
async def test_twenty_concurrent_duplicate_registrations_are_conflicts(monkeypatch):
    monkeypatch.setattr(settings, "auth_register_ip_limit", 100)
    monkeypatch.setattr(settings, "auth_register_email_limit", 100)
    email = f"race-{datetime.now(UTC).timestamp()}@example.com"
    client_address = f"fd00:{uuid4().hex[:4]}:{uuid4().hex[4:8]}:{uuid4().hex[8:12]}::1"
    barrier = asyncio.Barrier(20)
    original_hash = auth.hash_password

    async def synchronized_hash(password: str) -> str:
        await barrier.wait()
        return await original_hash(password)

    monkeypatch.setattr(auth, "hash_password", synchronized_hash)

    async with app.router.lifespan_context(app):

        async def register_once():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=(client_address, 1000)),
                base_url="http://test",
            ) as client:
                return await client.post(
                    "/api/v1/auth/register",
                    json={"email": email, "password": "concurrent-password-123"},
                )

        responses = await asyncio.gather(*(register_once() for _ in range(20)))
        statuses = [response.status_code for response in responses]

        assert statuses.count(201) == 1
        assert statuses.count(409) == 19
        assert 500 not in statuses

        async with SessionLocal() as session:
            users = list((await session.scalars(select(User).where(User.email == email))).all())
            assert len(users) == 1
            sessions = list(
                (
                    await session.scalars(
                        select(AuthSession).where(
                            AuthSession.user_id == users[0].id,
                            AuthSession.expires_at > datetime.now(UTC),
                        )
                    )
                ).all()
            )
            assert len(sessions) == 1
            all_sessions = await session.scalar(
                select(func.count())
                .select_from(AuthSession)
                .where(AuthSession.user_id == users[0].id)
            )
            assert all_sessions == 1
            await session.delete(users[0])
            await session.commit()


@pytest.mark.asyncio
async def test_eight_concurrent_failed_logins_keep_event_loop_responsive(monkeypatch):
    monkeypatch.setattr(settings, "auth_login_ip_limit", 100)
    monkeypatch.setattr(settings, "auth_login_pair_limit", 100)
    email = f"login-benchmark-{uuid4()}@example.com"
    client_address = f"fd00:{uuid4().hex[:4]}:{uuid4().hex[4:8]}:{uuid4().hex[8:12]}::1"
    async with app.router.lifespan_context(app):
        async with SessionLocal() as session:
            user = User(
                email=email,
                password_hash=await auth.hash_password("correct-password-for-benchmark"),
            )
            session.add(user)
            await session.commit()
            user_id = user.id

        loop = asyncio.get_running_loop()
        heartbeat_times = []
        running = True

        async def heartbeat():
            while running:
                heartbeat_times.append(loop.time())
                await asyncio.sleep(0.005)

        async def failed_login():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=(client_address, 1000)),
                base_url="http://test",
            ) as client:
                return await client.post(
                    "/api/v1/auth/login",
                    json={"email": email, "password": "incorrect-password"},
                )

        heartbeat_task = asyncio.create_task(heartbeat())
        started_at = loop.time()
        try:
            responses = await asyncio.gather(*(failed_login() for _ in range(8)))
            elapsed_ms = (loop.time() - started_at) * 1000
        finally:
            running = False
            await heartbeat_task
            async with SessionLocal() as session:
                stored_user = await session.get(User, user_id)
                if stored_user is not None:
                    await session.delete(stored_user)
                    await session.commit()

        intervals_ms = [
            (later - earlier) * 1000
            for earlier, later in zip(heartbeat_times, heartbeat_times[1:], strict=False)
        ]
        max_interval_ms = max(intervals_ms, default=0.0)
        assert all(response.status_code == 401 for response in responses)
        print(
            "CONCURRENT_LOGIN_EVENT_LOOP_BENCHMARK "
            f"requests={len(responses)} "
            f"heartbeat_ticks={len(heartbeat_times)} "
            f"max_heartbeat_interval_ms={max_interval_ms:.2f}"
        )
        assert len(heartbeat_times) >= max(3, int(elapsed_ms / 250))
        assert max_interval_ms < max(500.0, elapsed_ms * 0.8)
