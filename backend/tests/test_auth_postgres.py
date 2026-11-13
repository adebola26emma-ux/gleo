import asyncio
from datetime import UTC, datetime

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
    barrier = asyncio.Barrier(20)
    original_hash = auth.hash_password

    async def synchronized_hash(password: str) -> str:
        await barrier.wait()
        return await original_hash(password)

    monkeypatch.setattr(auth, "hash_password", synchronized_hash)

    async with app.router.lifespan_context(app):

        async def register_once():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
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
            select(func.count()).select_from(AuthSession).where(AuthSession.user_id == users[0].id)
        )
        assert all_sessions == 1
        await session.delete(users[0])
        await session.commit()
