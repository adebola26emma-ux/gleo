import asyncio
import hashlib
import secrets
import threading
import weakref
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pwdlib import PasswordHash
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.database import get_db
from app.models import AuthSession, User
from app.rate_limit import enforce_email_limit
from app.schemas import LoginRequest, RegisterRequest, UserResponse

router = APIRouter(prefix="/auth", tags=["authentication"])
password_hash = PasswordHash.recommended()
_password_semaphores: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)
_password_semaphores_lock = threading.Lock()


def _password_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    with _password_semaphores_lock:
        semaphore = _password_semaphores.get(loop)
        if semaphore is None:
            semaphore = asyncio.Semaphore(settings.password_hash_concurrency)
            _password_semaphores[loop] = semaphore
        return semaphore


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def hash_password(password: str) -> str:
    async with _password_semaphore():
        return await run_in_threadpool(password_hash.hash, password)


async def verify_password(password: str, encoded_hash: str) -> bool:
    async with _password_semaphore():
        return await run_in_threadpool(password_hash.verify, password, encoded_hash)


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


async def current_user(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> User:
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    session = await db.scalar(
        select(AuthSession).where(
            AuthSession.token_hash == hash_token(token),
            AuthSession.expires_at > datetime.now(UTC),
        )
    )
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired",
        )

    user = await db.get(User, session.user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    return user


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User:
    email = str(payload.email).strip().lower()
    await enforce_email_limit(request, email, "register")
    existing = await db.scalar(select(User).where(User.email == email))
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    # Release the read transaction before the comparatively expensive password hash.
    await db.rollback()
    token = secrets.token_urlsafe(32)
    user = User(email=email, password_hash=await hash_password(payload.password))
    try:
        db.add(user)
        await db.flush()
        db.add(
            AuthSession(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=datetime.now(UTC) + timedelta(hours=settings.session_ttl_hours),
            )
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        duplicate = await db.scalar(select(User).where(User.email == email))
        if duplicate is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email already registered",
            ) from exc
        raise

    await db.refresh(user)
    set_session_cookie(response, token)
    return user


@router.post("/login", response_model=UserResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User:
    email = str(payload.email).strip().lower()
    user = await db.scalar(select(User).where(User.email == email))
    password_valid = user is not None and await verify_password(
        payload.password, user.password_hash
    )
    if not password_valid:
        # Only failed authentication attempts consume the global email budget.
        # A correct password is never blocked by someone else's guesses.
        await enforce_email_limit(request, email, "login")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    token = secrets.token_urlsafe(32)
    db.add(
        AuthSession(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=datetime.now(UTC) + timedelta(hours=settings.session_ttl_hours),
        )
    )
    await db.commit()
    set_session_cookie(response, token)
    return user


@router.get("/me", response_model=UserResponse)
async def me(user: Annotated[User, Depends(current_user)]) -> User:
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> None:
    token = request.cookies.get(settings.session_cookie_name)
    if token:
        session = await db.scalar(
            select(AuthSession).where(AuthSession.token_hash == hash_token(token))
        )
        if session:
            await db.delete(session)
            await db.commit()

    response.delete_cookie(
        settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )
