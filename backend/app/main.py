import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from redis.asyncio import Redis
from sqlalchemy import text

from app.auth import router as auth_router
from app.core.config import settings
from app.database import engine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("gleo.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.redis = Redis.from_url(settings.redis_url, decode_responses=True)
    yield
    await app.state.redis.aclose()
    await engine.dispose()


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Read-only market intelligence and paper-trading simulation. No live transactions.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-Request-ID"],
)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "gleo-api"}


@app.get("/health/ready", tags=["system"])
async def readiness() -> dict[str, str]:
    from app.database import engine

    async with engine.connect() as connection:
        await connection.execute(text("SELECT 1"))
    await app.state.redis.ping()
    return {"status": "ready", "database": "ok", "redis": "ok"}


app.include_router(auth_router, prefix=settings.api_v1_prefix)
