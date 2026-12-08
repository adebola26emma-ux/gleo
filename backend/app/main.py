import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from sqlalchemy import text

from app.auth import router as auth_router
from app.core.config import settings
from app.database import engine
from app.rate_limit import check_limit, client_ip, rate_limit_key

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("gleo.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.redis = Redis.from_url(settings.redis_url, decode_responses=True)
    try:
        yield
    finally:
        await app.state.redis.aclose()
        await engine.dispose()


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Read-only market intelligence and paper-trading simulation. No live transactions.",
    lifespan=lifespan,
)


@app.middleware("http")
async def authentication_ip_rate_limit(request: Request, call_next):
    route = request.url.path
    if (
        route
        in {
            f"{settings.api_v1_prefix}/auth/login",
            f"{settings.api_v1_prefix}/auth/register",
        }
        and request.method == "POST"
    ):
        action = "login" if route.endswith("/login") else "register"
        try:
            retry_after = await check_limit(
                request.app.state.redis,
                rate_limit_key(action, "ip", client_ip(request)),
                getattr(settings, f"auth_{action}_ip_limit"),
            )
        except Exception:
            logger.exception("Authentication rate-limit backend unavailable")
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "Authentication service temporarily unavailable"},
            )
        if retry_after is not None:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Too many authentication attempts"},
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)


# CORS is registered last so it wraps rate-limit and Redis-error responses too.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-Request-ID"],
    expose_headers=["Retry-After"],
)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "gleo-api"}


@app.get("/health/ready", tags=["system"])
async def readiness() -> dict[str, str]:
    async with engine.connect() as connection:
        await connection.execute(text("SELECT 1"))
    await app.state.redis.ping()
    return {"status": "ready", "database": "ok", "redis": "ok"}


app.include_router(auth_router, prefix=settings.api_v1_prefix)
