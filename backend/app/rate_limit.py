import hashlib
import hmac
import ipaddress
import secrets
import time
from collections.abc import Awaitable, Sequence
from typing import cast

from fastapi import HTTPException, Request, status
from redis.asyncio import Redis

from app.core.config import settings

_SLIDING_WINDOW_SCRIPT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry = math.ceil((tonumber(oldest[2]) + window - now) / 1000)
  return {0, math.max(1, retry)}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, math.ceil(window / 1000)}
"""


def _trusted_networks() -> Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks = []
    for value in settings.trusted_proxy_cidrs.split(","):
        value = value.strip()
        if value:
            networks.append(ipaddress.ip_network(value, strict=False))
    return networks


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer

    trusted = _trusted_networks()
    if not any(peer_address in network for network in trusted):
        return peer

    forwarded = request.headers.get("x-forwarded-for", "")
    chain = []
    for item in forwarded.split(","):
        try:
            chain.append(ipaddress.ip_address(item.strip()))
        except ValueError:
            continue
    chain.append(peer_address)

    while len(chain) > 1 and any(chain[-1] in network for network in trusted):
        chain.pop()
    return str(chain[-1])


def _digest(value: str) -> str:
    return hmac.new(
        settings.rate_limit_hmac_secret.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


async def check_limit(redis: Redis, key: str, limit: int) -> int | None:
    now_ms = int(time.time() * 1000)
    result = await cast(
        Awaitable[list[int]],
        redis.eval(
            _SLIDING_WINDOW_SCRIPT,
            1,
            key,
            str(now_ms),
            str(settings.auth_rate_limit_window_seconds * 1000),
            str(limit),
            secrets.token_hex(16),
        ),
    )
    allowed, retry_after = int(result[0]), int(result[1])
    return None if allowed else max(1, retry_after)


def rate_limit_key(action: str, identity_type: str, identity: str) -> str:
    return f"gleo:auth-rate:{action}:{identity_type}:{_digest(identity)}"


async def enforce_email_limit(request: Request, email: str, action: str) -> None:
    limit = getattr(settings, f"auth_{action}_email_limit")
    try:
        retry_after = await check_limit(
            request.app.state.redis,
            rate_limit_key(action, "email", email.strip().lower()),
            limit,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service temporarily unavailable",
        ) from exc
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts",
            headers={"Retry-After": str(retry_after)},
        )
