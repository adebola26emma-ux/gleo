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

# PAIR_FAILURE_RESERVATION: atomically reserve a pre-verification slot. Failed
# verification leaves the reservation until expiry; successful verification removes it.
_PAIR_FAILURE_RESERVATION_SCRIPT = """
-- PAIR_FAILURE_RESERVATION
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
return {1, 0}
"""

_RELEASE_PAIR_RESERVATION_SCRIPT = """
-- RELEASE_PAIR_RESERVATION
redis.call('ZREM', KEYS[1], ARGV[1])
return 1
"""

# ACCOUNT_ABUSE_DELAY: all attempts for one normalized account share a pressure
# counter. It never rejects or extends a lockout; it returns a capped delay.
_ACCOUNT_ABUSE_DELAY_SCRIPT = """
-- ACCOUNT_ABUSE_DELAY
local key = KEYS[1]
local window = tonumber(ARGV[1])
local threshold = tonumber(ARGV[2])
local base_delay = tonumber(ARGV[3])
local max_delay = tonumber(ARGV[4])
local count = redis.call('INCR', key)
if count == 1 then
  redis.call('EXPIRE', key, window)
end
if count <= threshold then
  return 0
end
local exponent = math.min(count - threshold - 1, 16)
local delay = base_delay * (2 ^ exponent)
return math.min(delay, max_delay)
"""

_RESET_ACCOUNT_ABUSE_SCRIPT = """
-- RESET_ACCOUNT_ABUSE
redis.call('DEL', KEYS[1])
return 1
"""


def _trusted_networks() -> Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks = []
    for value in settings.trusted_proxy_cidrs.split(","):
        value = value.strip()
        if value:
            networks.append(ipaddress.ip_network(value, strict=False))
    return networks


def _ip_rate_limit_identity(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(address, ipaddress.IPv6Address):
        # Dual-stack listeners and proxies may represent IPv4 clients as
        # ::ffff:a.b.c.d. Normalize those to their actual IPv4 identity before
        # applying the IPv6 /64 aggregation policy.
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer

    trusted = _trusted_networks()
    if not any(peer_address in network for network in trusted):
        return _ip_rate_limit_identity(peer_address)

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
    return _ip_rate_limit_identity(chain[-1])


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


async def reserve_login_pair(request: Request, email: str) -> tuple[str, str]:
    redis = request.app.state.redis
    normalized_email = email.strip().casefold()
    pair_identity = f"{normalized_email}\\0{client_ip(request)}"
    key = rate_limit_key("login", "email_ip", pair_identity)
    member = secrets.token_hex(16)
    now_ms = int(time.time() * 1000)
    try:
        result = await cast(
            Awaitable[list[int]],
            redis.eval(
                _PAIR_FAILURE_RESERVATION_SCRIPT,
                1,
                key,
                str(now_ms),
                str(settings.auth_rate_limit_window_seconds * 1000),
                str(settings.auth_login_pair_limit),
                member,
            ),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service temporarily unavailable",
        ) from exc

    allowed, retry_after = int(result[0]), int(result[1])
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts from this network",
            headers={"Retry-After": str(max(1, retry_after))},
        )
    return key, member


async def release_login_pair(request: Request, reservation: tuple[str, str]) -> None:
    key, member = reservation
    try:
        await request.app.state.redis.eval(_RELEASE_PAIR_RESERVATION_SCRIPT, 1, key, member)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service temporarily unavailable",
        ) from exc


async def account_abuse_delay(request: Request, email: str) -> int:
    key = rate_limit_key("login", "account_pressure", email.strip().casefold())
    try:
        delay = await request.app.state.redis.eval(
            _ACCOUNT_ABUSE_DELAY_SCRIPT,
            1,
            key,
            str(settings.auth_rate_limit_window_seconds),
            str(settings.auth_login_account_delay_threshold),
            str(settings.auth_login_account_delay_base_ms),
            str(settings.auth_login_account_delay_max_ms),
        )
        return max(0, int(delay))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service temporarily unavailable",
        ) from exc


async def reset_account_abuse(request: Request, email: str) -> None:
    key = rate_limit_key("login", "account_pressure", email.strip().casefold())
    try:
        await request.app.state.redis.eval(_RESET_ACCOUNT_ABUSE_SCRIPT, 1, key)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service temporarily unavailable",
        ) from exc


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
