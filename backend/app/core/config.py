import ipaddress
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_DEVELOPMENT_ENVIRONMENTS = {"development", "test"}
_KNOWN_REDIS_SECRETS = {
    "gleo_redis_dev_only",
    "change_me_locally",
    "password",
    "changeme",
    "secret",
    "redis",
    "gleo",
}
_KNOWN_HMAC_SECRETS = {
    "gleo_dev_hmac_secret_only_change_me_32_chars",
    "gleo_ci_hmac_secret_change_me_32_chars_minimum",
    "test-only-hmac-secret-that-is-at-least-32-characters",
    "change_me_locally",
    "changeme",
    "secret",
}


def _estimated_entropy_bits(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    shannon_per_character = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return shannon_per_character * length


def _looks_predictable(value: str) -> bool:
    normalized = value.casefold()
    if len(set(normalized)) < 8:
        return True
    if re.fullmatch(r"(.)\1{7,}", normalized):
        return True
    if len(normalized) >= 16 and normalized[:8] * (len(normalized) // 8) == normalized:
        return True
    return False


class Settings(BaseSettings):
    app_name: str = "Gleo API"
    environment: str = "production"
    api_v1_prefix: str = "/api/v1"
    database_url: str = Field(
        default="postgresql+asyncpg://gleo:gleo@localhost:5432/gleo", repr=False
    )
    redis_url: str = Field(default="redis://localhost:6379/0", repr=False)
    rate_limit_hmac_secret: str = Field(default="", repr=False)
    session_cookie_name: str = "gleo_session"
    session_ttl_hours: int = 24
    cookie_secure: bool = True
    allowed_origins: str = "http://localhost:5173"
    trusted_proxy_cidrs: str = ""
    auth_rate_limit_window_seconds: int = 900
    auth_login_ip_limit: int = 30
    auth_login_email_limit: int = 10
    auth_login_pair_limit: int = 5
    auth_login_account_delay_threshold: int = 8
    auth_login_account_delay_base_ms: int = 100
    auth_login_account_delay_max_ms: int = 5000
    auth_register_ip_limit: int = 10
    auth_register_email_limit: int = 3
    password_hash_concurrency: int = 4

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @model_validator(mode="after")
    def validate_security_configuration(self) -> "Settings":
        environment = self.environment.strip().lower()
        is_development = environment in _DEVELOPMENT_ENVIRONMENTS

        if "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origins are incompatible with credentialed CORS")
        if not self.cors_origins and not is_development:
            raise ValueError("Production-like environments require explicit CORS origins")
        if not self.cookie_secure and (
            environment != "development" or "environment" not in self.model_fields_set
        ):
            raise ValueError(
                "COOKIE_SECURE=false requires explicitly setting ENVIRONMENT=development"
            )
        if self.session_ttl_hours < 1:
            raise ValueError("SESSION_TTL_HOURS must be at least 1")

        try:
            for cidr_value in self.trusted_proxy_cidrs.split(","):
                cidr_value = cidr_value.strip()
                if not cidr_value:
                    continue
                network = ipaddress.ip_network(cidr_value, strict=False)
                if network.prefixlen == 0 and network.network_address.is_unspecified:
                    raise ValueError("unrestricted network")
        except ValueError as exc:
            raise ValueError(
                "TRUSTED_PROXY_CIDRS must contain valid, restricted CIDR entries"
            ) from exc

        redis_parts = urlsplit(self.redis_url)
        if redis_parts.scheme not in {"redis", "rediss"} or not redis_parts.hostname:
            raise ValueError("REDIS_URL must be a valid redis:// or rediss:// URL")

        if not is_development:
            database_password = unquote(urlsplit(self.database_url).password or "")
            weak_database_passwords = {
                "gleo_dev_only",
                "gleo",
                "change_me_locally",
                "postgres",
                "admin",
                "password",
                "changeme",
                "secret",
                "gleo_dev_only_gleo_dev_only",
            }
            if (
                len(database_password) < 16
                or database_password.casefold() in weak_database_passwords
                or _looks_predictable(database_password)
            ):
                raise ValueError(
                    "DATABASE_URL must use a non-default, unpredictable password "
                    "of at least 16 characters"
                )

            redis_password = unquote(redis_parts.password or "")
            if (
                len(redis_password) < 24
                or redis_password.casefold() in _KNOWN_REDIS_SECRETS
                or _looks_predictable(redis_password)
                or _estimated_entropy_bits(redis_password) < 96
            ):
                raise ValueError(
                    "Production-like REDIS_URL must include a strong authenticated password"
                )

            hmac_secret = self.rate_limit_hmac_secret
            if (
                len(hmac_secret) < 43
                or hmac_secret in _KNOWN_HMAC_SECRETS
                or not re.fullmatch(r"[A-Za-z0-9_-]{43,}", hmac_secret)
                or _looks_predictable(hmac_secret)
                or _estimated_entropy_bits(hmac_secret) < 128
            ):
                raise ValueError(
                    "RATE_LIMIT_HMAC_SECRET must be a high-entropy URL-safe random secret "
                    "with at least 128 estimated bits"
                )

        if self.auth_rate_limit_window_seconds < 1:
            raise ValueError("Authentication rate-limit window must be positive")
        for limit_value in (
            self.auth_login_ip_limit,
            self.auth_login_email_limit,
            self.auth_login_pair_limit,
            self.auth_login_account_delay_threshold,
            self.auth_login_account_delay_base_ms,
            self.auth_login_account_delay_max_ms,
            self.auth_register_ip_limit,
            self.auth_register_email_limit,
            self.password_hash_concurrency,
        ):
            if limit_value < 1:
                raise ValueError("Authentication limits and delay settings must be positive")
        if self.auth_login_account_delay_max_ms < self.auth_login_account_delay_base_ms:
            raise ValueError("Account abuse maximum delay must be at least its base delay")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
