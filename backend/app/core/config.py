import ipaddress
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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
        if "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origins are incompatible with credentialed CORS")
        if not self.cors_origins and environment != "development":
            raise ValueError("Non-development environments require explicit CORS origins")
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
                if cidr_value:
                    ipaddress.ip_network(cidr_value, strict=False)
        except ValueError as exc:
            raise ValueError("TRUSTED_PROXY_CIDRS must contain valid CIDR entries") from exc
        if len(self.rate_limit_hmac_secret) < 32:
            raise ValueError("RATE_LIMIT_HMAC_SECRET must contain at least 32 characters")
        if environment != "development":
            database_password = unquote(urlsplit(self.database_url).password or "")
            weak_passwords = {
                "gleo_dev_only",
                "gleo",
                "change_me_locally",
                "postgres",
                "admin",
                "password",
                "changeme",
                "secret",
            }
            if len(database_password) < 16 or database_password.casefold() in weak_passwords:
                raise ValueError(
                    "DATABASE_URL must use a strong password of at least 16 characters"
                )
            if environment == "production":
                redis_password = urlsplit(self.redis_url).password
                if not redis_password or len(unquote(redis_password)) < 16:
                    raise ValueError("REDIS_URL must include a password of at least 16 characters")
        if self.auth_rate_limit_window_seconds < 1:
            raise ValueError("Authentication rate-limit window must be positive")
        for limit_value in (
            self.auth_login_ip_limit,
            self.auth_login_email_limit,
            self.auth_register_ip_limit,
            self.auth_register_email_limit,
            self.password_hash_concurrency,
        ):
            if limit_value < 1:
                raise ValueError("Authentication limits must be positive")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
