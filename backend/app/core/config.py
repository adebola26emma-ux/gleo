from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Gleo API"
    environment: str = "development"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "postgresql+asyncpg://gleo:gleo@localhost:5432/gleo"
    redis_url: str = "redis://localhost:6379/0"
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
        if not self.cookie_secure and (
            self.environment.lower() != "development"
            or "environment" not in self.model_fields_set
        ):
            raise ValueError(
                "COOKIE_SECURE=false requires explicitly setting ENVIRONMENT=development"
            )
        if self.environment.lower() != "development":
            if not self.cors_origins or "*" in self.cors_origins:
                raise ValueError("Non-development environments require explicit CORS origins")
            parsed = urlsplit(self.database_url)
            if not parsed.password or parsed.password.lower() in {
                "gleo",
                "password",
                "changeme",
                "change_me_locally",
                "default",
            }:
                raise ValueError("DATABASE_URL must use a non-placeholder password")
        if self.auth_rate_limit_window_seconds < 1:
            raise ValueError("Authentication rate-limit window must be positive")
        for value in (
            self.auth_login_ip_limit,
            self.auth_login_email_limit,
            self.auth_register_ip_limit,
            self.auth_register_email_limit,
            self.password_hash_concurrency,
        ):
            if value < 1:
                raise ValueError("Authentication limits must be positive")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
