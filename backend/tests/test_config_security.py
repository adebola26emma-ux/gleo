import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_secure_cookie_is_default():
    assert Settings().cookie_secure is True


def test_development_can_explicitly_disable_secure_cookie():
    settings = Settings(environment="development", cookie_secure=False)
    assert settings.cookie_secure is False


def test_insecure_cookie_requires_explicit_development_environment(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cookie_secure=False)


def test_production_rejects_insecure_cookie():
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            cookie_secure=False,
            database_url="postgresql+asyncpg://gleo:strong-secret@db:5432/gleo",
            allowed_origins="https://app.example.com",
        )


def test_production_rejects_wildcard_credentialed_cors():
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            cookie_secure=True,
            database_url="postgresql+asyncpg://gleo:strong-secret@db:5432/gleo",
            allowed_origins="*",
        )


def test_production_rejects_placeholder_database_credentials():
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            cookie_secure=True,
            database_url="postgresql+asyncpg://gleo:gleo@db:5432/gleo",
            allowed_origins="https://app.example.com",
        )
