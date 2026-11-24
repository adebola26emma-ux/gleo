import pytest
from pydantic import ValidationError

from app.core.config import Settings

HMAC_SECRET = "test-only-hmac-secret-that-is-at-least-32-characters"


def settings_kwargs(**overrides):
    values = {
        "database_url": "postgresql+asyncpg://gleo:development-only-password@localhost:5432/gleo",
        "redis_url": "redis://:development-only-redis-password@localhost:6379/0",
        "rate_limit_hmac_secret": HMAC_SECRET,
        "allowed_origins": "http://localhost:5173",
    }
    values.update(overrides)
    return values


def test_secure_cookie_is_default(monkeypatch):
    monkeypatch.delenv("COOKIE_SECURE", raising=False)
    settings = Settings(_env_file=None, environment="development", **settings_kwargs())
    assert settings.cookie_secure is True


def test_development_can_explicitly_disable_secure_cookie():
    settings = Settings(
        _env_file=None,
        environment="development",
        cookie_secure=False,
        **settings_kwargs(),
    )
    assert settings.cookie_secure is False


def test_unset_environment_defaults_to_production_and_rejects_weak_database_password(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with pytest.raises(ValidationError, match="strong password"):
        Settings(
            _env_file=None,
            database_url="postgresql+asyncpg://gleo:gleo_dev_only@db:5432/gleo",
            redis_url="redis://:production-redis-password@redis:6379/0",
            rate_limit_hmac_secret=HMAC_SECRET,
            allowed_origins="https://app.example.com",
        )


def test_unset_environment_cannot_bypass_wildcard_cors(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(
            _env_file=None,
            allowed_origins="*",
            database_url="postgresql+asyncpg://gleo:production-database-password@db:5432/gleo",
            redis_url="redis://:production-redis-password@redis:6379/0",
            rate_limit_hmac_secret=HMAC_SECRET,
        )


@pytest.mark.parametrize(
    "password",
    [
        "gleo_dev_only",
        "gleo",
        "change_me_locally",
        "postgres",
        "admin",
        "password",
        "changeme",
        "secret",
        "short",
    ],
)
def test_non_development_rejects_weak_database_passwords(password):
    with pytest.raises(ValidationError, match="strong password"):
        Settings(
            _env_file=None,
            environment="production",
            database_url=f"postgresql+asyncpg://gleo:{password}@db:5432/gleo",
            redis_url="redis://:production-redis-password@redis:6379/0",
            rate_limit_hmac_secret=HMAC_SECRET,
            allowed_origins="https://app.example.com",
        )


def test_wildcard_cors_is_rejected_even_in_development():
    values = settings_kwargs()
    values.pop("allowed_origins")
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(_env_file=None, environment="development", allowed_origins="*", **values)


def test_non_development_requires_redis_password():
    with pytest.raises(ValidationError, match="REDIS_URL"):
        Settings(
            _env_file=None,
            environment="production",
            database_url="postgresql+asyncpg://gleo:production-database-password@db:5432/gleo",
            redis_url="redis://redis:6379/0",
            rate_limit_hmac_secret=HMAC_SECRET,
            allowed_origins="http://localhost:5173",
        )


@pytest.mark.parametrize("cidrs", ["not-a-cidr", "10.0.0.0/99", "10.0.0.1/24,invalid"])
def test_invalid_trusted_proxy_cidrs_fail_validation(cidrs):
    with pytest.raises(ValidationError, match="TRUSTED_PROXY_CIDRS"):
        Settings(
            _env_file=None,
            environment="development",
            trusted_proxy_cidrs=cidrs,
            **settings_kwargs(),
        )


@pytest.mark.parametrize("ttl", [0, -1])
def test_session_ttl_must_be_at_least_one_hour(ttl):
    with pytest.raises(ValidationError, match="SESSION_TTL_HOURS"):
        Settings(
            _env_file=None,
            environment="development",
            session_ttl_hours=ttl,
            **settings_kwargs(),
        )


def test_valid_trusted_proxy_cidrs_are_accepted():
    settings = Settings(
        _env_file=None,
        environment="development",
        trusted_proxy_cidrs="10.0.0.0/8, 2001:db8::/32",
        **settings_kwargs(),
    )
    assert settings.trusted_proxy_cidrs == "10.0.0.0/8, 2001:db8::/32"


def test_database_password_is_not_exposed_in_validation_error():
    password = "gleo_dev_only"
    with pytest.raises(ValidationError) as error:
        Settings(
            _env_file=None,
            environment="production",
            database_url=f"postgresql+asyncpg://gleo:{password}@db:5432/gleo",
            redis_url="redis://:production-redis-password@redis:6379/0",
            rate_limit_hmac_secret=HMAC_SECRET,
            allowed_origins="https://app.example.com",
        )
    assert password not in str(error.value)
