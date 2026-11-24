import pytest
from pydantic import ValidationError

from app.core.config import Settings

HMAC_SECRET = "A7kQ2mV9xR4pL8tN3cF6hJ1sD5bG0wY7uP2zK9eXabc"
REDIS_SECRET = "R3d1sK8vQ2mX9pL4tN7cF5hJ"
DATABASE_SECRET = "D8bqR4xP9mL2sV7k"


def settings_kwargs(**overrides):
    values = {
        "database_url": "postgresql+asyncpg://gleo:development-only-password@localhost:5432/gleo",
        "redis_url": "redis://:development-only-redis-password@localhost:6379/0",
        "rate_limit_hmac_secret": HMAC_SECRET,
        "allowed_origins": "http://localhost:5173",
    }
    values.update(overrides)
    return values


def production_kwargs(**overrides):
    values = {
        "database_url": f"postgresql+asyncpg://gleo:{DATABASE_SECRET}@db:5432/gleo",
        "redis_url": f"redis://:{REDIS_SECRET}@redis:6379/0",
        "rate_limit_hmac_secret": HMAC_SECRET,
        "allowed_origins": "https://app.example.com",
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
    with pytest.raises(ValidationError, match="unpredictable password"):
        Settings(
            _env_file=None,
            database_url="postgresql+asyncpg://gleo:gleo_dev_only@db:5432/gleo",
            redis_url=f"redis://:{REDIS_SECRET}@redis:6379/0",
            rate_limit_hmac_secret=HMAC_SECRET,
            allowed_origins="https://app.example.com",
        )


def test_unset_environment_cannot_bypass_wildcard_cors(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(
            _env_file=None,
            allowed_origins="*",
            **production_kwargs(),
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
        "aaaaaaaaaaaaaaaaaaaa",
        "gleo_dev_only_gleo_dev_only",
    ],
)
def test_production_like_environments_reject_weak_database_passwords(password):
    with pytest.raises(ValidationError, match="unpredictable password"):
        Settings(
            _env_file=None,
            environment="production",
            **production_kwargs(
                database_url=f"postgresql+asyncpg://gleo:{password}@db:5432/gleo"
            ),
        )


def test_wildcard_cors_is_rejected_even_in_development():
    values = settings_kwargs()
    values.pop("allowed_origins")
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(_env_file=None, environment="development", allowed_origins="*", **values)


@pytest.mark.parametrize("environment", ["production", "staging", "prod", "live"])
def test_all_production_like_environment_names_require_secure_secrets(environment):
    settings = Settings(
        _env_file=None,
        environment=environment,
        **production_kwargs(),
    )
    assert settings.environment == environment


@pytest.mark.parametrize("environment", ["development", "test"])
def test_development_and_test_may_use_designated_test_credentials(environment):
    settings = Settings(
        _env_file=None,
        environment=environment,
        database_url="postgresql+asyncpg://gleo:change_me_locally@db:5432/gleo",
        redis_url="redis://redis:6379/0",
        rate_limit_hmac_secret="gleo_ci_hmac_secret_change_me_32_chars_minimum",
        allowed_origins="http://localhost:5173",
    )
    assert settings.environment == environment


@pytest.mark.parametrize(
    "redis_password", ["", "gleo_redis_dev_only", "change_me_locally", "password"]
)
@pytest.mark.parametrize("environment", ["production", "staging", "prod", "live"])
def test_production_like_environments_reject_public_redis_credentials(
    environment, redis_password
):
    redis_url = (
        "redis://redis:6379/0"
        if not redis_password
        else f"redis://:{redis_password}@redis:6379/0"
    )
    with pytest.raises(ValidationError, match="authenticated password"):
        Settings(
            _env_file=None,
            environment=environment,
            **production_kwargs(redis_url=redis_url),
        )


@pytest.mark.parametrize(
    "secret",
    [
        "gleo_dev_hmac_secret_only_change_me_32_chars",
        "gleo_ci_hmac_secret_change_me_32_chars_minimum",
        "test-only-hmac-secret-that-is-at-least-32-characters",
        "a" * 43,
        "Abc123" * 8,
        "short",
    ],
)
@pytest.mark.parametrize("environment", ["production", "staging", "prod", "live"])
def test_production_like_environments_reject_public_or_low_entropy_hmac_secrets(
    environment, secret
):
    with pytest.raises(ValidationError, match="high-entropy"):
        Settings(
            _env_file=None,
            environment=environment,
            **production_kwargs(rate_limit_hmac_secret=secret),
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


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0"])
def test_unrestricted_trusted_proxy_ranges_are_rejected(cidr):
    with pytest.raises(ValidationError, match="restricted CIDR"):
        Settings(
            _env_file=None,
            environment="development",
            trusted_proxy_cidrs=cidr,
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
            **production_kwargs(
                database_url=f"postgresql+asyncpg://gleo:{password}@db:5432/gleo"
            ),
        )
    assert password not in str(error.value)


@pytest.mark.parametrize(
    ("field", "secret"),
    [
        ("redis_url", "gleo_redis_dev_only"),
        ("rate_limit_hmac_secret", "gleo_ci_hmac_secret_change_me_32_chars_minimum"),
    ],
)
def test_secret_validation_errors_do_not_disclose_secret(field, secret):
    overrides = {}
    if field == "redis_url":
        overrides[field] = f"redis://:{secret}@redis:6379/0"
    else:
        overrides[field] = secret
    with pytest.raises(ValidationError) as error:
        Settings(
            _env_file=None,
            environment="production",
            **production_kwargs(**overrides),
        )
    assert secret not in str(error.value)


@pytest.mark.parametrize("redis_url", ["http://redis:6379/0", "redis://:password@/0"])
def test_invalid_redis_url_fails_startup_validation(redis_url):
    with pytest.raises(ValidationError, match="valid redis"):
        Settings(
            _env_file=None,
            environment="development",
            **settings_kwargs(redis_url=redis_url),
        )
