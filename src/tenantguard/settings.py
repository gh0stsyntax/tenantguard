"""Configuration from the environment. Missing or weak secrets stop the application at start-up; there are no insecure defaults."""
from __future__ import annotations

import os
from dataclasses import dataclass

WEAK_SECRETS = {"secret", "changeme", "change-me", "password", "dev", "development", "test"}


class SettingsError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    database_url: str                 # connects as the unprivileged role tg_app, never as a superuser or the table owner
    jwt_secret: str
    jwt_ttl_s: int = 900
    signup_enabled: bool = False      # POST /tenants creates tenants: off unless explicitly switched on
    login_max_failures: int = 5       # per email, within login_window_s
    login_window_s: int = 900
    pool_max_size: int = 8


def _validate_secret(secret: str) -> str:
    if len(secret) < 32:
        raise SettingsError("TENANTGUARD_JWT_SECRET must be at least 32 characters")
    if secret.lower() in WEAK_SECRETS or len(set(secret)) < 8:
        raise SettingsError("TENANTGUARD_JWT_SECRET is too predictable")
    return secret


def from_env(env: dict[str, str] | None = None) -> Settings:
    e = os.environ if env is None else env
    for key in ("TENANTGUARD_DATABASE_URL", "TENANTGUARD_JWT_SECRET"):
        if not e.get(key):
            raise SettingsError(f"{key} is required")
    return Settings(database_url=e["TENANTGUARD_DATABASE_URL"], jwt_secret=_validate_secret(e["TENANTGUARD_JWT_SECRET"]),
                    jwt_ttl_s=int(e.get("TENANTGUARD_JWT_TTL_S", "900")), signup_enabled=e.get("TENANTGUARD_SIGNUP", "") == "1",
                    login_max_failures=int(e.get("TENANTGUARD_LOGIN_MAX_FAILURES", "5")), pool_max_size=int(e.get("TENANTGUARD_POOL_MAX", "8")))


def validate(s: Settings) -> Settings:
    _validate_secret(s.jwt_secret)
    if not 30 <= s.jwt_ttl_s <= 86400:
        raise SettingsError("jwt_ttl_s must be between 30 and 86400 seconds")
    return s
