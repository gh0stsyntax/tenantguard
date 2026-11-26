"""Unit tests that need no database: password hashing, tokens, settings."""
import time
import uuid

import jwt
import pytest

from tenantguard import security
from tenantguard.settings import Settings, SettingsError, from_env, validate

SECRET = "s" * 8 + "abcdefghijklmnopqrstuvwx1234"
U, T = uuid.uuid4(), uuid.uuid4()


def test_password_hash_format_salt_and_verification():
    a, b = security.hash_password("correct horse battery", n=2 ** 14), security.hash_password("correct horse battery", n=2 ** 14)
    assert a != b and a.startswith("scrypt$16384$8$1$")                       # same password, different salt
    assert security.verify_password("correct horse battery", a) and not security.verify_password("correct horse batterY", a)
    assert not security.verify_password("", a)


@pytest.mark.parametrize("stored", ["", "x", "scrypt$1$2", "md5$1$1$1$a$b", "scrypt$abc$8$1$AAAA$AAAA", "scrypt$16384$8$1$!!!$!!!", "scrypt$0$8$1$AAAA$AAAA"])
def test_malformed_stored_hashes_fail_without_raising(stored):
    assert security.verify_password("anything", stored) is False


def test_dummy_hash_is_a_real_hash_nobody_can_match():
    assert security.DUMMY_HASH.startswith("scrypt$") and not security.verify_password("", security.DUMMY_HASH)


def test_token_roundtrip_and_required_claims():
    tok = security.issue_token(SECRET, U, T, 60)
    c = security.read_token(SECRET, tok)
    assert (c.user_id, c.tenant_id) == (U, T)
    data = jwt.decode(tok, SECRET, algorithms=["HS256"], issuer="tenantguard")
    assert {"iss", "sub", "tid", "iat", "exp", "jti"} <= set(data) and "role" not in data        # the role is never in the token


@pytest.mark.parametrize("payload", [
    {"iss": "tenantguard", "sub": str(U), "iat": 1, "exp": 4102444800},                       # no tid
    {"iss": "tenantguard", "tid": str(T), "iat": 1, "exp": 4102444800},                       # no sub
    {"iss": "tenantguard", "sub": str(U), "tid": str(T), "iat": 1},                           # no exp: a token that never expires
    {"iss": "someone-else", "sub": str(U), "tid": str(T), "iat": 1, "exp": 4102444800},      # wrong issuer
    {"iss": "tenantguard", "sub": "not-a-uuid", "tid": str(T), "iat": 1, "exp": 4102444800},
    {"iss": "tenantguard", "sub": str(U), "tid": "not-a-uuid", "iat": 1, "exp": 4102444800},
])
def test_invalid_claims_are_rejected(payload):
    with pytest.raises(security.InvalidToken):
        security.read_token(SECRET, jwt.encode(payload, SECRET, algorithm="HS256"))


def test_expired_wrong_secret_tampered_none_and_garbage():
    for bad in (security.issue_token(SECRET, U, T, 60, now=time.time() - 3600),
                security.issue_token("x" * 40, U, T, 60),
                security.issue_token(SECRET, U, T, 60)[:-3] + "AAA",
                jwt.encode({"iss": "tenantguard", "sub": str(U), "tid": str(T), "iat": 1, "exp": 4102444800}, None, algorithm="none"),
                "", "a.b.c", "Bearer x", "ey"):
        with pytest.raises(security.InvalidToken):
            security.read_token(SECRET, bad)


@pytest.mark.filterwarnings("ignore:The HMAC key")
def test_hs512_token_is_refused_only_the_configured_algorithm_is_accepted():
    tok = jwt.encode({"iss": "tenantguard", "sub": str(U), "tid": str(T), "iat": 1, "exp": 4102444800}, SECRET, algorithm="HS512")
    with pytest.raises(security.InvalidToken):
        security.read_token(SECRET, tok)


def test_settings_refuse_missing_short_and_predictable_secrets():
    ok = {"TENANTGUARD_DATABASE_URL": "postgresql://x", "TENANTGUARD_JWT_SECRET": SECRET}
    assert from_env(ok).signup_enabled is False and from_env(ok).jwt_ttl_s == 900         # signup is off unless switched on
    assert from_env({**ok, "TENANTGUARD_SIGNUP": "1"}).signup_enabled is True
    for env, msg in (({}, "required"), ({"TENANTGUARD_DATABASE_URL": "x"}, "TENANTGUARD_JWT_SECRET"), ({**ok, "TENANTGUARD_JWT_SECRET": "short"}, "32"),
                     ({**ok, "TENANTGUARD_JWT_SECRET": "a" * 40}, "predictable"), ({**ok, "TENANTGUARD_JWT_SECRET": "changeme" * 5}, "predictable")):
        with pytest.raises(SettingsError, match=msg):
            from_env(env)
    with pytest.raises(SettingsError, match="jwt_ttl_s"):
        validate(Settings(database_url="x", jwt_secret=SECRET, jwt_ttl_s=10))


def test_entrypoint_refuses_to_start_without_a_strong_secret(monkeypatch):
    from tenantguard.entrypoint import create
    for k in ("TENANTGUARD_DATABASE_URL", "TENANTGUARD_JWT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SettingsError, match="required"):
        create()
    monkeypatch.setenv("TENANTGUARD_DATABASE_URL", "postgresql://x")
    monkeypatch.setenv("TENANTGUARD_JWT_SECRET", "short")
    with pytest.raises(SettingsError, match="32"):
        create()
