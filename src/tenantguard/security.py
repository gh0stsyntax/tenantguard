"""Password hashing (scrypt, standard library) and access tokens (HS256 JWT with every claim required)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
import uuid
from dataclasses import dataclass

import jwt

ISSUER = "tenantguard"
_N, _R, _P = 2 ** 15, 8, 1                       # scrypt cost: ~32 MiB, tens of milliseconds
_MAXMEM = 64 * 1024 * 1024


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def hash_password(password: str, *, n: int = _N) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=_R, p=_P, maxmem=_MAXMEM, dklen=32)
    return f"scrypt${n}${_R}${_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time comparison. Malformed stored values simply fail - they never raise."""
    try:
        scheme, n, r, p, salt, dk = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(dk)
        got = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), maxmem=_MAXMEM, dklen=len(expected))
        return hmac.compare_digest(got, expected)
    except (ValueError, TypeError):
        return False


# Verified against when the email is unknown, so "no such user" costs the same time as "wrong password" (no user enumeration by timing).
DUMMY_HASH = hash_password("tenantguard-dummy-password-never-valid")


@dataclass(frozen=True)
class Claims:
    user_id: uuid.UUID
    tenant_id: uuid.UUID


def issue_token(secret: str, user_id: uuid.UUID, tenant_id: uuid.UUID, ttl_s: int, now: float | None = None) -> str:
    t = int(now if now is not None else time.time())
    return jwt.encode({"iss": ISSUER, "sub": str(user_id), "tid": str(tenant_id), "iat": t, "exp": t + ttl_s, "jti": str(uuid.uuid4())}, secret, algorithm="HS256")


class InvalidToken(Exception):
    pass


def read_token(secret: str, token: str) -> Claims:
    """Only HS256, issuer must match, exp/iat/iss/sub/tid are required. The role is NOT taken from the token (the database is asked on every request)."""
    try:
        data = jwt.decode(token, secret, algorithms=["HS256"], issuer=ISSUER, options={"require": ["exp", "iat", "iss", "sub", "tid"]})
        return Claims(user_id=uuid.UUID(data["sub"]), tenant_id=uuid.UUID(data["tid"]))
    except (jwt.PyJWTError, ValueError, KeyError, TypeError) as e:
        raise InvalidToken(type(e).__name__) from None
