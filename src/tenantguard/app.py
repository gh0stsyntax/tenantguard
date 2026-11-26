"""The API. Tenants never come from a request body: the tenant is taken from the verified token, and the database enforces it (see db/schema.sql)."""
from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from psycopg import errors as pgerr
from pydantic import BaseModel, ConfigDict, StringConstraints

from . import security
from .db import Database
from .settings import Settings, validate

Email = Annotated[str, StringConstraints(pattern=r"^[^@\s]+@[^@\s]+$", max_length=254)]
Password = Annotated[str, StringConstraints(min_length=12, max_length=200)]
Title = Annotated[str, StringConstraints(min_length=1, max_length=200)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")        # a request that tries to send tenant_id (or anything unknown) is a 422, not silently ignored


class SignupIn(Strict):
    name: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    admin_email: Email
    password: Password


class LoginIn(Strict):
    email: Email
    password: Annotated[str, StringConstraints(min_length=1, max_length=200)]


class ItemIn(Strict):
    title: Title
    body: Annotated[str, StringConstraints(max_length=10000)] = ""


class ItemPatch(Strict):
    title: Title | None = None
    body: Annotated[str, StringConstraints(max_length=10000)] | None = None


class UserIn(Strict):
    email: Email
    password: Password
    role: Annotated[str, StringConstraints(pattern=r"^(admin|member)$")] = "member"


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: str


class LoginThrottle:
    """Per-email failure counter (in memory: one process). Locks an email out for the rest of the window after too many failures."""

    def __init__(self, max_failures: int, window_s: int):
        self.max, self.window, self._lock, self._fails = max_failures, window_s, threading.Lock(), {}

    def blocked(self, email: str) -> bool:
        with self._lock:
            now = time.monotonic()
            hits = [t for t in self._fails.get(email.lower(), []) if now - t < self.window]
            self._fails[email.lower()] = hits
            return len(hits) >= self.max

    def fail(self, email: str) -> None:
        with self._lock:
            self._fails.setdefault(email.lower(), []).append(time.monotonic())

    def clear(self, email: str) -> None:
        with self._lock:
            self._fails.pop(email.lower(), None)


def create_app(settings: Settings, db: Database | None = None) -> FastAPI:
    validate(settings)
    app = FastAPI(title="tenantguard", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)      # no public schema/docs endpoints by default
    app.state.db = db or Database(settings.database_url, settings.pool_max_size)
    app.state.settings = settings
    throttle = LoginThrottle(settings.login_max_failures, settings.login_window_s)

    def audit(conn, p: Principal, action: str, detail: dict | None = None) -> None:
        conn.execute("INSERT INTO audit_log (tenant_id, user_id, action, detail) VALUES (%s, %s, %s, %s::jsonb)", (p.tenant_id, p.user_id, action, json.dumps(detail or {})))

    def principal(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "authentication required")
        try:
            claims = security.read_token(settings.jwt_secret, authorization[7:].strip())
        except security.InvalidToken:
            raise HTTPException(401, "invalid or expired token") from None
        with request.app.state.db.tenant_tx(claims.tenant_id) as c:
            row = c.execute("SELECT role FROM users WHERE id = %s", (claims.user_id,)).fetchone()
        if not row:                                  # deleted user, or a token naming a tenant the user does not belong to
            raise HTTPException(401, "invalid or expired token")
        return Principal(claims.user_id, claims.tenant_id, row["role"])        # role from the DATABASE, not from the token

    def admin(p: Principal = Depends(principal)) -> Principal:
        if p.role != "admin":
            raise HTTPException(403, "admin role required")
        return p

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    # ---- tenants and login ---------------------------------------------------------------------------------------------------------
    @app.post("/tenants", status_code=201)
    def create_tenant(body: SignupIn, request: Request):
        if not settings.signup_enabled:
            raise HTTPException(404, "not found")
        try:
            with request.app.state.db.anonymous() as c:
                row = c.execute("SELECT * FROM tg_create_tenant(%s, %s, %s)", (body.name, body.admin_email, security.hash_password(body.password))).fetchone()
        except pgerr.UniqueViolation:
            raise HTTPException(409, "tenant name or email already exists") from None
        return {"tenant_id": str(row["tenant_id"]), "admin_user_id": str(row["user_id"])}

    @app.post("/auth/login")
    def login(body: LoginIn, request: Request):
        if throttle.blocked(body.email):
            raise HTTPException(429, "too many failed attempts, try again later")
        with request.app.state.db.anonymous() as c:
            row = c.execute("SELECT * FROM tg_login_lookup(%s)", (body.email,)).fetchone()
        ok = security.verify_password(body.password, row["password_hash"] if row else security.DUMMY_HASH)      # always one scrypt run, user or not
        if not row or not ok:
            throttle.fail(body.email)
            raise HTTPException(401, "invalid credentials")                                                      # same answer for unknown email and wrong password
        throttle.clear(body.email)
        with request.app.state.db.tenant_tx(row["tenant_id"]) as c:
            audit(c, Principal(row["id"], row["tenant_id"], row["role"]), "auth.login")
        return {"access_token": security.issue_token(settings.jwt_secret, row["id"], row["tenant_id"], settings.jwt_ttl_s), "token_type": "bearer", "expires_in": settings.jwt_ttl_s}

    # ---- items -------------------------------------------------------------------------------------------------------------------------
    @app.get("/items")
    def list_items(request: Request, p: Principal = Depends(principal), limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=100000)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:                  # no WHERE tenant_id: the database filters
            rows = c.execute("SELECT id, author_id, title, body, created_at FROM items ORDER BY created_at DESC, id LIMIT %s OFFSET %s", (limit, offset)).fetchall()
        return [_item(r) for r in rows]

    @app.post("/items", status_code=201)
    def create_item(body: ItemIn, request: Request, p: Principal = Depends(principal)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            r = c.execute("INSERT INTO items (tenant_id, author_id, title, body) VALUES (%s, %s, %s, %s) RETURNING id, author_id, title, body, created_at",
                          (p.tenant_id, p.user_id, body.title, body.body)).fetchone()
            audit(c, p, "item.create", {"id": str(r["id"])})
        return _item(r)

    @app.get("/items/{item_id}")
    def get_item(item_id: uuid.UUID, request: Request, p: Principal = Depends(principal)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            r = c.execute("SELECT id, author_id, title, body, created_at FROM items WHERE id = %s", (item_id,)).fetchone()
        if not r:
            raise HTTPException(404, "not found")                                 # another tenant's item and a missing item look the same
        return _item(r)

    @app.patch("/items/{item_id}")
    def patch_item(item_id: uuid.UUID, body: ItemPatch, request: Request, p: Principal = Depends(principal)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            r = c.execute("SELECT author_id FROM items WHERE id = %s", (item_id,)).fetchone()
            if not r:
                raise HTTPException(404, "not found")
            if p.role != "admin" and r["author_id"] != p.user_id:
                raise HTTPException(403, "members may only change their own items")
            r = c.execute("UPDATE items SET title = coalesce(%s, title), body = coalesce(%s, body) WHERE id = %s RETURNING id, author_id, title, body, created_at",
                          (body.title, body.body, item_id)).fetchone()
            audit(c, p, "item.update", {"id": str(item_id)})
        return _item(r)

    @app.delete("/items/{item_id}", status_code=204)
    def delete_item(item_id: uuid.UUID, request: Request, p: Principal = Depends(principal)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            r = c.execute("SELECT author_id FROM items WHERE id = %s", (item_id,)).fetchone()
            if not r:
                raise HTTPException(404, "not found")
            if p.role != "admin" and r["author_id"] != p.user_id:
                raise HTTPException(403, "members may only delete their own items")
            c.execute("DELETE FROM items WHERE id = %s", (item_id,))
            audit(c, p, "item.delete", {"id": str(item_id)})

    # ---- users (admin) -------------------------------------------------------------------------------------------------------------
    @app.get("/users")
    def list_users(request: Request, p: Principal = Depends(admin)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            rows = c.execute("SELECT id, email, role, created_at FROM users ORDER BY created_at").fetchall()      # never the password hash
        return [{"id": str(r["id"]), "email": r["email"], "role": r["role"], "created_at": r["created_at"].isoformat()} for r in rows]

    @app.post("/users", status_code=201)
    def create_user(body: UserIn, request: Request, p: Principal = Depends(admin)):
        try:
            with request.app.state.db.tenant_tx(p.tenant_id) as c:
                r = c.execute("INSERT INTO users (tenant_id, email, password_hash, role) VALUES (%s, %s, %s, %s) RETURNING id",
                              (p.tenant_id, body.email, security.hash_password(body.password), body.role)).fetchone()
                audit(c, p, "user.create", {"id": str(r["id"]), "role": body.role})
        except pgerr.UniqueViolation:
            raise HTTPException(409, "email already exists") from None
        return {"id": str(r["id"]), "email": body.email, "role": body.role}

    @app.delete("/users/{user_id}", status_code=204)
    def delete_user(user_id: uuid.UUID, request: Request, p: Principal = Depends(admin)):
        if user_id == p.user_id:
            raise HTTPException(400, "you cannot delete yourself")
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            n = c.execute("DELETE FROM users WHERE id = %s", (user_id,)).rowcount
            if not n:
                raise HTTPException(404, "not found")
            audit(c, p, "user.delete", {"id": str(user_id)})

    # ---- audit (admin) -------------------------------------------------------------------------------------------------------------
    @app.get("/audit")
    def read_audit(request: Request, p: Principal = Depends(admin), limit: int = Query(100, ge=1, le=500)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            rows = c.execute("SELECT id, user_id, action, detail, at FROM audit_log ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
        return [{"id": r["id"], "user_id": str(r["user_id"]) if r["user_id"] else None, "action": r["action"], "detail": r["detail"], "at": r["at"].isoformat()} for r in rows]

    @app.get("/audit/verify")
    def verify_audit(request: Request, p: Principal = Depends(admin)):
        with request.app.state.db.tenant_tx(p.tenant_id) as c:
            row = c.execute("SELECT broken_at FROM tg_audit_verify()").fetchone()
        return {"intact": row is None, "broken_at": row["broken_at"] if row else None}

    return app


def _item(r: dict) -> dict:
    return {"id": str(r["id"]), "author_id": str(r["author_id"]), "title": r["title"], "body": r["body"], "created_at": r["created_at"].isoformat()}
