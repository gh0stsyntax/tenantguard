"""API behaviour against a real PostgreSQL. Each test is one way tenants could be mixed up, or one way a request could be abused."""
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import jwt
import psycopg
import pytest

from conftest import login
from tenantguard import security
from tenantguard.app import create_app
from tenantguard.db import Database


def item(client, ctx, title="hello", body=""):
    r = client.post("/items", headers=ctx.h, json={"title": title, "body": body})
    assert r.status_code == 201, r.text
    return r.json()


# ------------------------------------------------------------------------------------------------------- sign-up and login
def test_signup_is_off_unless_switched_on(settings, db):
    from dataclasses import replace
    from fastapi.testclient import TestClient
    with TestClient(create_app(replace(settings, signup_enabled=False), db)) as c:
        r = c.post("/tenants", json={"name": "x", "admin_email": "a@x.test", "password": "correct horse battery"})
        assert r.status_code == 404


def test_signup_login_roundtrip_and_no_secrets_in_responses(client, tenant):
    t = tenant()
    r = client.post("/auth/login", json={"email": t.email, "password": t.password})
    assert r.status_code == 200 and r.json()["token_type"] == "bearer" and "hash" not in r.text and "scrypt" not in r.text
    claims = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
    assert claims["tid"] == str(t.tenant_id) and claims["sub"] == str(t.user_id)
    assert client.get("/users", headers=t.h).json()[0].keys() == {"id", "email", "role", "created_at"}            # no password_hash, ever


def test_duplicate_tenant_name_and_email_are_conflicts(client, tenant):
    t = tenant()
    again = client.post("/tenants", json={"name": t.name, "admin_email": "other@x.test", "password": "correct horse battery"})
    same_mail = client.post("/tenants", json={"name": "fresh-" + uuid.uuid4().hex[:6], "admin_email": t.email.upper(), "password": "correct horse battery"})
    assert again.status_code == 409 and same_mail.status_code == 409


def test_unknown_email_and_wrong_password_look_identical_and_both_cost_a_hash(client, tenant, monkeypatch):
    t = tenant()
    calls = []
    real = security.verify_password
    monkeypatch.setattr(security, "verify_password", lambda p, h: (calls.append(h), real(p, h))[1])
    a = client.post("/auth/login", json={"email": t.email, "password": "wrong password!"})
    b = client.post("/auth/login", json={"email": "nobody@nowhere.test", "password": "wrong password!"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (401, {"detail": "invalid credentials"})
    assert len(calls) == 2 and calls[1] == security.DUMMY_HASH                  # the unknown user was checked against the dummy hash


def test_login_lockout_after_repeated_failures_even_for_the_right_password(client, tenant):
    t, other = tenant(), tenant()
    for _ in range(5):
        assert client.post("/auth/login", json={"email": t.email, "password": "nope nope nope"}).status_code == 401
    assert client.post("/auth/login", json={"email": t.email, "password": t.password}).status_code == 429
    assert client.post("/auth/login", json={"email": other.email, "password": other.password}).status_code == 200       # another account is unaffected


def test_password_must_be_at_least_12_characters(client, tenant):
    r = client.post("/tenants", json={"name": "short-" + uuid.uuid4().hex[:6], "admin_email": "a@short.test", "password": "elevenchars"})
    assert r.status_code == 422
    t = tenant()
    assert client.post("/users", headers=t.h, json={"email": "m@x.test", "password": "short"}).status_code == 422


# ------------------------------------------------------------------------------------------------------- tokens
@pytest.mark.parametrize("header", [None, "", "Bearer", "Bearer ", "Basic abc", "Bearer a.b.c", "bearer not-a-token"])
def test_missing_or_malformed_authorization_is_401(client, header):
    r = client.get("/items", headers={} if header is None else {"Authorization": header})
    assert r.status_code == 401


def test_forged_expired_and_foreign_tokens_are_rejected(client, tenant, settings):
    t = tenant()
    good = {"iss": "tenantguard", "sub": str(t.user_id), "tid": str(t.tenant_id), "iat": int(time.time()), "exp": int(time.time()) + 600}
    cases = {"wrong secret": jwt.encode(good, "w" * 48, algorithm="HS256"),
             "alg none": jwt.encode(good, None, algorithm="none"),
             "expired": jwt.encode({**good, "exp": int(time.time()) - 5}, settings.jwt_secret, algorithm="HS256"),
             "no exp": jwt.encode({k: v for k, v in good.items() if k != "exp"}, settings.jwt_secret, algorithm="HS256"),
             "tampered": security.issue_token(settings.jwt_secret, t.user_id, t.tenant_id, 60)[:-4] + "AAAA"}
    for name, tok in cases.items():
        assert client.get("/items", headers={"Authorization": f"Bearer {tok}"}).status_code == 401, name
    assert client.get("/items", headers=t.h).status_code == 200


def test_token_naming_another_tenant_is_useless_even_with_a_valid_signature(client, tenant, settings):
    """Simulates a bug or a leaked signing key: the token claims tenant B for a user of tenant A. The database does not know that user in B."""
    a, b = tenant(), tenant()
    item(client, b, "b-secret")
    forged = security.issue_token(settings.jwt_secret, a.user_id, b.tenant_id, 60)
    assert client.get("/items", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_token_of_a_deleted_user_stops_working_immediately(client, tenant):
    t = tenant()
    m = client.post("/users", headers=t.h, json={"email": f"m@{t.name}.test", "password": "member password 1"}).json()
    mtok = login(client, f"m@{t.name}.test", "member password 1")
    assert client.get("/items", headers={"Authorization": f"Bearer {mtok}"}).status_code == 200
    assert client.delete(f"/users/{m['id']}", headers=t.h).status_code == 204
    assert client.get("/items", headers={"Authorization": f"Bearer {mtok}"}).status_code == 401


# ------------------------------------------------------------------------------------------------------- items and tenant isolation
def test_item_crud_and_pagination(client, tenant):
    t = tenant()
    ids = [item(client, t, f"n{i}")["id"] for i in range(5)]
    assert [i["title"] for i in client.get("/items?limit=2", headers=t.h).json()] == ["n4", "n3"]                 # newest first
    assert len(client.get("/items?limit=2&offset=4", headers=t.h).json()) == 1
    assert client.patch(f"/items/{ids[0]}", headers=t.h, json={"title": "renamed"}).json()["title"] == "renamed"
    assert client.get(f"/items/{ids[0]}", headers=t.h).json()["title"] == "renamed"
    assert client.delete(f"/items/{ids[0]}", headers=t.h).status_code == 204
    assert client.get(f"/items/{ids[0]}", headers=t.h).status_code == 404 and len(client.get("/items", headers=t.h).json()) == 4


@pytest.mark.parametrize("path,body", [("/items", {"title": ""}), ("/items", {"title": "x" * 201}), ("/items", {"title": "ok", "body": "x" * 10001}),
                                       ("/items", {"title": "ok", "tenant_id": str(uuid.uuid4())}), ("/items", {"title": "ok", "author_id": str(uuid.uuid4())}),
                                       ("/items", {"title": "ok", "unknown": 1}), ("/items", {})])
def test_invalid_item_input_is_422_and_tenant_id_in_a_body_is_refused(client, tenant, path, body):
    assert client.post(path, headers=tenant().h, json=body).status_code == 422


@pytest.mark.parametrize("query", ["limit=0", "limit=101", "limit=-1", "offset=-1", "limit=abc"])
def test_pagination_bounds(client, tenant, query):
    assert client.get(f"/items?{query}", headers=tenant().h).status_code == 422


def test_tenants_cannot_see_or_change_each_others_items(client, tenant):
    a, b = tenant(), tenant()
    secret = item(client, a, "a-secret", "only for A")
    mine = item(client, b, "b-item")
    assert [i["title"] for i in client.get("/items", headers=b.h).json()] == ["b-item"]
    assert client.get(f"/items/{secret['id']}", headers=b.h).status_code == 404
    assert client.patch(f"/items/{secret['id']}", headers=b.h, json={"title": "hacked"}).status_code == 404
    assert client.delete(f"/items/{secret['id']}", headers=b.h).status_code == 404            # 404, not 403: existence is not revealed
    assert client.get(f"/items/{secret['id']}", headers=a.h).json()["title"] == "a-secret"
    assert client.get(f"/items/{mine['id']}", headers=a.h).status_code == 404


def test_the_database_enforces_isolation_even_if_the_code_forgets_the_tenant(db, client, tenant):
    """Simulates a buggy endpoint: queries without a tenant, and a write with another tenant's id. Row-level security must stop both."""
    a, b = tenant(), tenant()
    item(client, a, "a-item")
    with db.anonymous() as c:                                                                  # no tenant set: the 'forgot the filter' bug
        assert c.execute("SELECT count(*) AS n FROM items").fetchone()["n"] == 0
        assert c.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db.tenant_tx(a.tenant_id) as c:                                                  # a write that names tenant B while acting as A
            c.execute("INSERT INTO items (tenant_id, author_id, title) VALUES (%s, %s, 'planted')", (b.tenant_id, b.user_id))
    with db.tenant_tx(b.tenant_id) as c:
        assert c.execute("SELECT count(*) AS n FROM items WHERE title = 'planted'").fetchone()["n"] == 0


def test_a_pooled_connection_never_carries_a_tenant_over(settings, tenant):
    one = Database(settings.database_url, max_size=1)                                         # one connection, reused by everything
    try:
        t = tenant()
        with one.tenant_tx(t.tenant_id) as c:
            assert c.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 1
        with one.pool.connection() as c:                                                      # the same connection again, no tenant set
            assert c.execute("SELECT nullif(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None
            assert c.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0
        with pytest.raises(RuntimeError):                                                      # an aborted request must not leak it either
            with one.tenant_tx(t.tenant_id) as c:
                raise RuntimeError("request failed half-way")
        with one.pool.connection() as c:
            assert c.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0
    finally:
        one.close()


def test_concurrent_requests_across_tenants_never_mix(client, tenant):
    a, b = tenant(), tenant()
    errors = []

    def work(args):
        who, tag, n = args
        try:
            r = client.post("/items", headers=who.h, json={"title": f"{tag}-{n}"})
            assert r.status_code == 201
            seen = client.get("/items?limit=100", headers=who.h).json()
            assert all(i["title"].startswith(tag) for i in seen), f"{tag} saw foreign rows"
        except Exception as e:                                                                # noqa: BLE001
            errors.append(repr(e))
    jobs = [(a if i % 2 == 0 else b, "A" if i % 2 == 0 else "B", i) for i in range(48)]
    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(work, jobs))
    assert errors == []
    assert len(client.get("/items?limit=100", headers=a.h).json()) == 24 and len(client.get("/items?limit=100", headers=b.h).json()) == 24


def test_hostile_text_is_stored_and_returned_as_text(client, tenant):
    t = tenant()
    evil = "'; DROP TABLE items; --"
    created = item(client, t, evil, "<script>alert(1)</script>")
    assert client.get(f"/items/{created['id']}", headers=t.h).json()["title"] == evil
    assert len(client.get("/items", headers=t.h).json()) == 1                                  # the table is still there


# ------------------------------------------------------------------------------------------------------- roles
def test_roles_members_cannot_administer_and_cannot_touch_others_items(client, tenant):
    t = tenant()
    mail = f"m@{t.name}.test"
    assert client.post("/users", headers=t.h, json={"email": mail, "password": "member password 1"}).status_code == 201
    assert client.post("/users", headers=t.h, json={"email": mail.upper(), "password": "member password 1"}).status_code == 409
    m = {"Authorization": f"Bearer {login(client, mail, 'member password 1')}"}
    assert client.get("/users", headers=m).status_code == 403
    assert client.post("/users", headers=m, json={"email": f"x@{t.name}.test", "password": "member password 1"}).status_code == 403
    assert client.get("/audit", headers=m).status_code == 403 and client.get("/audit/verify", headers=m).status_code == 403
    admins_item = item(client, t, "admin's")
    mine = client.post("/items", headers=m, json={"title": "member's"}).json()
    assert client.patch(f"/items/{admins_item['id']}", headers=m, json={"title": "x"}).status_code == 403
    assert client.delete(f"/items/{admins_item['id']}", headers=m).status_code == 403
    assert client.patch(f"/items/{mine['id']}", headers=m, json={"title": "mine, edited"}).status_code == 200
    assert client.patch(f"/items/{mine['id']}", headers=t.h, json={"title": "edited by admin"}).status_code == 200    # an admin may change any item of the tenant


def test_admin_cannot_delete_themselves_and_cannot_reach_other_tenants_users(client, tenant):
    a, b = tenant(), tenant()
    assert client.delete(f"/users/{a.user_id}", headers=a.h).status_code == 400
    assert client.delete(f"/users/{b.user_id}", headers=a.h).status_code == 404
    assert client.get("/users", headers=b.h).json()[0]["id"] == str(b.user_id)


# ------------------------------------------------------------------------------------------------------- audit
def test_audit_records_actions_per_tenant_and_the_chain_verifies(client, tenant):
    a, b = tenant(), tenant()
    created = item(client, a, "x")
    client.patch(f"/items/{created['id']}", headers=a.h, json={"body": "y"})
    client.delete(f"/items/{created['id']}", headers=a.h)
    actions = [e["action"] for e in reversed(client.get("/audit", headers=a.h).json())]
    assert actions == ["auth.login", "item.create", "item.update", "item.delete"]
    assert [e["action"] for e in client.get("/audit", headers=b.h).json()] == ["auth.login"]      # B sees only its own trail
    assert client.get("/audit/verify", headers=a.h).json() == {"intact": True, "broken_at": None}


def test_the_application_role_cannot_rewrite_the_audit_log(client, tenant, db):
    t = tenant()
    for sql in ("UPDATE audit_log SET action = 'nothing'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with db.tenant_tx(t.tenant_id) as c:
                c.execute(sql)
    assert client.get("/audit/verify", headers=t.h).json()["intact"] is True


def test_tampering_by_an_administrator_is_detected(client, tenant, admin_dsn):
    t = tenant()
    item(client, t, "x")
    item(client, t, "y")
    with psycopg.connect(admin_dsn, autocommit=True) as c:                                     # a database administrator, bypassing the application
        c.execute("ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY")
        c.execute("UPDATE audit_log SET detail = '{\"id\": \"forged\"}'::jsonb WHERE tenant_id = %s AND action = 'item.create' AND id = (SELECT min(id) FROM audit_log WHERE tenant_id = %s AND action = 'item.create')",
                  (t.tenant_id, t.tenant_id))
        c.execute("ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY")
    v = client.get("/audit/verify", headers=t.h).json()
    assert v["intact"] is False and isinstance(v["broken_at"], int)


# ------------------------------------------------------------------------------------------------------- misc
def test_health_endpoint_and_no_public_schema_or_docs(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_login_throttle_is_thread_safe_and_per_email():
    from tenantguard.app import LoginThrottle
    th = LoginThrottle(5, 60)
    ts = [threading.Thread(target=lambda: [th.fail("A@x.test") for _ in range(3)]) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert th.blocked("a@x.test") and not th.blocked("b@x.test")                              # case-insensitive, counted across threads
    th.clear("a@x.test")
    assert not th.blocked("a@x.test")
