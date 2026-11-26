"""Test fixtures. The tests run against a REAL PostgreSQL: row-level security cannot be tested with a mock.

Where the server comes from, in this order:
  1. TENANTGUARD_TEST_ADMIN_DSN  - an existing server (used in CI with a service container); a superuser DSN to the 'postgres' database.
  2. a throw-away cluster started with initdb/pg_ctl from PG_BIN, PATH or the usual install locations, on a free port, removed afterwards.
"""
import importlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _pg_bin():
    explicit = os.environ.get("PG_BIN")
    if explicit:
        return Path(explicit)
    found = shutil.which("pg_ctl")
    if found:
        return Path(found).parent
    exe = "pg_ctl.exe" if os.name == "nt" else "pg_ctl"
    for base in (Path("C:/Program Files/PostgreSQL"), Path("/usr/lib/postgresql")):
        if base.exists():
            for v in sorted(base.iterdir(), reverse=True):
                if (v / "bin" / exe).exists():
                    return v / "bin"
    return None


def _import_psycopg():
    """psycopg's bundled C wrapper is an unsigned DLL; Windows app-control policies can block it. Then fall back to psycopg's pure-Python
    implementation, which loads the signed libpq of a PostgreSQL installation (PG_BIN) instead."""
    try:
        return importlib.import_module("psycopg")
    except ImportError:
        for name in [m for m in sys.modules if m == "psycopg" or m.startswith("psycopg.") or m.startswith("psycopg_")]:
            del sys.modules[name]
        os.environ["PSYCOPG_IMPL"] = "python"
        b = _pg_bin()
        if b:
            os.environ["PATH"] = f"{b}{os.pathsep}{os.environ['PATH']}"
            if hasattr(os, "add_dll_directory"):
                os.add_dll_directory(str(b))
        return importlib.import_module("psycopg")


psycopg = _import_psycopg()


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)
    assert r.returncode == 0, f"{cmd[0]} failed: {(r.stderr or r.stdout)[-600:]}"
    return r


@pytest.fixture(scope="session")
def server():
    """-> (host, port, admin_user, admin_password, psql_path)"""
    dsn = os.environ.get("TENANTGUARD_TEST_ADMIN_DSN")
    b = _pg_bin()
    psql = shutil.which("psql") or (str(b / ("psql.exe" if os.name == "nt" else "psql")) if b else None)
    assert psql, "psql not found (set PG_BIN)"
    if dsn:
        from urllib.parse import urlparse
        u = urlparse(dsn)
        os.environ.setdefault("PGPASSWORD", u.password or "")
        yield (u.hostname, u.port or 5432, u.username, u.password or "", psql)
        return
    assert b, "no PostgreSQL binaries found: set PG_BIN or TENANTGUARD_TEST_ADMIN_DSN"
    tmp = Path(tempfile.mkdtemp(prefix="tg_pg_"))
    port = _free_port()
    _run([str(b / "initdb"), "-D", str(tmp / "data"), "-U", "postgres", "--auth=trust", "-E", "UTF8", "--locale=C"])
    # stdout/stderr go to DEVNULL: the server process inherits them and a captured pipe would keep this call waiting forever
    subprocess.run([str(b / "pg_ctl"), "-D", str(tmp / "data"), "-o", f"-p {port} -c listen_addresses=127.0.0.1", "-l", str(tmp / "server.log"), "-w", "start"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    try:
        yield ("127.0.0.1", port, "postgres", "", psql)
    finally:
        subprocess.run([str(b / "pg_ctl"), "-D", str(tmp / "data"), "-m", "fast", "-w", "stop"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)


APP_PASSWORD = "tg-test-password"


@pytest.fixture(scope="session")
def app_dsn(server):
    host, port, user, pw, psql = server
    name = f"tg_test_{uuid.uuid4().hex[:8]}"
    env = {**os.environ, "PGPASSWORD": pw}
    base = [psql, "-X", "-q", "-h", host, "-p", str(port), "-U", user]
    _run(base + ["-d", "postgres", "-c", f"CREATE DATABASE {name}"], env=env)
    _run(base + ["-d", name, "-v", "ON_ERROR_STOP=1", "-v", f"app_password='{APP_PASSWORD}'", "-f", str(ROOT / "db" / "schema.sql")], env=env)
    yield f"postgresql://tg_app:{APP_PASSWORD}@{host}:{port}/{name}"
    subprocess.run(base + ["-d", "postgres", "-c", f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"], env=env, capture_output=True)


@pytest.fixture(scope="session")
def admin_dsn(server, app_dsn):
    """Superuser connection to the same test database (to check things the application role cannot)."""
    host, port, user, pw, _ = server
    return f"postgresql://{user}{':' + pw if pw else ''}@{host}:{port}/{app_dsn.rsplit('/', 1)[1]}"


@pytest.fixture()
def settings(app_dsn):
    from tenantguard.settings import Settings
    return Settings(database_url=app_dsn, jwt_secret="test-" + uuid.uuid4().hex + uuid.uuid4().hex, signup_enabled=True, pool_max_size=4)


@pytest.fixture()
def db(settings):
    from tenantguard.db import Database
    d = Database(settings.database_url, max_size=4)
    yield d
    d.close()


@pytest.fixture()
def client(settings, db):
    from fastapi.testclient import TestClient
    from tenantguard.app import create_app
    with TestClient(create_app(settings, db)) as c:
        yield c


class Ctx:
    def __init__(self, name, email, password, tenant_id, user_id, token):
        self.name, self.email, self.password, self.tenant_id, self.user_id, self.token = name, email, password, uuid.UUID(tenant_id), uuid.UUID(user_id), token
        self.h = {"Authorization": f"Bearer {token}"}


def login(client, email, password):
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture()
def tenant(client):
    """A fresh tenant with its admin, logged in. Tenant names are unique per call, so tests never depend on a clean database."""
    def make(name=None):
        n = name or f"t{uuid.uuid4().hex[:10]}"
        email, pw = f"admin@{n}.test", "correct horse battery"
        r = client.post("/tenants", json={"name": n, "admin_email": email, "password": pw})
        assert r.status_code == 201, r.text
        return Ctx(n, email, pw, r.json()["tenant_id"], r.json()["admin_user_id"], login(client, email, pw))
    return make
