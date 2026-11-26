-- tenantguard: multi-tenant schema where the DATABASE enforces tenant isolation (row-level security), not just the application.
--
-- Run once as a superuser (roles are created here); in production the object part would run as tg_owner.
--   psql -v ON_ERROR_STOP=1 -v app_password="'change-me'" -f db/schema.sql
--
-- Roles
--   tg_owner  owns the tables. NOLOGIN. Subject to RLS too (FORCE ROW LEVEL SECURITY), so even a leaked owner session cannot read across tenants by accident.
--   tg_auth   NOLOGIN, BYPASSRLS, owns the two SECURITY DEFINER functions below - the ONLY place that may look across tenants (login lookup, tenant bootstrap).
--   tg_app    what the API connects as. LOGIN, no BYPASSRLS, no superuser, no DDL, no UPDATE/DELETE on the audit log.

\if :{?app_password}
\else
\set app_password '''dev-only-password'''
\endif

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tg_owner') THEN CREATE ROLE tg_owner NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tg_auth')  THEN CREATE ROLE tg_auth NOLOGIN BYPASSRLS; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tg_app')   THEN CREATE ROLE tg_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE; END IF;
END $$;
ALTER ROLE tg_app PASSWORD :app_password;

CREATE EXTENSION IF NOT EXISTS pgcrypto;                       -- gen_random_uuid() is built in since PG13; kept for older servers

-- The current tenant for this transaction. NULL (nothing set) matches no row: the policies fail CLOSED.
CREATE OR REPLACE FUNCTION tg_tenant() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE TABLE IF NOT EXISTS tenants (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email         text NOT NULL CHECK (email ~ '^[^@\s]+@[^@\s]+$' AND length(email) <= 254),
    password_hash text NOT NULL,
    role          text NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique ON users (lower(email));      -- global: login finds the tenant from the email

CREATE TABLE IF NOT EXISTS items (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    author_id  uuid NOT NULL REFERENCES users(id),
    title      text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    body       text NOT NULL DEFAULT '' CHECK (length(body) <= 10000),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS items_tenant_created ON items (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id         bigserial PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id    uuid,
    action     text NOT NULL CHECK (length(action) <= 80),
    detail     jsonb NOT NULL DEFAULT '{}',
    at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    prev_hash  text NOT NULL,
    hash       text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_tenant_id ON audit_log (tenant_id, id);

-- Hash chain per tenant, computed by the database so the application cannot forge or skip a link. One writer per tenant at a time.
CREATE OR REPLACE FUNCTION tg_audit_chain() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE last_hash text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 0));
    SELECT hash INTO last_hash FROM audit_log WHERE tenant_id = NEW.tenant_id ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := coalesce(last_hash, repeat('0', 64));
    NEW.hash := encode(sha256(convert_to(NEW.prev_hash || '|' || NEW.tenant_id::text || '|' || coalesce(NEW.user_id::text, '') || '|' || NEW.action || '|' ||
                                         NEW.detail::text || '|' || NEW.at::text, 'UTF8')), 'hex');
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS audit_chain ON audit_log;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION tg_audit_chain();

-- Verification: returns the id of the first broken link per tenant (none = intact). Read-only, runs under RLS like everything else.
CREATE OR REPLACE FUNCTION tg_audit_verify() RETURNS TABLE (broken_at bigint) LANGUAGE sql STABLE AS $$
    SELECT id FROM (
        SELECT id, prev_hash, hash,
               lag(hash) OVER (ORDER BY id) AS expected_prev,
               encode(sha256(convert_to(prev_hash || '|' || tenant_id::text || '|' || coalesce(user_id::text, '') || '|' || action || '|' || detail::text || '|' || at::text, 'UTF8')), 'hex') AS recomputed
        FROM audit_log WHERE tenant_id = tg_tenant()) a
    WHERE hash <> recomputed OR prev_hash <> coalesce(expected_prev, repeat('0', 64))
    ORDER BY id LIMIT 1 $$;

-- ---- row-level security --------------------------------------------------------------------------------------------------------------------------
ALTER TABLE tenants   ENABLE ROW LEVEL SECURITY;  ALTER TABLE tenants   FORCE ROW LEVEL SECURITY;
ALTER TABLE users     ENABLE ROW LEVEL SECURITY;  ALTER TABLE users     FORCE ROW LEVEL SECURITY;
ALTER TABLE items     ENABLE ROW LEVEL SECURITY;  ALTER TABLE items     FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;  ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_self ON tenants;   CREATE POLICY tenant_self ON tenants FOR SELECT USING (id = tg_tenant());
DROP POLICY IF EXISTS users_isolation ON users; CREATE POLICY users_isolation ON users FOR ALL USING (tenant_id = tg_tenant()) WITH CHECK (tenant_id = tg_tenant());
DROP POLICY IF EXISTS items_isolation ON items; CREATE POLICY items_isolation ON items FOR ALL USING (tenant_id = tg_tenant()) WITH CHECK (tenant_id = tg_tenant());
DROP POLICY IF EXISTS audit_read ON audit_log;   CREATE POLICY audit_read ON audit_log FOR SELECT USING (tenant_id = tg_tenant());
DROP POLICY IF EXISTS audit_append ON audit_log; CREATE POLICY audit_append ON audit_log FOR INSERT WITH CHECK (tenant_id = tg_tenant());

-- ---- ownership and privileges: least privilege --------------------------------------------------------------------------------------------------
ALTER TABLE tenants OWNER TO tg_owner;  ALTER TABLE users OWNER TO tg_owner;  ALTER TABLE items OWNER TO tg_owner;  ALTER TABLE audit_log OWNER TO tg_owner;
ALTER SEQUENCE audit_log_id_seq OWNER TO tg_owner;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO tg_owner, tg_app, tg_auth;     -- tg_owner too: foreign-key checks run as the owner of the referenced table
GRANT SELECT ON tenants TO tg_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, items TO tg_app;
GRANT SELECT, INSERT ON audit_log TO tg_app;                  -- append-only: no UPDATE, no DELETE, no TRUNCATE
GRANT USAGE ON SEQUENCE audit_log_id_seq TO tg_app;
GRANT SELECT ON users TO tg_auth;                             -- tg_auth may read across tenants, only through the functions below
GRANT SELECT, INSERT ON tenants TO tg_auth;
GRANT INSERT ON users TO tg_auth;

-- ---- the only two operations that must cross tenants ---------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION tg_login_lookup(p_email text) RETURNS TABLE (id uuid, tenant_id uuid, password_hash text, role text)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS
$$ SELECT u.id, u.tenant_id, u.password_hash, u.role FROM users u WHERE lower(u.email) = lower(p_email) $$;

CREATE OR REPLACE FUNCTION tg_create_tenant(p_name text, p_admin_email text, p_admin_hash text) RETURNS TABLE (tenant_id uuid, user_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE t uuid; u uuid;
BEGIN
    INSERT INTO tenants (name) VALUES (p_name) RETURNING id INTO t;
    INSERT INTO users (tenant_id, email, password_hash, role) VALUES (t, p_admin_email, p_admin_hash, 'admin') RETURNING id INTO u;
    RETURN QUERY SELECT t, u;
END $$;

ALTER FUNCTION tg_login_lookup(text) OWNER TO tg_auth;
ALTER FUNCTION tg_create_tenant(text, text, text) OWNER TO tg_auth;
ALTER FUNCTION tg_audit_chain() OWNER TO tg_owner;
REVOKE ALL ON FUNCTION tg_login_lookup(text), tg_create_tenant(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tg_login_lookup(text) TO tg_app;
GRANT EXECUTE ON FUNCTION tg_create_tenant(text, text, text) TO tg_app;
GRANT EXECUTE ON FUNCTION tg_tenant(), tg_audit_verify() TO tg_app;
