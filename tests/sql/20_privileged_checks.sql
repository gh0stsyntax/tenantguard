-- Run as a superuser after 10_isolation_as_app.sql, on the same database. What only an administrator can check.
\set ON_ERROR_STOP on
\echo == 12. even the table owner is subject to RLS (FORCE ROW LEVEL SECURITY): no tenant context, no rows
SET ROLE tg_owner;
DO $$ BEGIN
    IF (SELECT count(*) FROM items) <> 0 OR (SELECT count(*) FROM users) <> 0 THEN RAISE EXCEPTION 'the owner role bypassed RLS'; END IF;
END $$;
RESET ROLE;

\echo == 13. tampering with the audit log behind the applications back is detected by the chain check
SELECT id AS ta FROM tenants WHERE name = 'tenant-a' \gset
SELECT set_config('app.tenant_id', :'ta', false) \gset a_
SET ROLE tg_app;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM tg_audit_verify()) THEN RAISE EXCEPTION 'chain should be intact before tampering'; END IF; END $$;
RESET ROLE;
ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY;                                 -- an administrator rewriting history ...
UPDATE audit_log SET detail = '{"title":"something else"}' WHERE action = 'item.create';
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
SET ROLE tg_app;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM tg_audit_verify()) THEN RAISE EXCEPTION 'tampering with a row went undetected'; END IF;
END $$;
RESET ROLE;

\echo == 14. deleting a middle link is detected too
ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY;
UPDATE audit_log SET detail = '{"title":"a-one"}' WHERE action = 'item.create';       -- undo check 13
DELETE FROM audit_log WHERE action = 'item.create';
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
SET ROLE tg_app;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM tg_audit_verify()) THEN RAISE EXCEPTION 'a removed link went undetected'; END IF;
END $$;
RESET ROLE;

\echo == 15. the two cross-tenant functions are not executable by arbitrary roles
DO $$ BEGIN
    IF has_function_privilege('public', 'tg_login_lookup(text)', 'EXECUTE') OR has_function_privilege('public', 'tg_create_tenant(text,text,text)', 'EXECUTE') THEN
        RAISE EXCEPTION 'SECURITY DEFINER functions are executable by PUBLIC';
    END IF;
    IF NOT has_function_privilege('tg_app', 'tg_login_lookup(text)', 'EXECUTE') THEN RAISE EXCEPTION 'tg_app lost its login lookup'; END IF;
END $$;
\echo ALL PRIVILEGED CHECKS PASSED
