-- Run as the application role (tg_app), from the repository root. Every check stops the script with an error on failure (ON_ERROR_STOP).
-- Statements that are EXPECTED to fail are run with ON_ERROR_STOP off and then checked by expect.sql (error happened + the right SQLSTATE).
\set ON_ERROR_STOP on
\echo == setup: two tenants, created through the only function allowed to cross tenants
SELECT tenant_id AS ta, user_id AS ua FROM tg_create_tenant('tenant-a', 'alice@a.test', 'hash-a') \gset
SELECT tenant_id AS tb, user_id AS ub FROM tg_create_tenant('tenant-b', 'bob@b.test', 'hash-b') \gset

\echo == 1. fail closed: with NO tenant context nothing is visible, in any table
DO $$ BEGIN
    IF (SELECT count(*) FROM items) <> 0 OR (SELECT count(*) FROM users) <> 0 OR (SELECT count(*) FROM tenants) <> 0 OR (SELECT count(*) FROM audit_log) <> 0 THEN
        RAISE EXCEPTION 'rows visible without a tenant context';
    END IF;
END $$;
\echo    ok - nothing visible without a tenant

\echo == 2. each tenant sees its own rows and only its own
SELECT set_config('app.tenant_id', :'ta', false) AS _ \gset
INSERT INTO items (tenant_id, author_id, title, body) VALUES (:'ta', :'ua', 'a-one', 'secret of A'), (:'ta', :'ua', 'a-two', '');
SELECT set_config('app.tenant_id', :'tb', false) AS _ \gset
INSERT INTO items (tenant_id, author_id, title, body) VALUES (:'tb', :'ub', 'b-one', 'secret of B');
DO $$ BEGIN
    IF (SELECT count(*) FROM items) <> 1 OR (SELECT title FROM items) <> 'b-one' THEN RAISE EXCEPTION 'tenant B sees something other than its own row'; END IF;
    IF (SELECT count(*) FROM users) <> 1 OR (SELECT count(*) FROM tenants) <> 1 THEN RAISE EXCEPTION 'tenant B sees other tenants or users'; END IF;
END $$;
SELECT set_config('app.tenant_id', :'ta', false) AS _ \gset
DO $$ BEGIN
    IF (SELECT count(*) FROM items) <> 2 OR EXISTS (SELECT 1 FROM items WHERE body = 'secret of B') THEN RAISE EXCEPTION 'tenant A sees B''s data'; END IF;
END $$;
\echo    ok - A sees 2 rows, B sees 1, neither sees the other

\echo == 3. writing into another tenant is REFUSED by the policy (WITH CHECK), not just hidden
\set ON_ERROR_STOP off
INSERT INTO items (tenant_id, author_id, title) VALUES (:'tb', :'ub', 'planted');
\set ON_ERROR_STOP on
\set expect_state 42501
\set what 'insert with another tenant''s id is refused (row-level security)'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
INSERT INTO items (tenant_id, author_id, title) VALUES (:'ta', gen_random_uuid(), 'unknown author');
\set ON_ERROR_STOP on
\set expect_state 23503
\set what 'own tenant but unknown author fails on the foreign key (not on RLS)'
\i tests/sql/expect.sql

\echo == 4. update/delete across tenants touch zero rows; moving a row into another tenant is refused
UPDATE items SET title = 'hacked' WHERE body = 'secret of B';
DELETE FROM items WHERE body = 'secret of B';
\set ON_ERROR_STOP off
UPDATE items SET tenant_id = :'tb' WHERE title = 'a-one';
\set ON_ERROR_STOP on
\set expect_state 42501
\set what 'forging tenant_id on an own row is refused'
\i tests/sql/expect.sql
SELECT set_config('app.tenant_id', :'tb', false) AS _ \gset
DO $$ BEGIN
    IF (SELECT title FROM items WHERE body = 'secret of B') <> 'b-one' THEN RAISE EXCEPTION 'B''s row was changed or removed by tenant A'; END IF;
END $$;
\echo    ok - tenant A's UPDATE and DELETE changed nothing of B's

\echo == 5. the transaction-local tenant does not leak to the next transaction (connection-pool reuse)
SELECT set_config('app.tenant_id', '', false) AS _ \gset
BEGIN;
SELECT set_config('app.tenant_id', :'ta', true) AS _ \gset
DO $$ BEGIN IF (SELECT count(*) FROM items) <> 2 THEN RAISE EXCEPTION 'tenant not applied inside the transaction'; END IF; END $$;
COMMIT;
DO $$ BEGIN IF (SELECT count(*) FROM items) <> 0 THEN RAISE EXCEPTION 'tenant context leaked past COMMIT'; END IF; END $$;
BEGIN;
SELECT set_config('app.tenant_id', :'ta', true) AS _ \gset
ROLLBACK;
DO $$ BEGIN IF (SELECT count(*) FROM items) <> 0 THEN RAISE EXCEPTION 'tenant context leaked past ROLLBACK'; END IF; END $$;
\echo    ok - no tenant after COMMIT and after ROLLBACK

\echo == 6. garbage in the tenant setting errors or fails closed, never widens access
SELECT set_config('app.tenant_id', 'not-a-uuid', false) AS _ \gset
\set ON_ERROR_STOP off
SELECT count(*) FROM items;
\set ON_ERROR_STOP on
\set expect_state 22P02
\set what 'a non-uuid tenant setting is rejected'
\i tests/sql/expect.sql
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-000000000000', false) AS _ \gset
DO $$ BEGIN IF (SELECT count(*) FROM items) <> 0 THEN RAISE EXCEPTION 'nil uuid sees rows'; END IF; END $$;
\echo    ok - the nil uuid sees nothing
SELECT set_config('app.tenant_id', :'ta', false) AS _ \gset

\echo == 7. the audit log is append-only for the application and chained by the database
INSERT INTO audit_log (tenant_id, user_id, action, detail) VALUES (:'ta', :'ua', 'login', '{"ip":"203.0.113.7"}');
INSERT INTO audit_log (tenant_id, user_id, action, detail) VALUES (:'ta', :'ua', 'item.create', '{"title":"a-one"}');
INSERT INTO audit_log (tenant_id, user_id, action, detail) VALUES (:'ta', :'ua', 'item.delete', '{}');
DO $$ BEGIN
    IF (SELECT count(*) FROM audit_log) <> 3 THEN RAISE EXCEPTION 'expected 3 audit rows for tenant A'; END IF;
    IF (SELECT prev_hash FROM audit_log ORDER BY id LIMIT 1) <> repeat('0', 64) THEN RAISE EXCEPTION 'first link must start from zeros'; END IF;
    IF (SELECT count(*) FROM audit_log a JOIN audit_log b ON b.id = a.id + 1 WHERE b.prev_hash <> a.hash) <> 0 THEN RAISE EXCEPTION 'chain does not link'; END IF;
    IF EXISTS (SELECT 1 FROM tg_audit_verify()) THEN RAISE EXCEPTION 'an intact chain was reported broken'; END IF;
END $$;
\echo    ok - three linked entries, the chain verifies
\set ON_ERROR_STOP off
UPDATE audit_log SET action = 'nothing happened';
\set ON_ERROR_STOP on
\set expect_state 42501
\set what 'audit UPDATE is denied'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
DELETE FROM audit_log;
\set ON_ERROR_STOP on
\set what 'audit DELETE is denied'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
TRUNCATE audit_log;
\set ON_ERROR_STOP on
\set what 'audit TRUNCATE is denied'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
INSERT INTO audit_log (tenant_id, action, prev_hash, hash) VALUES (:'tb', 'forged', 'x', 'y');
\set ON_ERROR_STOP on
\set what 'an audit entry for another tenant is refused'
\i tests/sql/expect.sql
INSERT INTO audit_log (tenant_id, action, prev_hash, hash) VALUES (:'ta', 'client-supplied-hash', 'forged-prev', 'forged-hash');
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM audit_log WHERE hash = 'forged-hash' OR prev_hash = 'forged-prev') THEN RAISE EXCEPTION 'client-supplied hash was stored'; END IF;
    IF EXISTS (SELECT 1 FROM tg_audit_verify()) THEN RAISE EXCEPTION 'chain broke after a client-supplied hash'; END IF;
END $$;
\echo    ok - a hash supplied by the client is overwritten by the trigger

\echo == 8. login lookup crosses tenants, but only by exact email and only through the function
DO $$ BEGIN
    IF (SELECT count(*) FROM tg_login_lookup('BOB@b.test')) <> 1 THEN RAISE EXCEPTION 'login lookup is not case-insensitive'; END IF;
    IF (SELECT count(*) FROM tg_login_lookup('nobody@x.test')) <> 0 THEN RAISE EXCEPTION 'unknown email returned a row'; END IF;
    IF (SELECT count(*) FROM tg_login_lookup('%@%')) <> 0 THEN RAISE EXCEPTION 'wildcard email matched'; END IF;
    IF (SELECT count(*) FROM users) <> 1 THEN RAISE EXCEPTION 'direct table access widened after the lookup'; END IF;
END $$;
\echo    ok - exact match only, direct table access unchanged

\echo == 9. data constraints: invalid email, duplicate email across tenants (case-insensitive), oversize text
\set ON_ERROR_STOP off
INSERT INTO users (tenant_id, email, password_hash) VALUES (:'ta', 'not-an-email', 'h');
\set ON_ERROR_STOP on
\set expect_state 23514
\set what 'an invalid email is refused'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
INSERT INTO users (tenant_id, email, password_hash) VALUES (:'ta', 'BOB@B.TEST', 'h');
\set ON_ERROR_STOP on
\set expect_state 23505
\set what 'an email that exists in another tenant is refused (case-insensitive)'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
INSERT INTO items (tenant_id, author_id, title) VALUES (:'ta', :'ua', repeat('x', 201));
\set ON_ERROR_STOP on
\set expect_state 23514
\set what 'an oversize title is refused'
\i tests/sql/expect.sql

\echo == 10. hostile text is stored as text (parameterised, never executed)
INSERT INTO items (tenant_id, author_id, title, body) VALUES (:'ta', :'ua', $q$'; DROP TABLE items; --$q$, $q$<script>alert(1)</script>$q$);
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM items WHERE title = '''; DROP TABLE items; --') THEN RAISE EXCEPTION 'hostile title not stored literally'; END IF;
END $$;
\echo    ok - stored literally, table still there

\echo == 11. the application role has no way out
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tg_app' AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole)) THEN RAISE EXCEPTION 'tg_app is too powerful'; END IF;
END $$;
\echo    ok - not superuser, no BYPASSRLS, cannot create databases or roles
\set expect_state 42501
\set ON_ERROR_STOP off
CREATE TABLE sneaky (x int);
\set ON_ERROR_STOP on
\set what 'tg_app cannot create tables'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
SET ROLE tg_owner;
\set ON_ERROR_STOP on
\set what 'tg_app cannot become the table owner'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
SET ROLE tg_auth;
\set ON_ERROR_STOP on
\set what 'tg_app cannot become the cross-tenant role'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
INSERT INTO tenants (name) VALUES ('self-made');
\set ON_ERROR_STOP on
\set what 'tg_app cannot insert tenants directly'
\i tests/sql/expect.sql
\set ON_ERROR_STOP off
DROP TABLE items;
\set ON_ERROR_STOP on
\set expect_state 42501
\set what 'tg_app cannot drop tables'
\i tests/sql/expect.sql
\echo ALL ISOLATION CHECKS PASSED
