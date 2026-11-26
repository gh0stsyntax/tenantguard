# tenantguard

[![tests](https://github.com/gh0stsyntax/tenantguard/actions/workflows/tests.yml/badge.svg)](https://github.com/gh0stsyntax/tenantguard/actions/workflows/tests.yml)

*A multi-tenant API where the database - not the application code - keeps tenants apart.*

The usual way to build multi-tenancy is a `WHERE tenant_id = ...` in every query. It works until someone forgets one. tenantguard puts the rule where a
forgotten line cannot break it: **PostgreSQL row-level security**, with a policy per table, no way for the application role to bypass it, and a tenant context that
cannot leak between pooled connections. About 400 lines of Python and 140 lines of SQL, **20 unit tests, 41 API tests against a real PostgreSQL, 30 SQL-level checks.**

```text
request ──► JWT (tenant from the verified token, never from the body) ──► tenant_tx(tenant): BEGIN; set_config('app.tenant_id', $1, true)
                                                                              │
              every query runs as role tg_app ── row-level security: tenant_id = tg_tenant() ── no tenant set = no rows
                                                                              │
                                    audit_log: append-only for tg_app, hash chain computed by a trigger
```

## What is enforced where

| Property | Mechanism | Proven by |
|---|---|---|
| Tenant A never sees or changes tenant B's rows | RLS policy `tenant_id = tg_tenant()` with `USING` and `WITH CHECK` on `users`, `items`, `audit_log`, `tenants` | `tests/sql/10_*` (3, 4), `test_tenants_cannot_see_or_change_each_others_items` |
| A forgotten filter in application code leaks nothing | Policies **fail closed**: no tenant set = no rows | `test_the_database_enforces_isolation_even_if_the_code_forgets_the_tenant` |
| A pooled connection never carries a tenant to the next request | `set_config(..., true)` is transaction-local; reset on COMMIT and ROLLBACK | `test_a_pooled_connection_never_carries_a_tenant_over` (pool of **one** connection), SQL check 5 |
| Not even the table owner can read across tenants | `FORCE ROW LEVEL SECURITY` | SQL check 12 |
| The API's database role has no way out | `tg_app`: no superuser, no `BYPASSRLS`, no DDL, cannot `SET ROLE` to the owner | SQL check 11 |
| Only two operations cross tenants (login lookup, tenant bootstrap) | `SECURITY DEFINER` functions owned by a separate role, `EXECUTE` only for `tg_app`, exact-match lookup | SQL checks 8, 15 |
| The audit log cannot be rewritten by the application | `tg_app` has `SELECT, INSERT` only; hash chain computed by a trigger under an advisory lock | SQL check 7, `test_the_application_role_cannot_rewrite_the_audit_log` |
| Tampering by an administrator is detectable | `tg_audit_verify()` recomputes the chain | SQL checks 13, 14, `test_tampering_by_an_administrator_is_detected` |
| A token cannot choose its tenant or role | Role is read from the database on every request; a token naming a tenant the user does not belong to is a 401; deleted users lose access immediately | `test_token_naming_another_tenant_is_useless...`, `test_token_of_a_deleted_user...` |
| Requests cannot smuggle a tenant | Pydantic `extra="forbid"`: a body with `tenant_id` is a 422 | `test_invalid_item_input_is_422_and_tenant_id_in_a_body_is_refused` |
| No user enumeration | Same 401 for unknown email and wrong password; an unknown email is verified against a dummy hash (equal cost) | `test_unknown_email_and_wrong_password_look_identical...` |
| Passwords | scrypt (standard library), per-password salt, constant-time compare, minimum 12 characters | `tests/test_security.py` |
| Tokens | HS256 only, `exp/iat/iss/sub/tid` required, `alg: none` and other algorithms refused | `tests/test_security.py`, `test_forged_expired_and_foreign_tokens_are_rejected` |
| Brute force | Per-email lockout (5 failures / 15 min) | `test_login_lockout_...` |
| Weak configuration | The application refuses to start with a missing, short or predictable JWT secret; sign-up is off unless enabled | `test_settings_refuse_...` |

**The tests were checked for teeth:** six deliberate security bugs (session-level instead of transaction-level tenant setting, an allow-all policy, UPDATE on the
audit log, tokens of deleted users, no login lockout, tokens without expiry) were each introduced on purpose and each made the suite fail; see *Mutation check* below.

## Try it

You need PostgreSQL (server binaries or a running server) and Python 3.10+.

```bash
pip install -e ".[test]"
python -m pytest -q                 # starts a throw-away PostgreSQL cluster itself (PG_BIN or PATH), or uses TENANTGUARD_TEST_ADMIN_DSN
bash tests/sql/run.sh               # only the SQL-level checks, needs just psql (PGHOST/PGPORT/PGUSER)
```

```bash
export TENANTGUARD_DATABASE_URL=postgresql://tg_app:...@localhost/tenantguard
export TENANTGUARD_JWT_SECRET="$(openssl rand -hex 32)"
export TENANTGUARD_SIGNUP=1                         # only while you create tenants
psql -v ON_ERROR_STOP=1 -v app_password="'<a real password>'" -f db/schema.sql
uvicorn --factory tenantguard.entrypoint:create   # see docs for an entrypoint snippet
```

## What this is not

* **Not a product.** A reference implementation of one pattern, written to be read: `db/schema.sql` is the heart, `src/tenantguard/db.py` is the 30 lines that matter.
* **Single-process login lockout.** The failure counter lives in memory; behind several workers it needs a shared store.
* **Symmetric tokens, no refresh or revocation list.** Deleting a user revokes access at once (checked per request); a stolen token of a *live* user stays valid until it expires (default 15 min).
* **No migration framework.** One idempotent `schema.sql`; it creates the roles for convenience, which in production you would do separately.
* **Not load-tested.** The concurrency test checks correctness of isolation under parallel requests, not throughput. Every request costs one extra role lookup (a query on `users`).
* **A superuser can do anything**, by design; the audit chain makes tampering detectable, not impossible.
* Row-level security protects rows, not columns or the network; TLS and secret storage are yours.
* On Windows machines with an application-control policy the bundled psycopg C wrapper may be blocked; the test setup then falls back to psycopg's pure-Python mode with the libpq of a PostgreSQL installation.

## Mutation check (reproducible)

`docs/mutation-check.md` lists the six deliberate bugs and what failed for each.

## Design notes

[docs/decisions/](docs/decisions/) - why RLS instead of filtering in code, why the tenant context is transaction-local, why two `SECURITY DEFINER` functions are the only cross-tenant path.
Threats and non-goals: [docs/threat-model.md](docs/threat-model.md).
