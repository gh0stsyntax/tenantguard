# 0003 – Exactly two operations cross tenants, and they are database functions with their own role

**Status:** accepted · **Problem:** login must find a user by email *before* a tenant is known, and creating a tenant must insert into tables the caller cannot see yet.

## Decision

* `tg_login_lookup(email)` and `tg_create_tenant(name, email, hash)` are `SECURITY DEFINER` functions owned by `tg_auth`, a `NOLOGIN` role with `BYPASSRLS` that has only `SELECT/INSERT`
  on the tables it needs. `EXECUTE` is revoked from `PUBLIC` and granted to `tg_app` only. `search_path` is pinned (`public, pg_temp`) so a function cannot be hijacked by a look-alike object.
* The lookup is an **exact, case-insensitive match** on one email and returns one row; wildcards match nothing (SQL check 8).
* Email addresses are unique **globally**, so a login identifies the tenant. The price: one address cannot belong to two tenants.

## Why not the alternatives

* *A second, privileged connection for login*: a second credential to protect and a second pool, with full table access instead of two narrow functions.
* *`BYPASSRLS` on the application role*: that removes the guarantee for every query. Here the bypass exists only inside two audited functions.
* *A policy that lets `users` be read without a tenant*: it would allow listing all users.

## Consequences

The attack surface for cross-tenant access is two functions of five lines each. `tests/sql/20_privileged_checks.sql` (check 15) asserts nobody but `tg_app` can execute them.
