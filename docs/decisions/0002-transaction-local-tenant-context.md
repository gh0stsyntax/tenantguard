# 0002 – The tenant is set per transaction (`set_config(..., true)`), never per connection

**Status:** accepted

## Decision

`Database.tenant_tx(tenant_id)` opens a transaction and runs `SELECT set_config('app.tenant_id', $1, true)` as its first statement. The third argument (`is_local = true`) makes the
setting last only until COMMIT or ROLLBACK. The id is a bound parameter, not string-built SQL (`SET LOCAL app.tenant_id = '...'` cannot be parameterised).

## Why

* Connections are pooled. A session-level setting (`is_local = false`, or a plain `SET`) stays on the connection after the request: the next request on that connection - possibly
  another tenant's - would start with the previous tenant's context. That is the classic way RLS multi-tenancy leaks in production.
* A transaction-local setting is reset by the database itself on both COMMIT and ROLLBACK, so even a request that crashes half-way leaves a clean connection. No cleanup code to forget.
* The policies treat "no setting" (empty string) as no tenant: they fail closed.

## How it is tested

* `test_a_pooled_connection_never_carries_a_tenant_over` uses a pool with **one** connection, so the same connection is guaranteed to be reused, and checks after commit and after an exception.
* `tests/sql/10_isolation_as_app.sql` check 5 does the same at SQL level for COMMIT and ROLLBACK.
* The mutation check changes `true` to `false` and the suite fails (docs/mutation-check.md, M1).

## Not covered

Prepared-statement and `SET` interactions of other pool modes (pgbouncer in transaction mode keeps this safe; statement mode would not). Documented rather than solved.
