# 0001 – Tenant isolation is enforced by PostgreSQL row-level security, not by filtering in code

**Status:** accepted

## Decision

Every tenant table has `ENABLE` + `FORCE ROW LEVEL SECURITY` and one policy `tenant_id = tg_tenant()`, with both `USING` (what you can see) and `WITH CHECK` (what you can write).
Application queries carry **no** `WHERE tenant_id = ...`.

## Why

* A `WHERE` clause is a convention that every future query has to repeat correctly. One missed filter - a new endpoint, a report, a quick fix - leaks another tenant's data, and nothing fails.
  A policy is attached to the table: a query that forgets the tenant returns **nothing** instead of everything (`test_the_database_enforces_isolation_even_if_the_code_forgets_the_tenant`).
* `WITH CHECK` closes the write side: a bug that inserts or moves a row into another tenant is refused by the database (SQLSTATE 42501), not just hidden afterwards.
* `FORCE` applies the policies to the table owner too, so a leaked owner session or a careless migration script cannot read across tenants by accident.

## Costs

* Policies are invisible in the query text; a reader has to know they exist. That is why the README maps every guarantee to its test.
* Each request pays one `set_config` and one role lookup.
* RLS does not protect against a superuser or against `BYPASSRLS` roles. The application role has neither (checked in `tests/sql/10_isolation_as_app.sql`, check 11).
