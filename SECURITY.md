# Security policy

tenantguard is a reference implementation of one pattern (tenant isolation with PostgreSQL row-level security), not a hardened product.

If you find a way to read or write another tenant's rows, to carry a tenant context across pooled connections, to rewrite the audit log as the application role,
or to get a token accepted that should not be, please open an issue with a minimal reproduction - a failing check in `tests/sql/` or a test in `tests/test_api.py` is ideal.
There is no bounty and no SLA. See `docs/threat-model.md` for what is in and out of scope.
