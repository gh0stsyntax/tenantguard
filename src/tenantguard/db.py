"""Database access. The one rule: every query on tenant data runs inside `tenant_tx`, which sets the tenant for THIS TRANSACTION ONLY."""
from __future__ import annotations

import uuid
from contextlib import contextmanager

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


class Database:
    def __init__(self, dsn: str, max_size: int = 8):
        # autocommit: a transaction exists only where we open one explicitly (conn.transaction()), so nothing outlives a request by accident
        self.pool = ConnectionPool(dsn, min_size=1, max_size=max_size, timeout=10, open=True, kwargs={"row_factory": dict_row, "autocommit": True})

    @contextmanager
    def tenant_tx(self, tenant_id: uuid.UUID):
        """A transaction in which row-level security sees exactly one tenant. `set_config(..., true)` is transaction-local: it is reset on COMMIT and
        ROLLBACK, so a pooled connection can never carry a tenant over to the next request. The id is a bound parameter, never string-built SQL."""
        if not isinstance(tenant_id, uuid.UUID):
            raise TypeError("tenant_id must be a UUID")
        with self.pool.connection() as conn:
            with conn.transaction():
                conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
                yield conn

    @contextmanager
    def anonymous(self):
        """For the two operations that must cross tenants (login lookup, tenant bootstrap). They are SECURITY DEFINER functions in the database;
        no tenant is set, so a plain query through this connection sees nothing."""
        with self.pool.connection() as conn:
            with conn.transaction():
                yield conn

    def close(self) -> None:
        self.pool.close()
