#!/usr/bin/env bash
# Runs the schema and the SQL-level isolation checks against a PostgreSQL server, using only psql (no Python driver needed).
#   PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres tests/sql/run.sh
# A fresh database is created and dropped every time.
set -euo pipefail
cd "$(dirname "$0")/../.."
PSQL="${PSQL:-psql}"
DB="tg_sqlcheck_$$"
cleanup() { "$PSQL" -X -q -d postgres -c "DROP DATABASE IF EXISTS $DB" >/dev/null 2>&1 || true; }
trap cleanup EXIT
"$PSQL" -X -q -d postgres -c "CREATE DATABASE $DB"
"$PSQL" -X -q -d "$DB" -v ON_ERROR_STOP=1 -f db/schema.sql >/dev/null
PGPASSWORD="${APP_PASSWORD:-dev-only-password}" "$PSQL" -X -d "$DB" -U tg_app -v ON_ERROR_STOP=1 -f tests/sql/10_isolation_as_app.sql     # the app role has its own password (set in schema.sql)
"$PSQL" -X -d "$DB" -v ON_ERROR_STOP=1 -f tests/sql/20_privileged_checks.sql
