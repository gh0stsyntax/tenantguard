# Mutation check: do the tests actually catch the bugs they claim to?

A test suite that never fails proves nothing. Six deliberate security bugs were introduced one at a time into a copy of the code, the suite was run, and the original was restored
(byte-for-byte check). Result: **6 of 6 detected.**

| # | Deliberate bug | Where | First test that failed |
|---|---|---|---|
| M1 | Tenant set per **session** instead of per transaction (`set_config(..., false)`) - the classic pooled-connection leak | `db.py` | `test_a_pooled_connection_never_carries_a_tenant_over` (run alone: fails) |
| M2 | Policy on `items` allows everything (`USING (true) WITH CHECK (true)`) | `schema.sql` | `test_item_crud_and_pagination` (a tenant sees rows of others) |
| M3 | Application role may `UPDATE`, `DELETE`, `TRUNCATE` the audit log | `schema.sql` | `test_the_application_role_cannot_rewrite_the_audit_log` |
| M4 | A token of a deleted user keeps working (existence check removed) | `app.py` | `test_token_of_a_deleted_user_stops_working_immediately` (run alone: fails) |
| M5 | Login lockout removed | `app.py` | `test_login_lockout_after_repeated_failures_even_for_the_right_password` |
| M6 | Tokens without an expiry accepted (`exp` no longer required) | `security.py` | `test_invalid_claims_are_rejected[no exp]`, `test_forged_expired_and_foreign_tokens_are_rejected` |

How it was run: for each row, replace one exact string, run `pytest -x`, record the first failing test, restore the file and compare it with the original. For M1, M4 and M6 the
targeted test was additionally run on its own, to show that the intended test - not just some other one - catches the bug.

What this does **not** show: that every possible bug is caught. It shows that these six, which are the ones a multi-tenant system most often suffers from, are.
Reproduce by editing the strings above by hand; there is no framework involved.
