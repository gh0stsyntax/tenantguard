-- Helper: the statement just before this include was expected to FAIL with SQLSTATE :expect_state (description in :what).
-- Usage:  \set ON_ERROR_STOP off  <statement>;  \set ON_ERROR_STOP on  \set expect_state 42501  \set what '...'  \i tests/sql/expect.sql
SELECT (:'ERROR'::boolean AND :'SQLSTATE' = :'expect_state') AS expect_ok \gset
\if :expect_ok
    \echo    ok - :what
\else
    \echo    FAILED - :what (got SQLSTATE :SQLSTATE, wanted :expect_state; ERROR=:ERROR)
    SELECT 1/0;
\endif
