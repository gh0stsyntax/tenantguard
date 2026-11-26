# Threat model

Assets: the rows of each tenant, the audit trail, the signing secret. Actors: an authenticated user of tenant A (curious or hostile), a developer who makes a mistake,
a stolen token, a database administrator.

| Threat | Defence | Residual risk |
|---|---|---|
| User of A reads or writes data of B through the API | RLS (`USING` + `WITH CHECK`), tenant from the token, `extra="forbid"` on bodies, 404 for foreign ids | None known within the tested paths |
| Developer forgets the tenant filter / writes a buggy query | Policies fail closed; the app role cannot bypass RLS | A bug in a `SECURITY DEFINER` function is a cross-tenant bug: keep them tiny |
| Tenant context leaks through connection pooling | Transaction-local `set_config` (ADR 0002) | Pool modes that break session/transaction semantics |
| Forged, expired, `none`-algorithm or foreign-tenant token | HS256 only, required claims, per-request user lookup inside the claimed tenant | Leaked signing secret = full impersonation; rotate it, keep it out of the repo |
| Stolen token of a live user | Short expiry (15 min default) | Valid until expiry; no refresh/revocation list |
| Deleted or demoted user keeps access | Role and existence read from the database on every request | – |
| Password guessing | scrypt, 12+ characters, per-email lockout, equal-cost unknown-user path | In-memory lockout: per process; no per-IP limit |
| User enumeration | Same status/body for unknown email and wrong password; dummy-hash verification | Sign-up conflict (409) reveals that an email exists if sign-up is enabled |
| SQL injection | Bound parameters everywhere; the tenant id is typed (`UUID`) | – |
| Rewriting the audit trail through the app | App role has `SELECT, INSERT` only; hash chain by trigger, client-supplied hashes ignored | – |
| Rewriting it as a DB administrator | Chain verification detects edits and removed links | Someone who rewrites the whole chain consistently; ship the head hash elsewhere |
| Weak deployment configuration | Refuses to start without a strong secret; sign-up off by default | Operator mistakes outside the application |

**Non-goals:** column-level security, encryption at rest, network security/TLS, rate limiting beyond login, multi-region, GDPR tooling.
