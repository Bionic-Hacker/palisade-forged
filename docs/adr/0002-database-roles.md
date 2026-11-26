# ADR-0002: Separate database roles for migrations and runtime

- **Status:** Accepted (carried from SentinelEdge ADR-0015)
- **Date:** 2026-11-25
- **Phase:** 1, Slice 1

## Context
If the API connected to PostgreSQL as the schema owner, any SQL injection or code-execution bug
would inherit the ability to drop tables, alter the audit log, or switch off row-level security.
Tenancy (Slice 2) relies on row-level security that the runtime role cannot bypass.

## Decision
Three identities, each with one job:

| Identity | Can | Cannot | Used by |
|---|---|---|---|
| Admin (`POSTGRES_USER`) | Create roles and the schema | — | `db/bootstrap-roles.sh`, once |
| `palisade_migrator` | Own and change the `palisade` schema | Create roles or databases; superuser; bypass RLS | The one-shot `migrate` container |
| `palisade_app` | Exactly the per-table privileges migrations grant it | DDL; bypass RLS; create in `public` | The API |

- One bootstrap script everywhere: local Compose, CI, `make test-backend`, and later AWS.
- Explicit grants per table; no default privileges.
- A privilege-matrix test compares the app role's real grants with a hand-written expected table.
  Slice 1 has no tables, so the expected matrix is empty and any grant fails the build.
- The app role has `statement_timeout = 15s` and `idle_in_transaction_session_timeout = 30s`.

## Consequences
Each migration that adds a table must add its grants to the matrix test in the same change.
