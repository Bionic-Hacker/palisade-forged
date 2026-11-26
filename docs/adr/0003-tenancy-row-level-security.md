# ADR-0003: Multi-tenancy with PostgreSQL row-level security

- **Status:** Accepted
- **Date:** 2026-11-25
- **Phase:** 1, Slice 2

## Context
Palisade Forged is designed so an enterprise security team or an MSSP could run it for several
business units or clients (Phase 0, "From lab to enterprise"). Tenancy affects every table and every
query, so it is cheap only if it exists from the first table. The lab runs one customer tenant.

A tenant filter written into every query works until one query forgets it. The isolation has to hold
even when application code is wrong.

## Decision
- **One database, shared schema, `tenant_id` on every tenant-scoped table**, enforced by PostgreSQL
  row-level security. Each table has one policy, `tenant_isolation`:
  `USING (tenant_id = palisade.current_tenant()) WITH CHECK (tenant_id = palisade.current_tenant())`.
  `USING` filters reads, updates and deletes; `WITH CHECK` refuses writing a row into another tenant.
- **The bound tenant is a transaction-local setting** (`palisade.tenant_id`, via
  `set_config(..., true)`), set by `bind_tenant` and re-applied by an SQLAlchemy `after_begin` hook
  at the start of every transaction. It ends with each transaction, so a pooled connection never
  carries one request's tenant into the next.
- **Fail closed.** With no tenant bound, `current_tenant()` is NULL, every policy is false, reads
  return nothing and writes are refused.
- **The runtime role cannot bypass it** (`NOBYPASSRLS`, not the table owner). The schema owner is
  exempt, which is how migrations and test resets work; it is never used by the API (ADR-0002).
- **Where the tenant comes from:**
  - Access and MFA-challenge tokens carry a signed `tid` claim; the API binds it before loading the
    session, and refuses a session whose tenant differs.
  - Refresh tokens are opaque and prefixed with their tenant ID. The prefix grants nothing: the token
    is looked up by the hash of its whole value, under row-level security.
  - Sign-in is the one lookup that precedes knowing the tenant. `palisade.login_lookup(email)` is a
    `SECURITY DEFINER` function with a pinned `search_path` that returns only the user ID and tenant
    ID; `EXECUTE` is granted to the app role and revoked from `PUBLIC`. Everything after it runs with
    the tenant bound.
- **Emails are unique across tenants**, because sign-in finds the tenant from the email alone.
- **Each tenant has its own audit hash chain** and its own advisory lock, so verifying one tenant
  never reads another's records and tenants never wait on each other. Events before any tenant is
  known (sign-in for an unknown email) go to a reserved **platform** tenant.
- **Tenants are provisioned by the schema owner** (`make create-tenant`, run in the migrate
  container); the app role may only read the `tenants` table.

## Consequences
- `tests/integration/test_tenant_isolation.py` fails the build if any table with a `tenant_id` lacks
  the policy, or if a table without one is not explicitly justified; it proves fail-closed reads and
  writes, cross-tenant reads and writes refused, a forged `tid` refused, an edited refresh prefix
  refused, and independent audit chains.
- Tests and operator commands that open database sessions bind a tenant like the API does.
- One address cannot belong to two tenants. An MSSP analyst who works for several clients will need
  a membership model (a user in several tenants, choosing one at sign-in); that is a later change to
  `login_lookup` and the token, not to the policies.
- Scaling past one database (a database or schema per tenant) remains possible: the tenant is already
  explicit in every row, token and audit chain.
