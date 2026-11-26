# ADR-0001: A new repository seeded from SentinelEdge's proven modules

- **Status:** Accepted
- **Date:** 2026-11-25
- **Phase:** 1, Slice 1

## Context
SentinelEdge v1.0.0 is a finished, tested application-security platform: hardened containers,
least-privilege database roles, Argon2id and MFA, a hash-chained audit log, rate limiting,
provenance labels and a CI security gate, with 97% backend coverage. Palisade Forged has a different
scope (security monitoring and vulnerability management across an enterprise, multi-tenant) and
must be reviewable as its own project.

## Decision
- Palisade Forged is a new repository. SentinelEdge stays frozen at v1.0.0 as its own portfolio
  piece.
- Modules are ported slice by slice, each with its tests, and only when the slice that needs them
  is built. Slice 1 carries the foundation only: configuration, security and Host middleware,
  client-IP resolution, structured logging with correlation IDs, error handling, the database
  session, health probes, the role bootstrap, container hardening and the CI gates.
- Identifiers are renamed throughout (`PALISADE_` environment prefix, `palisade_*` database roles,
  `palisade` schema) so the two stacks can run side by side; the local edge network uses
  172.30.87.0/24 for the same reason.
- Migrations restart at a single baseline (0001). SentinelEdge's history describes tables that
  Palisade Forged will design differently (tenancy from the start).

## Consequences
- Every ported control keeps its regression tests, so a port that breaks a control fails CI.
- Settings that later slices use (identity keys, rate limits, AI) are absent until then, along with
  their validation tests; each returns with its slice.
- Fixes found while porting are recorded where they are made (for example, the Vite asset-inlining
  fix in Slice 1, which the browser smoke test found against the strict CSP).
