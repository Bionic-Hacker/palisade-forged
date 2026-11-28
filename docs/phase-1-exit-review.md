# Palisade Forged: Phase 1 exit review

2026-11-27 · Derrick L. Mack

## Summary

Phase 1 is complete and ready to tag as v0.1.0: the secured foundation is built, and every control it claims has a test that fails when the control is broken.

Palisade Forged is an enterprise security monitoring and vulnerability management platform, built on free and open-source tools (Wazuh, Velociraptor, Fleet, MeshCentral, Suricata, Zeek, OpenVAS, Nuclei). It runs as a $0 lab today on a design meant to scale to enterprise.

Phase 1 shipped in six slices, each its own pull request (#2, #16 to #20). Every slice passed two gates before merging: the full test and scan suite plus a live stack run on Claude's workspace, then `make dev`, `make smoke` and `make verify-hardening` on the owner's machine.

**What Phase 1 delivers:**

- **Identity:** Argon2id passwords, TOTP MFA required for every role, rotating refresh tokens with reuse detection
- **Tenancy:** multi-tenant isolation enforced by PostgreSQL row-level security, not application code alone
- **Authorization:** six roles mapped to 23 permissions in one reviewed table, with every route tested as every role
- **Evidence:** a per-tenant, hash-chained, append-only audit log
- **Abuse resistance:** failure-based rate limits, and four-eyes approval for the actions an intruder would want most
- **Data trust:** provenance labels on security data, and a registry of the open-source tools with write-only credentials and an SSRF-safe health probe
- **The interface:** sign-in, setup, the role-filtered shell, and the first working pages

Security data itself (alerts, assets, vulnerabilities) arrives with the connectors in Phase 2. The gaps carried forward are listed below, not hidden.

## Evidence

Every gate passes on `main` at merge commit `babd019`, run fresh for this review on 2026-11-27, not carried over from the slices.

| Gate | What it checks | Result on main |
| --- | --- | --- |
| Backend tests | Unit, API, security and database tests against real PostgreSQL | 464 passed, 98.1% coverage (gate: 90%) |
| Security-marked tests | Tenancy, permissions, rate limits, approvals, SSRF, credentials | 265 of the 464 |
| Frontend tests | Session, sign-in, setup, shell, pages | 31 passed |
| Ruff, mypy strict, ESLint, TypeScript strict | Lint and types, backend and frontend | Clean |
| Bandit | Python SAST | No findings |
| Semgrep | 13 project rules (each with its own tests) plus registry rulesets in CI | No findings; 13 of 13 rule tests pass |
| pip-audit, npm audit | Known-vulnerable dependencies | None found |
| Gitleaks | Secrets in the full git history | 11 of 11 content commits clean (the other 6 are merge commits with no diff) |
| Schema drift | ORM models match the four migrations | No drift |
| Platform smoke | Headers, CSP, host checks, deep links, database not exposed | 18 checks pass |
| Identity smoke | Real sign-ins, MFA, tenancy, permissions, approvals, rate limits, integrations, end to end | 75 checks pass |
| Hardening | Non-root, read-only filesystems, no capabilities, internal database network, localhost-only binding | 19 checks pass |
| Browser | Headless Chrome on the production build and CSP | 22 checks pass, no CSP violations, nothing in web storage |

CI runs the same suite on every pull request: secret scan, backend, frontend, Semgrep, and the full Docker Compose stack with both smoke tests and the hardening checks. Dependabot watches pip, npm, GitHub Actions, Docker and Compose weekly.

The owner's machine passed `make dev`, `make smoke` and `make verify-hardening` for every slice before it merged.

**The tests are known to catch failures.** In each slice, protections were broken on purpose and the suite was run to confirm it failed. Examples: turning off permission enforcement, re-permissioning a route, giving the Executive role a write permission, disabling each rate limit, allowing self-approval, letting an administrator's MFA reset skip approval, unblocking the cloud metadata address, keeping a credential after an address change, and skipping a credential's binding check. Every break was caught. One break (following redirects) was missed at first because the mutation was too narrow; with both redirect settings flipped, the test caught it.

## Controls by slice

Each control below is enforced in code or in the database, and has a test that fails if it breaks. File names are under `backend/tests/` unless noted.

| Slice | Control | How it is enforced | Proven by |
| --- | --- | --- | --- |
| 1 Foundation | Least-privilege database roles | The app role has no DDL and cannot bypass row-level security; migrations run as a separate role | `integration/test_database_roles.py` (real privilege matrix) |
| 1 Foundation | Hardened edge and containers | Strict CSP, HSTS, host allow-list; non-root, read-only containers with no capabilities; database on an internal network | `security/test_security_headers.py`, `security/test_trusted_host.py`, `scripts/verify-hardening.sh` |
| 1 Foundation | Every route declares who may call it | A route with no access declaration fails the build | `security/test_route_declarations.py` |
| 2 Identity | Passwords and MFA | Argon2id; TOTP required for every role; lockout after 5 failures | `integration/test_auth_login.py`, `integration/test_auth_mfa.py` |
| 2 Identity | Sessions | Short-lived JWTs with key rotation; rotating refresh tokens; reusing a spent token revokes the session | `integration/test_auth_sessions.py`, `unit/test_token_rotation.py` |
| 2 Tenancy | Tenant isolation | PostgreSQL row-level security on every tenant table, failing closed when no tenant is bound | `integration/test_tenant_isolation.py` |
| 2 Audit | Tamper-evident audit log | Per-tenant SHA-256 hash chain; append-only by triggers and grants | `integration/test_audit_log.py` |
| 3 Permissions | Routes name a permission, never a role | One table maps six roles to 23 permissions; a Semgrep rule blocks role checks in code | `unit/test_permissions.py`, `scanning/semgrep` rule tests |
| 3 Permissions | Separation of duties | Read-only Auditor and Executive; nobody both requests and approves an exception; account management is the Administrator's only write | `unit/test_permissions.py` |
| 3 Permissions | Every route tested as every role | The sweep calls each guarded route as all six roles; refusals are audited | `security/test_route_declarations.py` |
| 4 Rate limits | Password spraying, MFA guessing, token scraping | Failure-based limits per address and per account; per-user API budget; counters in PostgreSQL, stored only as HMACs | `integration/test_rate_limits.py` |
| 4 Approvals | Four eyes for high-risk actions | Granting admin access and resetting an admin's MFA need a second person; the database refuses self-approval and freezes decided requests | `integration/test_approvals.py` |
| 5 Provenance | Simulations never pose as real data | Labels enforced in code, by a CHECK on every labelled table, and by a metadata scan; tenant-scoped foreign keys | `unit/test_provenance.py`, `integration/test_integrations.py` |
| 5 Integrations | Write-only credentials | Encrypted with a derived key, bound to the integration and tenant; changing the address destroys the credential | `unit/test_secrets.py`, `integration/test_integrations.py` |
| 5 Integrations | SSRF-safe health probe | Every resolved address vetted; metadata ranges always refused; pinned IP; no redirects; no credential sent | `unit/test_probe.py` |
| 5 Integrations | Blinding the monitoring needs two engineers | Pausing or disconnecting a live tool goes through approval | `integration/test_integrations.py` |
| 6 Interface | Nothing to steal in the browser | Access token in memory only; HttpOnly `__Host-` refresh cookie; CSRF header on every change | `frontend/src/app/App.test.tsx`, browser walk-through |
| 6 Interface | The screen never misleads | Unbuilt modules say "Planned"; provenance shown on every integration | `frontend/src/app/App.test.tsx`, `frontend/src/pages/pages.test.tsx` |

The full role-to-permission table is published in the repository as `docs/security/permission-matrix.md`, generated from the code; a test fails if the two disagree.

## Commit and CI history

The final code on `main` passes every check, but not every commit along the way did: two commits failed CI, and the next commit fixed each one.

| Commit | Slice | CI on that commit | Note |
| --- | --- | --- | --- |
| `e4ac6b5` | 6 | Pass | Passed on its first run |
| `d1e4597` | 5 | Pass | Documented the lab-only plain-HTTP probe path, pinned by a test that production refuses it |
| `a790da9` | 5 | **Failed** | Semgrep registry rule flagged the plain-HTTP connection pool |
| `197e34f` | 4 | Pass | Rewrote the rate-limit SQL as literal statements |
| `3146cca` | 4 | **Failed** | Bandit (B608) and Semgrep flagged SQL assembled from f-strings; values were bound parameters, so nothing was injectable |
| `dd62d6e` | 3 | Pass | Single-commit slice |
| `7c08f44` | 2 | Pass | Fix from the owner's localhost run: upgrading from a Slice 1 `.env` |
| `27f4f44` | 2 | Not run alone | Pushed together with its fix; CI tested the branch head |
| `48fe938` | 1 | Pass | Fixes from the owner's localhost run |
| `0ac611a` | 1 | Not run alone | Pushed together with its fixes |
| `8538905` | — | Not run | Initial repository commit, before CI existed |

Why two failures reached CI: the local gate piped Bandit's output through `tail`, which hid its exit code, and Semgrep's registry rulesets cannot be downloaded in Claude's workspace. The Bandit invocation is fixed. Since Slice 5, each pull request opens as a draft so CI runs while the owner tests.

The owner's localhost runs caught three real problems the automated gates missed: a host port clash with SentinelEdge (Slice 1), a container that started half-configured (Slice 1), and an upgrade from an older `.env` that left a stale database volume (Slice 2). Each became a fix and, where possible, a check.

## Known gaps

None of these blocks the v0.1.0 tag; each is a known limit of a lab foundation, with a planned answer. The first three matter most before any real deployment.

| Gap | Why it matters | Planned answer |
| --- | --- | --- |
| The MFA encryption key cannot be rotated | The integration-credential key is derived from it, so rotating it today would lock out every MFA secret and stored credential at once | Accept a previous key for decryption (as the JWT key already does), plus a re-encryption command; then a cloud KMS or Vault behind the existing `SecretBox` interface |
| No container image scanning, SBOM or image signing | Base images are pinned by digest and Dependabot watches them, but vulnerabilities inside an image are not reported | Trivy or Grype in CI, an SBOM per build, and signed images before the AWS deployment |
| No backup and restore | The database holds the audit chain and approval history; losing it loses the evidence | Scheduled encrypted backups with a tested restore, including an audit chain verification after restore |
| Palisade Forged's own audit log is not forwarded anywhere | An attacker with database owner access could rewrite the chain consistently | Ship audit records to Wazuh, the first Phase 2 connector, so the SIEM holds an independent copy |
| Integration health checks are reachability only | The probe proves an endpoint answers; it never sends the credential, so it cannot prove the credential works | Authenticated checks arrive with each connector's client in Phase 2 |
| Push connectors cannot send data yet | Suricata, Zeek and Nuclei need ingest tokens issued by Palisade Forged | Ingest tokens arrive with ingestion in Phase 2 |
| Fixed-window rate limits | A burst at a window boundary can reach twice the limit | Acceptable for the lab; a sliding window or the gateway's limiter at scale |
| Account management in the interface is partial | Creating accounts works in the UI; role changes, deactivation and MFA resets are API-only for now | Add them to Administration (the API, approvals and tests already exist) |
| A forced sign-out shows at the next request | A role change or revoked session takes effect on the user's next action, not instantly on screen | Acceptable; a push channel only when a second feature needs one |
| The lab runs over plain HTTP on localhost | The HSTS header is sent but has no effect without TLS | TLS terminates at the edge in the AWS deployment; the API already refuses insecure settings when deployed |
| Single-administrator labs | Granting admin access needs a second administrator, so the first two come from the CLI | Intended: the CLI is the audited break-glass path, as an enterprise keeps two named owners |

One process change is recommended: squash-merge each slice, so every commit on `main` passes on its own.

## Decision records

Every significant design choice is written up as an architecture decision record in `docs/adr/`, with its context, the decision and its consequences.

| Record | Decision |
| --- | --- |
| [ADR-0001](adr/0001-seed-from-sentineledge.md) | A new repository, seeded from SentinelEdge's proven modules |
| [ADR-0002](adr/0002-database-roles.md) | Separate database roles for migrations and runtime: the runtime role cannot change the schema or bypass row-level security |
| [ADR-0003](adr/0003-tenancy-row-level-security.md) | Multi-tenancy enforced by PostgreSQL row-level security, failing closed |
| [ADR-0004](adr/0004-permissions-not-roles.md) | Routes declare permissions; one reviewed table maps roles to permissions |
| [ADR-0005](adr/0005-rate-limits-and-four-eyes-approvals.md) | Failure-based rate limits in PostgreSQL, and four-eyes approvals for high-risk actions |
| [ADR-0006](adr/0006-provenance-and-integration-registry.md) | Provenance labels on security data, and the integration registry with write-only credentials and an SSRF-safe probe |
| [ADR-0007](adr/0007-interface-session-and-shell.md) | The interface keeps the session in memory, leaves access decisions to the server, and never shows sample data |

Also in the repository: the [permission matrix](security/permission-matrix.md), `make smoke` and `make verify-hardening` (the checks any reviewer can rerun), and the CI workflow in `.github/workflows/ci.yml`.
