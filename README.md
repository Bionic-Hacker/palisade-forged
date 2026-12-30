# Palisade Forged

**Engineer. Defend. Govern.**

Palisade Forged is an enterprise security platform for security monitoring and vulnerability
management: one place where scanner, agent and pipeline findings become owned, prioritized,
SLA-tracked work, joined with detections from the SIEM and closed only when a rescan proves the
fix. It runs for close to $0 on a laptop, and every part has a named enterprise equivalent behind
the same interface, so the blueprint scales by configuration rather than rewrite.

It is the successor to [SentinelEdge](https://github.com/Bionic-Hacker/Sentinel-Edge), seeded from
its proven, tested security modules. SentinelEdge stays frozen at v1.0.0.

> **Status: Phase 2 complete; Phase 3, network scanning with Greenbone, in progress.**
> Phase 3, Slice 1 reads Greenbone (OpenVAS) scans as a read-only Observer over its own protocol,
> GMP, with the certificate pinned and the XML parsed safely: each CVE a scan finds on a host and
> port becomes a network finding with the same BOD 26-04 deadline, exceptions and report as any
> other, and resolves only when its host is scanned again without it
> ([ADR-0017](docs/adr/0017-greenbone-network-scanning.md), [runbook](docs/runbooks/greenbone-lab.md)).
> Palisade can now start Greenbone scans itself, only inside a scope a second person approved,
> at its hours, with a scan-only account that only the worker holds
> ([ADR-0023](docs/adr/0023-scans-under-approval.md)).
>
> AI security is designed as AI ControlPlane, a product area of the platform: an MCP gateway
> that enforces which tools each agent may call, with human approval bound to the exact call
> (ADRs [0024](docs/adr/0024-ai-controlplane-domain-and-agent-identity.md) to
> [0029](docs/adr/0029-msp-delegated-access.md), Accepted).
> The database runs PostgreSQL 18, with a tested `make upgrade-db`
> ([ADR-0016](docs/adr/0016-postgresql-18.md)).
>
> The evidence that
> every control works, the commit history and the known gaps are in the
> [Phase 1 exit review](docs/phase-1-exit-review.md) (v0.1.0) and the
> [Phase 2 exit review](docs/phase-2-exit-review.md). Phase 2, Slice 1 closes three of those gaps:
> encryption key rotation, encrypted and restore-tested backups, and image scanning with an SBOM
> ([ADR-0008](docs/adr/0008-key-rotation-backups-image-scanning.md)). Slice 2 connects the first
> real tool: Wazuh, signed in with a read-only account over a pinned certificate, its agents
> synced into a LIVE asset inventory ([ADR-0009](docs/adr/0009-wazuh-connector-pinning-and-assets.md)).
> Slice 3 brings Wazuh's alerts into Detections, and a worker keeps assets and alerts in sync on a
> schedule ([ADR-0010](docs/adr/0010-wazuh-alerts-detections-and-worker.md)). Slice 4 sends
> Palisade's own hash-chained audit log to Wazuh, where Palisade's rules (mapped to MITRE ATT&CK)
> catch brute force, stolen sessions, SSRF probes and tampering, and their alerts come back into
> Detections ([ADR-0011](docs/adr/0011-audit-log-to-wazuh.md)). Slice 5 turns Wazuh's
> vulnerability state into findings that open, resolve and reopen with a history, grouped into the
> upgrades that fix them, and the end to end test proves that lifecycle against the real indexer
> with a fixture index rather than a vulnerable lab host
> ([ADR-0012](docs/adr/0012-findings-and-vulnerabilities-from-wazuh.md)). Slice 6 gives every
> open finding a remediation deadline under CISA BOD 26-04 (public exposure, CISA KEV, automatable
> exploitation, total or partial control), read from CISA's and FIRST's public feeds, with forensic
> triage flagged where the directive requires it
> ([ADR-0013](docs/adr/0013-remediation-deadlines-bod-26-04.md),
> [runbook](docs/runbooks/remediation-deadlines.md)). Slice 7 adds risk exceptions: asked for
> with a reason, approved by a second person, at most 90 days (14 for a CVE in KEV), never for
> forensic triage, never renewed, and alerted on in Wazuh
> ([ADR-0014](docs/adr/0014-risk-exceptions.md), [runbook](docs/runbooks/risk-exceptions.md)).
> Slice 8 adds the manager report: deadlines met, missed and excepted with the on-time rate, time
> to remediate, the backlog now, and a CSV of the evidence for auditors
> ([ADR-0015](docs/adr/0015-vulnerability-report.md), [runbook](docs/runbooks/manager-report.md)).
>
> **What it includes:** on the Slice 1 foundation, sign-in
> with Argon2id and mandatory TOTP MFA, short-lived tokens with rotating refresh and reuse
> detection, user administration, multi-tenancy enforced by PostgreSQL row-level security
> ([ADR-0003](docs/adr/0003-tenancy-row-level-security.md)), and a per-tenant hash-chained audit
> log. Six roles mapped to permissions in one reviewed table, published as the
> [permission matrix](docs/security/permission-matrix.md)
> ([ADR-0004](docs/adr/0004-permissions-not-roles.md)), with every route swept as every role.
> Failure-based rate limits on sign-in, MFA and refresh, a per-user API budget, and four-eyes
> approvals for granting account management and removing an administrator's MFA
> ([ADR-0005](docs/adr/0005-rate-limits-and-four-eyes-approvals.md)). Provenance labels on
> security data and a registry of the open-source tools, with write-only credentials, an
> SSRF-safe health probe and four eyes for pausing or disconnecting a live tool
> ([ADR-0006](docs/adr/0006-provenance-and-integration-registry.md)). The interface: sign-in
> with MFA and first-time setup, the compartmented shell filtered by role, and working Approvals,
> Integrations, Audit Log and Administration pages, with the session kept in memory only
> ([ADR-0007](docs/adr/0007-interface-session-and-shell.md)).

## Run it locally

Requirements: Docker with Compose, `make`, `openssl`.

```bash
make dev               # creates .env with random secrets, builds and starts the stack
make smoke             # platform checks, then identity and tenancy end to end
make verify-hardening  # container, network and HTTP hardening checks
```

Accounts are created by an operator; there are no default credentials:

```bash
make create-admin EMAIL=you@example.com             # ADMINISTRATOR in the lab tenant
make create-tenant SLUG=acme NAME="Acme Corp"       # another tenant (runs as the schema owner)
make create-admin EMAIL=admin@acme.example TENANT=acme
make verify-audit                                   # every tenant's audit hash chain
```

`create-admin` prints a one-time password. Open <http://localhost:8080> and sign in with it: the
interface walks you through choosing your own password and enrolling an authenticator app (any
TOTP app; MFA is required for every role), then shows your recovery codes once. `make smoke`
exercises the same flow through the API.

Four-eyes approvals need a second person: create a second administrator with `make create-admin`
(the audited break-glass path), and Security Engineers from **Administration** in the interface.

| Service | Bound to | Notes |
|---|---|---|
| `web` | `127.0.0.1:8080` | nginx: serves the SPA, proxies `/api/*`, strict CSP and cross-origin isolation |
| `api` | `127.0.0.1:8000` | FastAPI as the `palisade_app` database role |
| `worker` | — | syncs every active integration on a schedule (same role; no JWT key, no port) |
| `migrate` | — | one-shot Alembic run as `palisade_migrator`, before the API starts |
| `db` | internal network only | PostgreSQL 18, never published to the host |

Operations, each with a runbook:

```bash
make backup                                         # encrypted, verified backup into backups/
make restore FILE=backups/palisade-<time>.dump.gpg  # replace the database, then verify the audit chains
make rotate-keys CHECK=1                            # is anything still under a previous key?
```

The Wazuh lab (optional, about 4 GB of memory):

```bash
make wazuh          # the official Wazuh single-node deployment beside the stack, pinned
make wazuh-login    # what to type into Palisade Forged: address, read-only login, fingerprint
make smoke-wazuh    # end to end: register, pin, sign in, sync assets, alerts and vulnerabilities
make refresh-intel  # read CISA KEV, Vulnrichment and FIRST EPSS now (the worker does it daily)
make wazuh-down     # stop it; its data is kept
```

[The Wazuh lab](docs/runbooks/wazuh-lab.md),
[backup and restore](docs/runbooks/backup-restore.md) and
[key rotation](docs/runbooks/key-rotation.md) say when and how. On a machine whose root filesystem
is btrfs, [Docker's data without copy-on-write](docs/runbooks/docker-on-btrfs.md) is a one-time step
before the Greenbone lab. To keep the labs' data on an external disk instead, and unplug it safely, see
[the labs' data on another disk](docs/runbooks/lab-storage.md). Keep `PALISADE_BACKUP_PASSPHRASE`
and `PALISADE_MFA_ENCRYPTION_KEY` from `.env` in a password manager: without them no backup can be
restored.

`make help` lists every target. `make down` stops the stack; `make clean` also deletes its data.

Running another stack on 8080/8000 (SentinelEdge uses both)? Set `PALISADE_WEB_PORT` and
`PALISADE_API_PORT` in `.env`, keep the first `PALISADE_PUBLIC_ORIGINS` entry in step, then
`docker compose down && make dev`. If `make dev` ever fails partway, the startup diagnosis says
why; `docker compose down && make dev` recreates any half-configured container.

## How changes are made

Every change is tested on localhost before it reaches GitHub:

1. `make check`: lint, strict types, tests against a real PostgreSQL with a 90% coverage gate,
   Bandit, pip-audit, npm audit, Gitleaks.
2. `make dev && make smoke && make verify-hardening` on the running stack.
3. The owner runs the slice on their own machine and confirms it works.
4. Only then is the slice pushed; CI repeats every gate, including the full Docker stack, a
   backup and restore round trip, and a Trivy scan of every image (with a CycloneDX SBOM).

## Repository layout

```
backend/    FastAPI service, Alembic migrations, tests (unit, API, security, integration)
frontend/   React + TypeScript SPA (Vite, Tailwind), served by hardened nginx
db/         bootstrap-roles.sh: the same database privilege model locally, in CI and in AWS
lab/wazuh/   Palisade's changes to the official Wazuh deployment (make wazuh)
scripts/    smoke tests, hardening checks, the Wazuh lab, backup and restore, test-database wrapper, start-up diagnostics
scanning/   Semgrep project rules (tested against annotated examples)
docs/adr/   architecture decision records
docs/runbooks/  operating procedures: the Wazuh lab, backup and restore, key rotation
docs/book/  the project book: technical record and runbook (make book)
```

## Architecture and plan

The Phase 0 architecture (modules, data model, threat model, standards mapping, roadmap and the
lab-to-enterprise blueprint) is maintained as a living document. Decisions taken while building
are recorded in [`docs/adr/`](docs/adr/).

Compliance is mapping and gap analysis only: Palisade Forged never claims FedRAMP, FISMA, CMMC or
ISO certification.
