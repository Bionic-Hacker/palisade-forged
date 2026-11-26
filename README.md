# Palisade Forged

**Engineer. Defend. Govern.**

Palisade Forged is an enterprise security platform for security monitoring and vulnerability
management: one place where scanner, agent and pipeline findings become owned, prioritized,
SLA-tracked work, joined with detections from the SIEM and closed only when a rescan proves the
fix. It runs for close to $0 on a laptop, and every part has a named enterprise equivalent behind
the same interface, so the blueprint scales by configuration rather than rewrite.

It is the successor to [SentinelEdge](https://github.com/Bionic-Hacker/Sentinel-Edge), seeded from
its proven, tested security modules. SentinelEdge stays frozen at v1.0.0.

> **Status: Phase 1, Slice 1 (repository foundation).** The secured base is in place: hardened
> containers, least-privilege database roles, security middleware, health probes, CI gates. Identity,
> tenancy, roles, audit and the full interface arrive in the next Phase 1 slices.

## Run it locally

Requirements: Docker with Compose, `make`, `openssl`.

```bash
make dev               # creates .env with random secrets, builds and starts the stack
make smoke             # end-to-end checks through the browser entry point
make verify-hardening  # container, network and HTTP hardening checks
```

Open <http://localhost:8080>. The foundation page shows the API's liveness and readiness.

| Service | Bound to | Notes |
|---|---|---|
| `web` | `127.0.0.1:8080` | nginx: serves the SPA, proxies `/api/*`, strict CSP and cross-origin isolation |
| `api` | `127.0.0.1:8000` | FastAPI as the `palisade_app` database role |
| `migrate` | — | one-shot Alembic run as `palisade_migrator`, before the API starts |
| `db` | internal network only | PostgreSQL 17, never published to the host |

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
4. Only then is the slice pushed; CI repeats every gate, including the full Docker stack.

## Repository layout

```
backend/    FastAPI service, Alembic migrations, tests (unit, API, security, integration)
frontend/   React + TypeScript SPA (Vite, Tailwind), served by hardened nginx
db/         bootstrap-roles.sh: the same database privilege model locally, in CI and in AWS
scripts/    smoke test, hardening checks, test-database wrapper, start-up diagnostics
scanning/   Semgrep project rules (tested against annotated examples)
docs/adr/   architecture decision records
```

## Architecture and plan

The Phase 0 architecture (modules, data model, threat model, standards mapping, roadmap and the
lab-to-enterprise blueprint) is maintained as a living document. Decisions taken while building
are recorded in [`docs/adr/`](docs/adr/).

Compliance is mapping and gap analysis only: Palisade Forged never claims FedRAMP, FISMA, CMMC or
ISO certification.
