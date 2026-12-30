<div class="part" markdown="1">
<p class="part-num">Part I</p>
# Foundations {#part-1}
<p class="part-lede">What Palisade Forged is, the architecture it was designed against, and the process every change goes through.</p>
</div>

# 1 · What Palisade Forged is {#ch-1}

<p class="lede">An enterprise security monitoring and vulnerability management platform, built on free and open-source tools, that runs for close to $0 on one machine and is designed so the same blueprint scales to an enterprise by configuration rather than rewrite.</p>

## The problem it addresses

A security team that does both monitoring and vulnerability management usually works across separate tools: a SIEM for alerts, one or more scanners for vulnerabilities, a ticketing system for remediation, and spreadsheets to join them. The questions a security manager actually asks cross those boundaries:

- Which assets have an open critical finding *and* an active alert?
- Which teams are breaching their remediation SLAs, and is the mean time to remediate going down?
- Is every log source still sending, and is every asset actually being scanned?
- Which risk exceptions expire in the next 30 days?

Palisade Forged is designed to be the one place where scanner, agent and pipeline findings become **owned, prioritized, SLA-tracked work**, joined with **detections from the SIEM**, and **closed only when a rescan proves the fix**.

## Design commitments

Six commitments run through every chapter of this book.

1. **Free and open-source tools first.** Wazuh (SIEM and XDR), Velociraptor (forensics and response), osquery with Fleet (endpoint inventory), MeshCentral (remote management), Suricata and Zeek (network), OpenVAS and Nuclei (scanning). Paid products are integrated only if a free tier exists (Nessus Essentials is free but not open source, and is labelled so).
2. **Security built in, not bolted on.** Least-privilege database roles, row-level security for tenancy, a hash-chained audit log, four-eyes approvals and an SSRF-safe outbound layer exist before any security data arrives.
3. **Every record says where it came from.** A provenance label (`LIVE`, `IMPORTED`, `MANUAL`, `SIMULATED`, `DEMO`) on every row; simulated data can never pose as real, and only real data counts towards posture and executive metrics.
4. **Every control is proven by a test that fails when the control is broken.** Protections are broken on purpose during each slice to confirm the suite notices.
5. **Multi-tenant from the first table.** An enterprise security team with business units, or a managed security provider with clients, can run one deployment.
6. **Lab to enterprise by configuration.** Every lab component has a named enterprise equivalent behind the same interface (Table 2.3).

## Who it is built for

Palisade Forged is the owner's preparation for an enterprise security monitoring and vulnerability management engineering lead role, and later for architect and consultant work. The Phase 0 plan therefore weights the build towards what such a team is judged on: infrastructure vulnerability management across mixed operating systems, SIEM-centred monitoring, Agile delivery to an internal customer, and product evaluation. Each phase produces evidence a reviewer can rerun, not screenshots.

## Lineage

Palisade Forged is the successor to SentinelEdge, the owner's application, API and edge security platform, frozen at v1.0.0. It is a new repository (`Bionic-Hacker/palisade-forged`), seeded slice by slice from SentinelEdge's proven modules, each ported with its regression tests (ADR-0001). Identifiers were renamed throughout (`PALISADE_` settings, `palisade_*` database roles, the `palisade` schema, the 172.30.87.0/24 edge network) so the two stacks can run side by side.

## The technology

| Layer | Technology |
|---|---|
| API and worker | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic |
| Database | PostgreSQL 18, row-level security, three least-privilege roles |
| Interface | React 19, TypeScript (strict), Vite 8, Tailwind 4, served by hardened nginx |
| Packaging | Docker Compose; non-root, read-only containers with no Linux capabilities |
| First integrated tool | Wazuh 4.14.11 (server API, indexer, agents) |
| CI | GitHub Actions: Gitleaks, Ruff, mypy, Bandit, pip-audit, npm audit, Semgrep, Trivy, CycloneDX SBOM |
{: .caption="Table 1.1 · The stack as built"}

# 2 · The Phase 0 architecture {#ch-2}

<p class="lede">Before any code, Phase 0 set the architecture, the trust boundaries, the data model and the roadmap, and recorded the assumptions for approval. This chapter summarises it and marks what has been built so far.</p>

## A modular monolith

The platform is one FastAPI service split into domain modules, one worker for background jobs, and one PostgreSQL database. Microservices would add cost and operating surface without teaching much at this scale. The planned exception is AI: a separate AI gateway and MCP server, so that model calls and tool execution sit behind a physical trust boundary.

| Component | Responsibility | Status |
|---|---|---|
| Web interface | React SPA: modules, provenance badges, role-filtered navigation | Built (Phase 1, Slice 6) |
| Core API | Identity, permissions, tenancy, audit, approvals, integrations, assets, detections | Built (Phases 1 and 2) |
| Worker | Scheduled syncs; audit export to the SIEM | Built (Phase 2, Slices 3 and 4) |
| Database | PostgreSQL with row-level security, append-only evidence tables | Built |
| Edge | nginx: serves the SPA, proxies `/api/*`, strict CSP | Built (lab); CloudFront and WAF in AWS (planned) |
| Remediation executor | Runs approved, allowlisted playbooks on endpoints, apart from the API | Proposed (Phase 4, ADR-0019) |
| AI gateway, MCP server | Provider adapters, guards, scoped tools | Planned (Phase 6) |
{: .caption="Table 2.1 · Runtime components"}

<figure>
<div class="diagram" markdown="0">
<svg viewBox="0 0 640 304" xmlns="http://www.w3.org/2000/svg" font-family="Inter" font-size="11">
<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#26383a"/></marker></defs>
<rect x="10" y="20" width="110" height="44" rx="6" fill="#eef3f2" stroke="#0f3436"/><text x="65" y="46" text-anchor="middle">Browser</text>
<rect x="160" y="20" width="120" height="44" rx="6" fill="#eef3f2" stroke="#0f3436"/><text x="220" y="40" text-anchor="middle">web (nginx)</text><text x="220" y="54" text-anchor="middle" fill="#4a5659" font-size="9">127.0.0.1:8080</text>
<rect x="320" y="20" width="130" height="44" rx="6" fill="#e1ebe9" stroke="#0f3436"/><text x="385" y="40" text-anchor="middle" font-weight="600">api (FastAPI)</text><text x="385" y="54" text-anchor="middle" fill="#4a5659" font-size="9">palisade_app role</text>
<rect x="320" y="120" width="130" height="44" rx="6" fill="#e1ebe9" stroke="#0f3436"/><text x="385" y="140" text-anchor="middle" font-weight="600">worker</text><text x="385" y="154" text-anchor="middle" fill="#4a5659" font-size="9">no JWT key, no port</text>
<rect x="160" y="220" width="130" height="44" rx="6" fill="#eef3f2" stroke="#0f3436"/><text x="225" y="240" text-anchor="middle">db (PostgreSQL 18)</text><text x="225" y="254" text-anchor="middle" fill="#4a5659" font-size="9">internal network only</text>
<rect x="490" y="70" width="140" height="44" rx="6" fill="#fbf4dc" stroke="#b8863b"/><text x="560" y="90" text-anchor="middle">Wazuh manager</text><text x="560" y="104" text-anchor="middle" fill="#4a5659" font-size="9">API :55000</text>
<rect x="490" y="150" width="140" height="44" rx="6" fill="#fbf4dc" stroke="#b8863b"/><text x="560" y="170" text-anchor="middle">Wazuh indexer</text><text x="560" y="184" text-anchor="middle" fill="#4a5659" font-size="9">alerts :9200</text>
<rect x="490" y="232" width="140" height="44" rx="6" fill="#fbf4dc" stroke="#b8863b"/><text x="560" y="252" text-anchor="middle">palisade-forged agent</text><text x="560" y="266" text-anchor="middle" fill="#4a5659" font-size="9">ships audit export to manager</text>
<line x1="120" y1="42" x2="158" y2="42" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="280" y1="42" x2="318" y2="42" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="350" y1="64" x2="270" y2="218" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="350" y1="164" x2="280" y2="218" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="450" y1="50" x2="488" y2="86" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="450" y1="135" x2="488" y2="100" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="450" y1="150" x2="488" y2="168" stroke="#5f686b" marker-end="url(#a)"/>
<line x1="450" y1="160" x2="488" y2="248" stroke="#b8863b" stroke-dasharray="4 3" marker-end="url(#a)"/>
<text x="428" y="222" text-anchor="middle" fill="#7a5a1e" font-size="9">audit.jsonl</text>
<rect x="470" y="8" width="168" height="276" rx="8" fill="none" stroke="#b8863b" stroke-dasharray="2 3"/>
<text x="554" y="297" text-anchor="middle" fill="#7a5a1e" font-size="9">palisade-tools network (internal)</text>
</svg>
</div>
<figcaption>Figure 2.1 · The lab as built at the end of Phase 2, Slice 4. Solid arrows are requests; dashed lines are the audit export path.</figcaption>
</figure>

## Trust boundaries

The highest risk identified in Phase 0 is that Palisade holds credentials to the security tools and cloud tenants it connects to, so a compromise of the platform becomes a compromise of everything connected to it. The design keeps integration credentials read-only wherever the tool allows, and puts every write path behind an approval.

| # | Boundary | What crosses it | Key control |
|---|---|---|---|
| TB1 | Internet → edge | User HTTPS, bots | WAF and rate limits (AWS, planned); localhost binding in the lab |
| TB2 | Browser → API | Session cookie, JWT, user input | Server-side authorization, CSRF header, input validation, strict CSP |
| TB3 | API → PostgreSQL | Queries, personal data, credential ciphertext | Least-privilege roles, row-level security |
| TB4 | API and worker → tools | Decrypted credentials, API calls | Read-only tool accounts for the API; the worker's one scan-only Greenbone account, for approved scopes only (ADR-0023); certificate pinning, SSRF-safe sessions, egress allow-list |
| TB5–TB6 | Agents → AI gateway (TB5); AI gateway → MCP servers and model providers (TB6) | Agent tokens, tool calls, later prompts | Accepted (ADR-0025), built in slice A3: a separate gateway process with its own database role and key, default deny, fail closed |
| TB7 | CI/CD → cloud | Deploy credentials | Planned with the AWS deployment |
| TB8 | Platform → isolated labs | Test traffic | Labs on networks with no egress |
| TB9 | Executor → endpoints | Approved remediation jobs | Proposed with Phase 4 (ADR-0019): a separate executor that pulls signed, approved jobs naming allowlisted playbooks |
{: .caption="Table 2.2 · Trust boundaries (from the Phase 0 threat model)"}

## From lab to enterprise

| Layer | Lab now | Enterprise blueprint |
|---|---|---|
| Runtime | Docker Compose on one machine | ECS Fargate or EKS across Availability Zones |
| Database | PostgreSQL container | RDS Multi-AZ or Aurora PostgreSQL |
| Secrets and keys | Keys in `.env`, two-slot rotation | AWS KMS and Secrets Manager behind the same `SecretBox` interface |
| SIEM | Wazuh single-node, pinned | Wazuh cluster, or Splunk Enterprise Security, behind the same connector model |
| Scanning | OpenVAS, Nuclei, Nessus Essentials | Tenable, Qualys or Rapid7 with distributed scanners |
| Rate limits | Fixed windows counted in PostgreSQL | Redis or the API gateway, behind the same `RateLimiter` interface |
| Backups | `pg_dump` into `gpg`, restore-tested | RDS automated backups, point-in-time recovery, cross-account copies |
| Tenancy | One customer tenant | Many business units or clients, same row-level security |
{: .caption="Table 2.3 · Lab components and their enterprise equivalents"}

## The roadmap

Phase 0 laid out six phases, each ending with a tagged release, evidence and a stop for approval. Phase 1 is complete (v0.1.0) and so is Phase 2 (its exit review is `docs/phase-2-exit-review.md`). At the Phase 2 gate the owner gave network scanning with OpenVAS a phase of its own, so the later phases moved down by one. During Phase 3 the owner added remediation as Phase 4, right after scanning, so the phases after it moved down by one again; the order of later work stays under review at each gate.

| Phase | Scope | Status |
|---|---|---|
| 0 | Architecture, threat model, data model, roadmap | Approved |
| 1 | Secure foundation: identity, tenancy, permissions, audit, approvals, provenance, integration registry, interface | Complete (v0.1.0) |
| 2 | Operations hardening and the first integration: key rotation, backups, image scanning; Wazuh assets, alerts, audit trail and vulnerabilities; BOD 26-04 deadlines, risk exceptions, the manager report | Complete (Slices 1–8) |
| 3 | Network vulnerability scanning with OpenVAS: import, approved scan scope and scheduling, rescan verification | Next |
| 4 | Remediation: plans, hand-off to the fixing team's tools, verification by rescan; optional execution through a separate executor | Planned |
| 5 | Security monitoring at depth: detection triage, incidents, endpoint response | Planned |
| 6 | AI application security, now AI ControlPlane: agent and MCP inventory, an MCP gateway that enforces tool policy and human approval, AI events; later prompt inspection, RAG authorization, an attack harness | Accepted (ADR-0024 to ADR-0028); built as a track beside Phases 3 and 4 |
| 7 | DevSecOps and governance: pipeline view, control crosswalk, risk register | Planned |
| 8 | Deployment, hardening and validation in AWS; enterprise deployment design | Planned |
{: .caption="Table 2.4 · Phases and status at the time of this volume"}

# 3 · How it is built {#ch-3}

<p class="lede">Small slices, each its own pull request, each proven on two machines before it merges.</p>

## Slices

Each phase is delivered as slices: a slice is one coherent capability with its code, its tests, its migration, its documentation and its ADR. A slice is small enough to review in one sitting and large enough to demonstrate something end to end.

## The gate

The owner's standing rule is that **every code change is tested on localhost before it is pushed to GitHub**. In practice each slice passes through five steps.

1. **Claude's workspace:** the full backend and frontend test suites against a real PostgreSQL, lint and strict type checks, Semgrep's project rules, Gitleaks, the live stack's smoke tests, and a headless-browser walk-through against the production build and its CSP.
2. **Draft pull request:** the branch is pushed as a draft so CI runs every gate while the owner tests.
3. **The owner's localhost check:** `make dev`, the smoke tests and the hardening checks on the owner's own machine (Garuda Linux). The owner confirms, or reports what broke.
4. **CI green:** every job passes on the final commit.
5. **Squash-merge:** each slice lands on `main` as one commit, so every commit on `main` passes on its own (a recommendation from the Phase 1 exit review, adopted from Phase 2). Tags and releases are created by the owner.

The owner's localhost checks have repeatedly caught what automated gates could not: a port clash with SentinelEdge, a half-configured container, an upgrade from an older `.env`, and, in Phase 2, certificates regenerated under running containers (Chapter 14). Each became a fix and, where possible, a new check.

## Continuous integration

| Job | What it runs |
|---|---|
| Secret scan | Gitleaks over the full history |
| Backend | Ruff, mypy (strict), Bandit, pip-audit, tests against PostgreSQL with a 90% coverage gate, schema-drift check |
| Frontend | ESLint, TypeScript (strict), unit and component tests, production build, npm audit |
| SAST | Semgrep project rules (with their own tests) plus registry rulesets for Python, TypeScript and React |
| Local stack | The full Compose stack, smoke tests, hardening checks, a backup-and-restore round trip, a key-rotation check |
| Container images | Trivy (blocking on fixable HIGH and CRITICAL), CycloneDX SBOM per image, base-image freshness |
| Wazuh lab | `make wazuh`, hardening and port checks, `make smoke-wazuh` end to end against real Wazuh |
{: .caption="Table 3.1 · CI jobs on every pull request"}

## Definition of done

A feature is done when its code, its positive and negative tests, its threat-model entry, its control mapping and its evidence all exist. In each slice, protections are broken on purpose and the suite is run to confirm it fails; a control whose test still passes when the control is removed is not considered proven.

## Architecture decision records

Every significant design choice is written up in `docs/adr/` with its context, the decision, the alternatives considered and the consequences. Appendix E lists them. The book's chapters summarise the ADRs; the ADRs remain the authority.
