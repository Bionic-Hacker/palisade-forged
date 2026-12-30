<div class="part" markdown="1">
<p class="part-num">Part VI</p>
# Looking forward {#part-5}
<p class="part-lede">What comes next, and the limits this volume leaves open.</p>
</div>

# 25 · Next slices and open gaps {#ch-25}

## Phase 3, after scans under approval

Phase 2 ended with findings that carry deadlines, an accountable way to carry risk, and a monthly report; the evidence for each control is in `docs/phase-2-exit-review.md`. Phase 3's first slice (Chapter 20) adds Greenbone's scans as a second source of vulnerability findings, read-only, CVE by CVE. Its second (Chapter 21) imports the results without a CVE, with a deadline policy of their own (ADR-0020), Chapter 22 exports the whole programme as a POA&M in NIST OSCAL (ADR-0021), Chapter 23 adds FedRAMP's 2026 evaluation and its two vulnerability reports (ADR-0022), and Chapter 24 lets Palisade start scans inside approved scopes (ADR-0023). The slice after it:

- **Rescan to verify.** After a fix, a rescan of just that host inside its scope, offered on the finding itself, so a finding can be closed on proof the same day rather than at the next scheduled scan.

In a cloud deployment the platform runs in AWS, but a network scanner has to sit where it can reach the hosts it scans, so the design keeps Greenbone's scanner separable from its manager: a sensor in each network, connecting back over a pinned link, as commercial scanners do. The connector does not change.

Phase 0's priority and SLA model (P1 to P5, 7 to 180 days) was replaced in Slice 6 by CISA BOD 26-04's deadlines (Chapter 16).

## Phase 4: Remediation

Palisade already decides what to fix first, by when, and who accepted the risk of not fixing it, and it closes a finding only on a fresh scan. What it does not do is get the fix made. Phase 4 closes that loop, in the order the owner chose: the parts that change nothing on a host first, execution last and optional.

The design follows how remediation is done in practice. In an enterprise, the vulnerability management team does not patch machines: operations teams do, through their own tools and change process. At a managed service provider, the client's RMM already deploys patches. What both lack is the governance around the fix: priority, deadline, approval and proof. Palisade supplies that, and hands the work to the tools that make the change.

- **Remediation plans.** A group from "By remediation" (one fix, many findings) becomes a plan: the hosts, an owner, a maintenance window, an execution level and an approval. Level 1 is automatic for pre-approved routine updates, level 2 needs an approval, level 3 is manual only; the level follows the asset's exposure and criticality.
- **Hand-off.** A plan opens a change or ticket where the fixing team works (ServiceNow, Jira, or an MSP's RMM or PSA) and links it back to its findings, so status flows both ways and the deadline is never retyped.
- **Verification.** When the ticket says done, Palisade starts or waits for a rescan of those hosts and resolves the findings only on a clean result. A ticket closed while its finding is still reported is flagged, not trusted: a script or a ticket saying "fixed" is not proof.
- **Optional execution.** Last, and off by default: a separate executor runs approved, allowlisted playbooks (Ansible on Linux, WinRM with winget or PSWindowsUpdate on Windows, or an RMM's own API), proven first in the lab on `lab-linux-01` and the Windows test VM.

Execution changes the platform's most important security property. Today every tool account the API can use is read-only (TB4; the worker's one scan-only account can only start scans inside approved scopes, Chapter 24), so a compromised Palisade can read findings but change nothing on any host. An executor needs rights to change every endpoint it reaches, which would make a compromised platform a way to push commands to all of them at once, as the 2021 Kaseya VSA attack did through an RMM. ADR-0019 (Proposed) sets the boundary before any of it is built: the executor is a separate service with its own credentials that the API cannot reach, it pulls jobs rather than taking commands, every job must carry a valid approval and signature, and a job names a playbook from an allowlist with checked parameters, never a command. Scanning and fixing keep separate accounts, so the scanning accounts stay read-only.

Rollback is a snapshot or backup taken before the change where one is possible, because many package upgrades cannot be cleanly reversed. Containment (isolating a host, blocking an address) belongs to incident response in Phase 5, not here.

## AI ControlPlane: Phase 6, brought forward

The owner decided at the end of December to make AI security a product area of Palisade Forged, named AI ControlPlane, beside Security Operations, Vulnerability Management and Governance and Risk, on one shared foundation of identity, tenancy, permissions, audit, integrations, policy and approvals. Phase 6 is brought forward and built as a second track beside Phases 3 and 4: nothing in them depends on it, and Phase 4's executor needs the same single-use grants it builds. Six decision records set the design before any code. They were reviewed together, which found five places where one record contradicted another or left a gap: an observe-mode rule that could have let a denied call through, a gateway database role too narrow for what the other records asked of it, content purging that broke the append-only event table, seals that could skip an event committed late, and a delegated MSP administrator who could have hidden their own access. Each was closed in the record itself, and all six were accepted on 30 December. The gateway's role now follows one rule: every write it can make records something or moves state toward deny, never toward allow.

The guiding choice is to enforce on actions and observe on text. Whether a prompt is an injection can only be guessed; which tools an agent may call, with which arguments, after whose approval, can be enforced every time. So the first product is an MCP gateway, and prompt inspection comes later, described as detection and never as a guarantee.

| Slice | What it adds | Decision |
|---|---|---|
| A1 | The AI domain; agents with Palisade-issued tokens; MCP servers as integrations; tools pinned by their definition's hash | ADR-0024 |
| A2 | Policies as immutable versions, default deny, publication through four eyes, enforce or observe per rule | ADR-0026 |
| A3 | `ai-gateway`: a separate process with its own database role and key; every write that role can make records something or moves state toward deny, never toward allow; MCP over Streamable HTTP; deny means the call never reaches the server | ADR-0025 |
| A4 | Approval of a held call as a single-use grant bound to the exact call, re-checked before it runs | ADR-0027 |
| A5 | AI events in their own append-only store, sealed into the audit chain, exported to Wazuh; the AI security dashboard | ADR-0028 |
{: .caption="Table 25.1 · AI ControlPlane, Phase A"}

Phase B adds model providers (OpenAI and Anthropic first, then Amazon Bedrock) with prompt and response inspection; Phase C adds AI application testing, RAG tenant-isolation checks and governance references to NIST AI RMF and ISO/IEC 42001, as evidence and never as compliance claims. A commercial track, Phase M, gives a managed service provider one sign-in across its customers through delegations each customer can see and revoke (ADR-0029), with single sign-on, tenant provisioning and usage counters.

## Dependency upkeep before Phase 3

Before Phase 3 began, the Dependabot backlog, some of it from Phase 1, was cleared in one change, re-resolved against current releases rather than replayed from stale pull requests: 26 runtime and 25 development Python packages (FastAPI 0.165, cryptography 51, SQLAlchemy 2.1.9), React 19.3.1 and the frontend build and test tooling, and two GitHub Actions. ESLint 10 and TypeScript 7 stay held back, as Dependabot's configuration records, until the lint plugins support them. Dependabot now leaves PostgreSQL's major version alone, because that version follows Amazon RDS and moves with `make upgrade-db` (Chapter 19).

The update broke one test, and the break was worth more than the fix. The tenant-isolation test that edits a refresh token's tenant prefix began to get 200 instead of 401. Tried directly, the server refused the edited token and accepted the genuine one: Palisade was right. The new test client files a sign-in's cookie under its own domain, so the test's `cookies.set()` added the edited token beside the genuine one rather than replacing it, and the server read the genuine one. The test now clears the cookie jar, sets the one token, and asserts that only one refresh cookie is present, so a future change in the test client cannot quietly turn this check into one that passes for the wrong reason.

## Dependency upkeep, December

The eight Dependabot pull requests open in mid-December (#49 to #56) were applied together in one change, so the full suite and the smoke tests ran once against the combined set rather than eight times against pieces of it. On the backend: FastAPI 0.168 (with Starlette 1.10), cryptography 51.0.1, boto3 and botocore 1.44.23, and, for development, ruff 0.17.7 and the httpx2 test client 2.18.1. On the frontend: Vite 8.4.2, jsdom 31.2.0, typescript-eslint 8.75.0, the user-event test library and Node's type definitions, and the Inter and JetBrains Mono font packages. Every package is still installed by hash.

Two of the pull requests edited the same lines of `package-lock.json`, so the font update was re-resolved with npm rather than patched in. Re-resolving also moved a development-only copy of `semver` past a regular-expression denial-of-service advisory (GHSA-rfgr-cjwv-66j6), which leaves `npm audit` and `pip-audit` both reporting nothing. None of it ships to a browser: the advisory was in a lint tool's dependency.

## Dependency upkeep, late December

The eight Dependabot pull requests open at the end of December (#70 to #77) were applied together in one change, as before. On the backend: FastAPI 0.168.3, uvicorn 0.58.0, psycopg 3.3.10, urllib3 2.8.1, and boto3 1.45.5 with botocore 1.45.10 (the newest patch boto3 allows; Dependabot had picked 1.45.7). On the frontend: React Router 7.18.8, Vite 8.4.4, jsdom 31.3.0, typescript-eslint 8.76.0 and React's type definitions. The PostgreSQL 18 image moved to a newer build under the same tag, pinned by its new digest in the image files, in CI's test database and in `scripts/with-test-db.sh`, which Dependabot had left on the old one. Every package is still installed by hash, and `npm audit` and `pip-audit` report nothing.

One of the eight, the React Router update, had failed CI's Wazuh end-to-end job: an audit record did not come back from Wazuh within the job's six-minute wait. That job never builds the interface, so the router could not cause it; it was a timing failure in the lab, and the combined change runs the job again.

## A test that expired

On 16 December the frontend suite failed on a change that touched only the book. One test checks that a finding with accepted risk shows "Risk accepted" and that nothing in the table reads "overdue". The shared test finding carried a fixed deadline of 13 December, written when that date was two weeks away; once it passed, a second finding in the same table read "overdue by 4 days", and the test failed on every branch. Nothing in the product was wrong.

The fix pins the clock rather than moving the date. Every frontend test now runs at a fixed moment, 1 December 2026 (`frontend/src/test/clock.ts`), with only `Date` faked so user events and timers behave as before. Code that runs while a test file is loaded, outside a test, still sees the real clock, so the Manager Report tests pass that fixed moment to `periodFor` themselves. A fixture date can no longer go stale, because "now" no longer moves.

## One less pull from Docker Hub

The lab-storage change (#47) failed CI three times in a row before a fourth run passed, and the code was never the cause. Each time, the local-stack and database-upgrade jobs stopped before building anything: Docker Hub's sign-in service answered 401, then 429 ("too many failed login attempts"), for `docker/dockerfile:1.7`. That image is the Dockerfile parser named by the `# syntax=` line at the top of each Dockerfile. BuildKit fetches it from Docker Hub on every build, before the base image, so every job that built the stack depended on one extra Docker Hub sign-in.

Nothing in Palisade's Dockerfiles needs it. They use multi-stage builds, `ARG` before `FROM`, `COPY --chown`, `COPY --chmod` and a named build context, all of which the parser built into Docker Engine 23 and later already understands. The `# syntax=` lines are gone, and a build now goes straight to its pinned base images. Those base images still come from Docker Hub by digest. If their pulls start failing too, the next step is a registry mirror for CI, chosen so the same digests still verify.

## Open gaps

| Gap | Why it matters | Planned answer |
|---|---|---|
| Images are scanned but not signed | A registry could serve a substituted image | cosign signing and verification with the AWS deployment |
| Push connectors cannot send data | Suricata, Zeek and Nuclei need ingest tokens issued by Palisade | Ingest tokens with ingestion |
| Fixed-window rate limits | A burst at a window boundary can reach twice the limit | Acceptable in the lab; a sliding window or the gateway's limiter at scale |
| Account management in the interface is partial | Role changes, deactivation and MFA resets are API-only | Add to Administration; the API, approvals and tests exist |
| The lab runs over plain HTTP on localhost | HSTS is sent but has no effect without TLS | TLS at the edge in AWS; deployed settings already refuse insecure configuration |
| Wazuh's indexer admin password is the published lab default | Usable by anything on the machine that reaches the dashboard | The dashboard listens only on this machine and the indexer is unpublished; changing it is part of the cloud deployment |
| Detections are read-only | Triage needs acknowledge, assign and close | Recorded beside a detection with Incidents (Phase 5), never by editing it |
| The report is computed from every finding on each request | Slow at tens of thousands of hosts | Aggregate in SQL or a nightly summary when it matters |
| Greenbone's lab images are pulled by tag | An upstream image could change under the same tag | The compose file is pinned by commit and SHA-256; pin the images by digest once Greenbone's registry can be resolved in CI |
| FedRAMP's historical activity feed, monthly human-readable report and incident handling are not built | VER-TFR-MRH, VER-TFR-MHR and VER-TFR-IRI are met outside Palisade | A later slice, if an organisation needs Palisade to produce them (ADR-0022) |
| The POA&M names no controls | A GRC tool cannot link a weakness to the NIST SP 800-53 control it affects | A later slice: an OSCAL component definition mapping Palisade's findings and safeguards to controls (ADR-0021) |
| A stale gvmd cache turns CVE results into No CVE findings | Until the cache is rebuilt, real CVEs get ADR-0020 deadlines, then resolve as their CVE findings open | `make greenbone-wait` restarts gvmd once; detect it in the connector when a real sample of the fault is captured |
| Exposure not set means internal for results without a CVE | A weakness on an unclassified internet-facing host gets 30 or 90 days, not 14 or 60 | Set every host's exposure on Assets; the reason on each deadline names the assumption (ADR-0020) |
| Greenbone keeps every task Palisade created | Its task list grows with each scan | By design: deleting them would need delete rights the scan account deliberately lacks; clean up as an administrator in Greenbone if needed (ADR-0023) |
| The scan key has no rotation slot | Rotating it means storing the scan login again | `make scan-key` on a new key, then `make scan-login` (ADR-0023) |
| Palisade tracks a fix but cannot hand it over | The team that patches works in its own ticketing or RMM tool, so Palisade's deadline is retyped by hand | Phase 4: remediation plans and ticket hand-off |
| Restore re-sends exported audit records | Wazuh may see records twice after a restore | Accepted: the chain check is unaffected and nothing is lost |
{: .caption="Table 25.2 · Gaps carried into the next volume"}

## How this book grows

Each merged slice adds its chapter to the part for its phase (II, III or IV), and any procedure it changes is updated in Part V in the same pass. Appendices A to E are regenerated from the repository at each update. The colophon records which slices a printing covers.
