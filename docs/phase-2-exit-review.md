# Palisade Forged: Phase 2 exit review

2026-12-01 · Derrick L. Mack

## Summary

Phase 2 is complete and ready to tag as v0.2.0. Palisade Forged is now connected to a real tool:
Wazuh's agents, alerts and vulnerability state flow in over a pinned, read-only connection. Every
open vulnerability has a deadline under CISA BOD 26-04, risk can be carried only by a four-eyes,
expiring exception, and a manager report shows deadlines met, missed and excepted with the
evidence behind each number. Palisade's own audit log is watched by Wazuh, so the platform is
monitored by the tool it monitors.

Phase 2 shipped in eight slices, ten pull requests (#23, #26 to #28, #31 to #35), plus the
project book (#29) and a dependency patch found while closing the phase (#36). Each slice passed
both gates before merging: the full local gate on Claude's workspace (tests, scanners, smoke tests
against the running stack, a headless-browser walk-through on the production build and its CSP),
then the owner's own localhost run.

**What Phase 2 delivers:**

- **Operations:** encryption key rotation with a previous-key window, encrypted backups with a
  tested restore that re-verifies the audit chain, and container image scanning with an SBOM
- **The Wazuh connector:** a read-only account, certificate pinning instead of trust-on-first-use,
  credentials sealed to the integration, and a LIVE asset inventory
- **Detections:** Wazuh alerts synced by a scheduled worker, read-only, with provenance
- **Monitoring the monitor:** Palisade's hash-chained audit log exported to Wazuh, where Palisade's
  rules (mapped to MITRE ATT&CK) catch brute force, stolen sessions, SSRF probes and tampering
- **Findings:** Wazuh's vulnerability state as findings that open, resolve and reopen with a history,
  grouped into the upgrades that fix them
- **Deadlines:** CISA BOD 26-04 remediation deadlines from exposure, KEV, SSVC automatable and
  technical impact, read from CISA's and FIRST's public feeds; unknown inputs assumed the riskier way
  and marked "assumed"; forensic triage flagged where the directive requires it
- **Risk exceptions:** a reason, a second person's approval, at most 90 days (14 for KEV), never for
  forensic triage, never renewed, frozen by the database, and alerted on in Wazuh
- **The manager report:** met, missed, excepted and pending, the on-time rate, time to remediate,
  the backlog now, and a CSV of the evidence, audited on export

## Evidence

Every gate passes on `main` at merge commit `29d1bda` (#36), run fresh for this review on 2026-12-01.

| Gate | What it checks | Result on main |
| --- | --- | --- |
| Backend tests | Unit, API, security and database tests against real PostgreSQL | 685 passed, 97% coverage (gate: 90%) |
| Security-marked tests | Tenancy, permissions, approvals, pinning, credentials, exceptions | 389 of the 685 |
| Frontend tests | Session, pages, deadlines, exceptions, report | 63 passed |
| Ruff, mypy strict, ESLint, TypeScript strict | Lint and types, backend and frontend | Clean |
| Bandit | Python SAST | No findings |
| Semgrep | 13 project rules (each with its own tests) plus registry rulesets in CI | No findings; 13 of 13 rule tests pass |
| pip-audit, npm audit | Known-vulnerable dependencies | None found (after #36) |
| Trivy | Vulnerabilities in the built images, with a CycloneDX SBOM | Passes in CI |
| Gitleaks | Secrets in the history of `main` | No leaks (see "Commit and CI history" for one outside `main`) |
| Schema drift | ORM models match the eleven migrations | No drift |
| Identity smoke | Sign-ins, MFA, tenancy, permissions, approvals, rate limits, integrations | 75 checks pass |
| Wazuh smoke | Register, pin, sign in, sync, alerts, worker, audit export, findings lifecycle, deadlines, exceptions, report | 69 checks pass against the stand-in; 1 skip (EPSS, unreachable from Claude's workspace) |
| Wazuh lab end to end (CI) | The same against a real Wazuh 4.14 manager, indexer and agents, with Palisade's rules tested in `wazuh-logtest` | Passes on every merged slice |
| Hardening | Non-root, read-only filesystems, no capabilities, internal database network, localhost-only binding | Passes in CI |
| Browser | Headless Chrome on the production build and CSP | Every slice's walk-through passes, no CSP violations or console errors |

The owner's machine passed `make dev`, `make wazuh` and `make smoke-wazuh` for every slice before
it merged, against the real Wazuh lab.

## Controls by slice

Each control is enforced in code or in the database, and has a test that fails if it breaks. File
names are under `backend/tests/` unless noted.

| Slice | Control | How it is enforced | Proven by |
| --- | --- | --- | --- |
| 1 Operations | Keys can be rotated | Previous-key window for MFA and credential encryption; a re-encryption command | `integration/test_key_rotation.py` |
| 1 Operations | Backups restore, with evidence intact | Encrypted dumps; restore re-verifies every tenant's audit chain | CI backs up, restores, then re-runs the audit-chain check and smoke tests; runbook `backup-restore.md` |
| 1 Operations | Known-vulnerable images do not ship | Trivy blocks high and critical findings; SBOM per build; base images pinned by digest with a freshness check | CI "Container images" job |
| 2 Wazuh | The tool is who it says it is | The certificate's SHA-256 is pinned by an engineer; a changed certificate refuses the connection | `unit/test_wazuh_client.py`, `integration/test_wazuh_connector.py` |
| 2 Wazuh | Palisade cannot change Wazuh | A read-only Wazuh account and indexer role; `make wazuh` proves writes and deletes are refused | `scripts/wazuh.sh`, CI end to end |
| 3 Detections | Alerts are evidence, not editable records | Synced read-only with provenance; the app role cannot update or delete them | `integration/test_wazuh_alerts.py` |
| 4 Audit | An attacker cannot quietly rewrite history | The audit log is exported to Wazuh, which holds an independent copy and alerts on chain breaks and tampering | `integration/test_audit_export.py`, rule tests in `wazuh-logtest` |
| 5 Findings | A finding resolves only on proof | Resolved only when a complete, consistent read no longer contains it; partial reads resolve nothing | `unit/test_wazuh_vulnerabilities_client.py`, `integration/test_vulnerabilities.py` |
| 6 Deadlines | Deadlines follow the directive, not opinion | The 16-row BOD 26-04 table; unknowns assumed the riskier way; feed refreshes that shrink KEV by over 10% are refused | `unit/test_remediation.py`, `unit/test_intel_feeds.py`, `integration/test_deadlines.py` (including the shrunken-catalogue refusal) |
| 6 Deadlines | Downgrading exposure is visible | Setting an asset internal is audited and alerted on in Wazuh (rule 100214) | `integration/test_deadlines.py`, rule tests |
| 7 Exceptions | Accepting risk needs two people and expires | Four-eyes approval; 90 days (14 for KEV), database cap 180; never for forensic triage; a trigger freezes the record | `integration/test_exceptions.py` |
| 8 Report | The numbers match the evidence | Outcomes defined once; only LIVE and IMPORTED findings; the CSV is the rows behind every count | `integration/test_reports.py` |
| 8 Report | The export cannot attack its reader | Formula-injection prefix on every cell; hosts only for roles that may read assets; every export audited | `integration/test_reports.py` |

## Commit and CI history

Every commit on `main` from Phase 2 is a squash-merge and passed CI on the pull request. Along the
way, CI caught what the local gate missed; each failure was fixed in the next commit on the branch.

| Pull request | Failures on the branch | What CI caught |
| --- | --- | --- |
| #23 Slice 1 | 7 of 10 commits | The first image scan: vulnerable base image packages, then the work to move nginx to the mainline line and remove gosu (ADR-0008) |
| #26 Slice 2 | 2 of 5 | The real Wazuh API's timing on user creation; a suppression comment over ruff's line length |
| #27 Slice 3 | 2 of 9 | The worker refused to start without a JWT key it does not need |
| #28 Slice 4 | 6 of 12 | Root-owned Wazuh certificates and agents losing their keys when containers were recreated (ADR-0011) |
| #31 Slice 5 | 2 of 4 | Gitleaks on the temporary CI probe's Wazuh lab default, still in the branch's history (the squash-merge kept it off `main`); a delete-refusal check that needed a concrete index name |
| #32, #33, #34 | None | Passed on their first run |
| #35 Slice 8 | 1 of 2 | An inline style on the report's bars that the local Semgrep run missed because it did not scan the frontend; the local gate now does |

After #35 merged, CI on `main` failed `npm audit`: three advisories in react-router and cross-spawn
were published between the PR's last run and the merge. None was reachable (Palisade does no
server-side rendering, and cross-spawn is Windows-only build tooling), and #36 patched them.

Gitleaks over every ref finds one value outside `main`: `admin:SecretPassword`, Wazuh's published
lab default, in a temporary CI probe step on the closed pull request #30. It authenticated to a
throwaway container inside CI and is not a credential of this project; GitHub keeps closed pull
request refs, so it is recorded here rather than hidden.

The owner's localhost runs shaped the work as well as checking it: a lab image carrying a known
CVE was replaced rather than kept as test data, and the vulnerability lifecycle is proven with a
fixture index instead (#32). Wazuh reporting the Arch Linux lab hosts as Amazon Linux was looked
at and left as is, at the owner's call.

## Known gaps

None blocks the v0.2.0 tag.

| Gap | Why it matters | Planned answer |
| --- | --- | --- |
| One vulnerability source | An agent sees installed packages, not what a host exposes on the network | OpenVAS (Greenbone Community Edition), Phase 3 |
| The BOD 26-04 table is reconstructed from secondary sources | A row could differ from the directive | The owner checks it against Appendix A of the directive |
| Images are scanned but not signed | A registry could serve a substituted image | cosign with the AWS deployment |
| Detections are read-only | Triage needs acknowledge, assign and close | Incidents (Phase 4), recorded beside a detection, never by editing it |
| Wazuh's indexer admin password is the published lab default | Usable by anything on the machine that reaches the dashboard | The dashboard is localhost-only and the indexer unpublished; changed in the cloud deployment |
| The report is computed on each request | Slow at tens of thousands of hosts | Aggregate in SQL or a nightly summary when it matters |
| Push connectors cannot send data | Suricata, Zeek and Nuclei need ingest tokens | Ingest tokens with ingestion |
| Dependabot's PostgreSQL 17 to 19 bump (#24) is open | A major database upgrade needs a dump-and-restore path | Tested with the backup and restore drill before merging |
| The lab runs over plain HTTP on localhost | HSTS has no effect without TLS | TLS at the edge in AWS |
| Patch automation | Palisade reports what to fix but applies nothing | Tabled by the owner |

## The roadmap from here

OpenVAS gets a phase of its own, so the later phases move down by one.

| Phase | Scope |
| --- | --- |
| 3 | Network vulnerability scanning with OpenVAS: import, approved scan scope and scheduling, rescan verification |
| 4 | Security monitoring at depth: detection triage, incidents, endpoint response |
| 5 | AI application security |
| 6 | DevSecOps and governance |
| 7 | Deployment, hardening and validation in AWS; enterprise deployment design |

## Decision records

| Record | Decision |
| --- | --- |
| [ADR-0008](adr/0008-key-rotation-backups-image-scanning.md) | Key rotation, encrypted backups, and image scanning |
| [ADR-0009](adr/0009-wazuh-connector-pinning-and-assets.md) | The Wazuh connector, certificate pinning, and the asset inventory |
| [ADR-0010](adr/0010-wazuh-alerts-detections-and-worker.md) | Wazuh alerts into Detections, and a scheduled worker |
| [ADR-0011](adr/0011-audit-log-to-wazuh.md) | Palisade's audit log into Wazuh, watched by Wazuh's own rules |
| [ADR-0012](adr/0012-findings-and-vulnerabilities-from-wazuh.md) | Findings, and vulnerabilities from Wazuh |
| [ADR-0013](adr/0013-remediation-deadlines-bod-26-04.md) | Remediation deadlines under CISA BOD 26-04 |
| [ADR-0014](adr/0014-risk-exceptions.md) | Risk exceptions |
| [ADR-0015](adr/0015-vulnerability-report.md) | The vulnerability management report |

Runbooks for every procedure are in `docs/runbooks/`, and the project book, *Building Palisade
Forged*, covers both phases with a runbook part (`make book`).
