# ADR-0020: Network scan results without a CVE, and their deadlines

- Status: Accepted
- Date: 2026-12-17
- Slice: Phase 3, Slice 2

## Context
Greenbone finds problems that have no CVE: a server that still accepts TLS 1.0, a weak SSH or RDP
cipher, a default login on an admin console, a management page reachable from anywhere. These are
often the findings an attacker reaches first. Slice 1 (ADR-0017) imported only results that name
a CVE and counted the rest, because every deadline in Palisade came from CISA BOD 26-04 (ADR-0013),
and BOD 26-04 is built on CVE facts: whether the CVE is in CISA's KEV catalog, and how CISA's
Vulnrichment scores it. A result without a CVE has nothing to look up in either.

## Decision: import them as findings of their own kind
A result that names no CVE becomes one finding of kind `network_weakness` per host, port and
Greenbone test: identified as `host|port|test`, where a CVE finding is `host|port|test|CVE`. It
keeps where it was found in `finding_network`, like any network finding, finds its asset by
address, and resolves on the same proof: a complete read in which its host was scanned again and
it was not reported. It has no `finding_vulnerability` row, because that row carries a CVE, and a
trigger refuses one.

They are listed, counted, grouped by test, excepted and reported beside the CVE findings, so the
Vulnerabilities pages, risk exceptions (ADR-0014) and the report (ADR-0015) cover them without a
separate screen. Results scored 0.0 (Greenbone's log entries) and below 70% quality of detection
stay out, as in Slice 1. Everything from Low (0.1) up is imported.

## Decision: a deadline from the score and the host's exposure
With no KEV entry or SSVC score to consult, the deadline follows the two facts that are known:
the scanner's score, banded as CVSS bands it, and whether the host is publicly exposed.

| Score | Publicly exposed | Internal, or exposure not set |
|---|---|---|
| Critical (9.0–10.0) | 14 days | 30 days |
| High (7.0–8.9) | 14 days | 30 days |
| Medium (4.0–6.9) | 60 days | 90 days |
| Low (0.1–3.9) | Next system upgrade | Next system upgrade |

The exposed column reuses BOD 26-04's 14 and 60 days, so a weakness on an internet-facing host
is held to the same clock as a CVE that is not known to be exploited. The internal column adds
30 and 90 days, tiers that only this policy gives. A weakness never gets three days or forensic
triage: both depend on known exploitation, which a result without a CVE cannot show. A result
with no score counts as high, the riskier answer, and says so.

## Decision: exposure not set counts as internal here, and says so
BOD 26-04's rule (ADR-0013) counts a host whose exposure nobody has set as publicly exposed, so a
CVE's deadline can only err strict. For results without a CVE the owner chose the opposite:
counting every unclassified host as exposed would hand out 14-day deadlines on no evidence, across
every weak cipher on every internal server, and train people to ignore them. A host with exposure
not set is treated as internal, and the deadline's reason says `internal (assumed: exposure not
set)`, so the assumption is visible on every finding it touches. Setting a host's exposure on
Assets recomputes its deadlines at once, under both policies.

## Decision: every deadline names the policy that gave it
`findings.remediation_policy` is stamped beside `remediation_tier` and `due_at`: `bod-26-04` or
`adr-0020`. The database requires a policy with every tier and checks that each policy uses only
its own tiers (BOD 26-04: 3 days with triage, 3, 14, 60 days, next upgrade; ADR-0020: 14, 30, 60,
90 days, next upgrade). Existing deadlines were all BOD 26-04's and were stamped so by the
migration. The policy is shown in each finding's details and exported in the report's CSV, so an
analyst or an auditor can see why a deadline is what it is.

## Consequences
- The Vulnerabilities pages hold findings without a CVE: the CVE column says "No CVE", the
  Source filter has "Network scans, no CVE", and search matches a test's name.
- The overview's "Open by deadline" chart shows 30 and 90 days when something is in them. The
  report's deadline table lists every tier.
- A risk exception for a result without a CVE is named by its test, and has the ordinary 90-day
  limit; the shorter limit for a CVE in CISA KEV cannot apply.
- The thresholds are this project's policy, not a directive's. An organisation bound by a
  stricter standard changes one table in `app/core/remediation.py`, pinned by its tests.
