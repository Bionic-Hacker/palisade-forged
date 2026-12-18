# Runbook: the manager report

The Manager Report answers the monthly questions about the vulnerability programme: deadlines
met, missed and excepted, how long fixes take, and what is open now (ADR-0015). It is computed
from Palisade's records each time it is opened; nothing is stored or typed in.

## Read it (any role with `reports:read`)

1. Open **Overview → Manager Report**.
2. Choose the **Period**: this month so far, last month, or the last 90 days. Periods are UTC
   days, so near midnight UTC "this month" may already be the next month where you are.
3. Read the tiles:
   - **On time**: met / (met + missed). A dash means no deadline in the period has been decided yet.
   - **Deadlines met**, **Missed**: deadlines that fell in the period.
   - **Risk accepted**: deadlines carried by an approved exception (ADR-0014). Not counted in the
     on-time rate either way; a high number here next to a high rate deserves a question.
   - **Still ahead**: deadlines in the period that have not arrived.
4. **By deadline** breaks the same counts down by BOD 26-04 tier, with mean and median days to
   fix and how many are open now.
5. **Now** is the backlog at this moment, whatever the period: open, overdue, overdue and in CISA
   KEV, and exceptions in force. Overdue and in KEV is the number to act on first.
6. **Hosts** lists the hosts with the most overdue findings. Roles without `assets:read`
   (Executive) do not see it.

Only LIVE and IMPORTED findings count. Simulated and demonstration data never appear here.

## Export the evidence (Vulnerability Manager or Auditor)

1. Choose the period, then **Export the evidence (CSV)**.
2. *Expected:* `vulnerability-report-<from>-to-<to>.csv` downloads, with one row per finding whose
   deadline fell in the period: CVE, package, host, tier, KEV, opened, due, fixed, outcome, and
   the exception's approver and expiry when one carried it.
3. The export is written to the audit log as `report.exported` with the period and row count.

Cells that start with `=`, `+`, `-`, `@` or a control character are prefixed with `'`, so a
spreadsheet shows them as text. Leave the prefix in place when sharing the file.

## Monthly routine

1. On the first working day, choose **Last month** and export the evidence.
2. For every **Missed** row: the reason, and whether the fix has landed since.
3. For every **Risk accepted** row: whether the exception is still needed (see risk-exceptions.md).
4. Report the on-time rate, missed and excepted counts, and overdue-in-KEV now.

## Troubleshooting

- **"The period must end after it starts."** (422 `period_empty`): `to` must be after `from`.
- **"A report covers at most 366 days."** (422 `period_too_long`): shorten the period.
- **Export button missing:** your role does not hold `reports:export`.
- **All zeros:** no counted finding had a deadline in the period. Check the Vulnerabilities page
  shows LIVE findings and that `make refresh-intel` has run (remediation-deadlines.md).
- **A number looks wrong:** export the CSV for the same period; every count on the page is a count
  of its rows by outcome.

## The POA&M in OSCAL (ADR-0021)

**Manager Report → Plan of Action and Milestones (OSCAL)** downloads `poam-<date>.json`: every
open finding as a POA&M item in NIST OSCAL 1.2.3, with closed ones for the window chosen. It
needs `reports:export` and is audited (`report.exported`, resource `poam`). The API is
`GET /api/v1/reports/poam?closed_days=90&include_simulated=false`.

- **Demo data:** `make demo-poam` (after `make dev`, from the backend's virtual environment so the
  schema check runs). It builds a throwaway `demo-poam-<run>` tenant from the SIMULATED tools,
  with one approved and one waiting risk exception, saves a POA&M to `lab/demo/` and prints three
  sign-ins for the tenant.
- **409 `nothing_to_export`:** nothing open or recently closed from live tools. OSCAL needs at
  least one item, so Palisade does not produce an empty file. For a demo, include simulated data.
- **"(includes SIMULATED data)" in the title:** simulated findings were included. Never send that
  file as real evidence.
- It is not a FedRAMP POA&M and claims compliance with no framework.

## FedRAMP vulnerability reports (ADR-0022)

**Manager Report → FedRAMP vulnerability reports.** A Vulnerability Manager sets the certification
class (B, C or D) and the Certification Package Overview link once (`reports:configure`, audited
as `fedramp.settings_changed`). Engineers evaluate findings in **Vulnerabilities → a finding →
FedRAMP evaluation** (`vulnerabilities:triage`, audited as `finding.evaluated`); every evaluation
is kept.

- **Downloads:** the Vulnerability Detail Report (`GET /api/v1/fedramp/reports/vdt`) and Accepted
  Vulnerability Info (`.../avi`), in FedRAMP's JSON Schemas of 2026-06-24. Each continues from the
  last report of its kind; the first covers the last month. `from` and `to` choose a one-off
  period that moves nothing.
- **409 `fedramp_not_configured`:** set the package link first.
- **"Not yet evaluated" entries:** evaluate them. Class C asks for evaluation within 5 days.
- **Accepted without an exception:** not fully mitigated or remediated within 192 days of its first
  evaluation (VER-TFR-MAV).
- **`PF-SIM-` entries:** simulated data, included for a demo only. Never send that file as
  evidence.
- Palisade is not FedRAMP certified; these are its data in FedRAMP's format.
