# ADR-0014: Risk exceptions

- Status: Accepted
- Date: 2026-11-30
- Slice: Phase 2, Slice 7

## Context
Since Slice 6 every open finding has a CISA BOD 26-04 deadline (ADR-0013). Sometimes a deadline
genuinely cannot be met: a vendor appliance whose fixed build is not yet certified, a system
mid-replacement, a patch that breaks a clinical or plant-floor application. Without a way to say
so, the choices are a permanently red dashboard that people learn to ignore, or quietly editing
data. Both destroy the evidence.

The owner's direction was clear: everything gets patched. So an exception must be the exception:
accountable, time-limited, visible to the people watching, and never available where the risk is
greatest.

## Decision: an exception is a record beside the finding, never a change to it
`risk_exceptions` holds one approved, expiring decision not to meet one finding's deadline. The
finding's deadline, status and history never change. While the exception is in force the finding
shows "Risk accepted until …" and is not counted as overdue; when it ends (expiry or revocation)
the deadline applies again at once, and if its date has passed the finding is overdue. Reports of
deadlines met and missed can always tell the two apart.

## Decision: four eyes through the existing approval workflow
Asking (`exceptions:request`: engineers and analysts) creates an approval request
(`finding.risk_exception`, ADR-0005). A different person holding `exceptions:approve` (the
Vulnerability Manager, who owns the programme and therefore does not hold `exceptions:request`)
approves it on Approvals within the approval window. Approval runs the grant, which checks every
rule again at that moment (the CVE may have entered KEV, the finding may have been fixed) and
starts the clock then. A failed re-check closes the request as FAILED and grants nothing.

The approval workflow's guarantees carry over unchanged: nobody decides their own request
(service and CHECK), one open request per finding, requests visible only to their requester and
to those who could decide them.

## Decision: the rules
- **Open findings only.** A fixed finding needs no exception.
- **Never for forensic triage.** A CVE CISA has seen exploited that gives total control is patched
  and the host checked; it cannot be excepted at any length.
- **Short, and shorter for KEV.** At most `exception_max_days` (90) days; at most
  `exception_max_days_kev` (14) for a CVE in KEV. The database refuses more than 180 whatever the
  settings say.
- **No renewal.** An exception cannot be extended. After it ends, carrying the risk further is a
  new request, a new reason and a new approval.
- **One at a time.** A finding with an exception in force, or a request waiting, cannot get
  another.
- **A reason of substance.** At least 20 characters: why, and what protects the host meanwhile.
- **Revocation tightens, so it needs one person.** Anyone holding `exceptions:approve` may end an
  exception early, with a reason. It cannot be undone.

## Decision: the database holds the line too
The app role may insert and read exceptions, update only the four revocation columns, and never
delete. CHECK constraints enforce four eyes (approver is not requester), the 1 to 180-day range,
an expiry exactly `days` after the grant, a complete revocation, and a reason. A trigger freezes
every granted field (so even the schema owner cannot lengthen one or change its reason), allows
one revocation, refuses an un-revocation, and refuses deletion. Row-level security scopes it to
its tenant.

## Decision: everyone watching sees it
Granting writes `risk_exception.granted` to the audit log, with the CVE, host, length, tier and
requester. Wazuh rule **100215** (level 7) raises it as an alert, which returns to Palisade's
Detections. Accepted risk is visible to the monitoring team, not only to the two people who
agreed to it. Revocation is audited (`risk_exception.revoked`).

## Alternatives considered
- **Changing the finding's deadline or status.** Simple, but it rewrites the evidence: afterwards
  nobody could tell a deadline that was met from one that was waived.
- **A separate approval mechanism.** The existing workflow already has four eyes in the database,
  expiry, visibility rules, audit and an interface. Reusing it is less code and one place to
  review.
- **Renewal.** Rejected: a renewable exception becomes permanent by default. Asking again forces
  the decision to be made again, by the approver, with current facts.
- **Compensating controls as structured data.** Deferred: the reason field asks for them in words.
  Structured controls belong with a controls library, which is a later phase.

## Consequences
- Overdue counts and the Overdue filter leave out findings with an exception in force; the
  Vulnerabilities page counts them as "risk accepted".
- The Exceptions page lists exceptions in force, ended and revoked, with days left, and lets a
  Vulnerability Manager revoke one.
- `make smoke-wazuh` proves the flow against the real indexer and Wazuh: an engineer asks, a
  Vulnerability Manager approves, the finding shows it with its deadline unchanged, Log4Shell is
  refused, and rule 100215 returns as a detection naming the CVE.
