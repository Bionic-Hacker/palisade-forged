# ADR-0013: Remediation deadlines under CISA BOD 26-04

- Status: Accepted
- Date: 2026-11-30
- Slice: Phase 2, Slice 6

## Context
Slice 5 brought findings in with a lifecycle (ADR-0012). The next question is which come first,
and by when. The plan agreed before this slice was Phase 0's model: a priority from CVSS severity,
EPSS and asset criticality, with fixed SLAs of 7, 30, 90 and 180 days.

While designing it, a search for the current state of practice found that on 10 June 2026 CISA
issued Binding Operational Directive 26-04, "Prioritizing Security Updates Based on Risk". It
supersedes BOD 22-01 (which created the KEV catalog with flat deadlines) and BOD 19-02 (CVSS-based
deadlines for internet-facing systems). It binds US federal civilian agencies only, but security
vendors and FedRAMP already align to it, and it is becoming the private sector's reference. CVSS
severity no longer sets a deadline. Four yes-or-no facts do:

1. Is the asset **publicly exposed** (reachable from the internet)?
2. Is the CVE in CISA's **Known Exploited Vulnerabilities** catalog?
3. Is exploitation **automatable**?
4. Does exploitation give **total** or **partial control**?

CISA publishes facts 2 to 4 for every CVE it enriches: KEV as a feed, and Automatable and
Technical Impact as SSVC decision points in its Vulnrichment program. Fact 1 belongs to the
organisation. The owner chose this model over the earlier plan after seeing it.

## Decision: the directive's table, as data
`app.core.remediation.TABLE` maps all 16 combinations to five outcomes:

| Asset | Automatable, total | Automatable, partial | Not automatable, total | Not automatable, partial |
|---|---|---|---|---|
| Exposed, in KEV | 3 days + forensic triage | 3 days | 3 days + forensic triage | 14 days |
| Exposed, not in KEV | 3 days | 14 days | 14 days | 60 days |
| Internal, in KEV | 3 days + forensic triage | 14 days | 14 days | 14 days |
| Internal, not in KEV | 60 days | 60 days | next system upgrade | next system upgrade |

The directive itself (cisa.gov) could not be fetched from the build environment. The table was
assembled from published secondary sources whose row counts agree (3 rows of 3 days with forensic
triage, 2 of 3 days, 6 of 14 days, 3 of 60 days, 2 at upgrade) and whose named rows agree. A unit
test pins that shape, every named row, that triage only occurs with KEV and total control, and that
turning any one fact to the riskier answer never gives a later deadline. **Before relying on it
for compliance, check the table against Appendix A, Table 1 of the directive**; any correction is a
one-line change in one place, and the tests say what else it affects.

A deadline counts from when the finding opened (or reopened: a reopened finding starts a new
clock). It is recomputed whenever an input changes, so it can move earlier (a CVE enters KEV) or
later (a host is confirmed internal), as the directive intends. "Next system upgrade" has no date.
A finding in the triage tier is flagged: check the host for compromise, not only for the patch.

## Decision: an unknown fact is the riskier answer, and says so
A host's exposure is unknown until a person sets it; a CVE CISA has not scored has no Automatable
or Technical Impact. Unknowns are taken as exposed, automatable and total control, so a deadline
can only be too strict for lack of data, never too lenient. Each finding's `remediation_basis`
names every fact and marks each assumption ("publicly exposed (assumed: exposure not set)"), so
the interface can show why.

## Decision: exposure is a person's decision, audited
`assets.exposure` is `unknown`, `exposed` or `internal`. A sync never writes it. A role holding
`assets:manage` sets it (`PUT /api/v1/assets/{id}/exposure`); the change is audited
(`asset.exposure_set`, with the reason given) and that asset's deadlines are recomputed in the
same transaction. It cannot be set back to unknown: a decision is replaced by another decision.

## Decision: public intelligence in two global tables
- **`cve_intel`**: one row per CVE: KEV (date added, CISA's due date, known ransomware use, CISA's
  own forensic-triage flag, name), SSVC (exploitation, automatable, technical impact, when asked),
  and EPSS (score, percentile, date). The whole KEV catalog (about 1,800 entries) is stored, so a
  new finding is matched at once. A CVE that leaves KEV is updated, never deleted.
- **`intel_feeds`**: per feed, when it was last tried and last read, the version read, and where
  it came from or why it failed. The Vulnerabilities page shows it.

These are the first tables besides `tenants` and `rate_limit_counters` without a tenant: what CISA
and FIRST publish is the same for everyone and about no one. The app role may read, insert and
update them, never delete; only the worker and the CLI write them. Deadlines live on each tenant's
own findings, under row-level security.

## Decision: reading the feeds safely
- **Fixed sources over HTTPS with full certificate verification**: KEV from cisa.gov, falling back
  to CISA's own GitHub mirror (cisagov/kev-data, CC0, kept in sync within minutes, recommended by
  CISA for code); SSVC from cisagov/vulnrichment on GitHub; EPSS from api.first.org. No other host
  is ever contacted. The connection goes through the same vetted client as the integrations, so a
  name that resolves to a private or metadata address is refused.
- **Strict parsing, size caps**: the catalog's stated count must match its entries; a mostly
  unreadable catalog is refused; EPSS values outside 0 to 1 are dropped. Unknown fields (CISA added
  `forensicTriage` this year) are ignored, not errors.
- **A shrunken KEV catalog is refused**: under 90% of the last good read is not applied, so a
  truncated or substituted file cannot take findings out of KEV. A genuine delisting of one entry
  is applied.
- **Only CVE identifiers leave Palisade**, and only those of open findings, in batches within
  FIRST's 2,000-character parameter limit. IDs with a year beyond next year are never sent (the
  smoke test's synthetic findings use 2099).
- **A failed feed leaves the others, and what is stored, alone.** The worker retries within the
  hour.

## Decision: EPSS orders work within a deadline
EPSS is not one of the directive's facts. It sorts findings that share a deadline (the likelier to
be exploited first) and is shown beside each CVE.

## Alternatives considered
- **Phase 0's P1 to P4 with 7/30/90/180-day SLAs.** Rejected once BOD 26-04 was found: it is
  CVSS-led, which the directive moves away from, and it would put a CVSS-critical but
  unexploitable flaw ahead of an exploited, automatable one.
- **Inferring exposure from open ports or IP ranges.** A port listening says nothing about
  reachability through firewalls and NAT, and a wrong "internal" relaxes deadlines. A person
  decides; an exposure scan can suggest it later.
- **Bundling a snapshot of the feeds.** It would go stale silently. Tests use trimmed real records
  (tests/data/intel) and a stand-in fetch; the running system reads the real feeds daily.
- **Storing only KEV entries for CVEs we have.** A finding opened between refreshes would wait up
  to a day for its KEV status.

## Consequences
- Every open finding has a deadline from the moment it opens; the Vulnerabilities page leads with
  overdue, forensic-triage and due-soon counts and sorts by deadline.
- The worker and the API container need outbound HTTPS to the three hosts. An enterprise egress
  proxy allow-list names exactly those.
- `make refresh-intel [FORCE=1]` reads the feeds on demand.
- Risk acceptance (an approved, expiring exception that pauses a deadline) is the next slice; it
  will be a record beside the finding, never a change to its deadline.
