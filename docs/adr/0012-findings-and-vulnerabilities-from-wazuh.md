# ADR-0012: Findings, and vulnerabilities from Wazuh

- **Status:** Accepted
- **Date:** 2026-11-30
- **Phase:** 2, Slice 5

## Context
Detections say what is happening; vulnerabilities say what could. Wazuh's agents already report
every installed package, and since Wazuh 4.8 the manager matches them against Wazuh's
vulnerability feed and keeps the result in the indexer, in `wazuh-states-vulnerabilities-*`
(not in the server API, which no longer serves them). That index holds *current state*: one
document per CVE per package per agent, rewritten on every scan, removed when the package is
fixed. It is not a stream of events like the alerts.

Phase 0's data model has one `findings` table for every kind of finding (package
vulnerabilities, and later cloud posture, code, container and IaC findings), so that one SLA,
risk and reporting engine serves them all, with per-CVE reference data (CVSS, EPSS, KEV) in a
separate `vulnerabilities` table.

Field names and identifiers were taken from Wazuh 4.14.11's own source (its index template, and
the scanner code that builds each document's ID), not from memory. A CI probe of a brand-new lab
found the index created at once but empty for over twenty minutes while the manager downloaded its
feed. The end to end test therefore reads a fixture index of the template's shape through the real
indexer, as the read-only user (see "A fixture index proves the lifecycle" below).

## Decision: one findings table, details beside it
- **`findings`** holds what every finding has: tenant, integration, kind, title, severity, score,
  host and asset, status, first-seen, opened, last-seen and resolved times, the sync run that last
  saw it, and the provenance label (ADR-0006). Kind is `package_vulnerability` today.
- **`finding_vulnerability`** (1:1) holds a package vulnerability's CVE, package name, version,
  architecture and path, the tool's remediation statement (`Package less than 3.0.13`), the fixed
  version when the statement names one, the CVSS version, and the feed's reference.
- **`finding_events`** records every `opened`, `resolved` and `reopened`, append-only.
- **Keyed by the tool's own identifier.** Wazuh builds a document's ID from the agent, the
  package's inventory item and the CVE, so a dual-architecture library or a second installed
  version of a package is a separate finding, never a duplicate that flaps between open and
  resolved. The CVE, the package, the kind, the integration, the identifier and the label are
  fixed at insert: the app role has column-level UPDATE on observed fields and status only, and
  no DELETE on any of the three tables. Row-level security on all three.
- **"Fixed version" only when the tool says so.** `Package less than X` means X fixes it;
  `less than or equal to X` names the last vulnerable version, so no fixed version is recorded.
- **Unscored stays unscored.** Wazuh writes severity `-` and score `-1` for a CVE still under
  evaluation; Palisade stores no severity and no score, and shows it as unscored.

## Decision: status follows the tool, and an incomplete read resolves nothing
- **Open** while the tool reports it; **resolved** when a complete read no longer contains it;
  **open** again (with a `reopened` event) if it returns. "Reopened" is an event, not a status:
  a reopened finding is open, and the Reopened filter finds open findings with that event.
- **The read is one consistent snapshot.** The indexer client reads the whole state index with a
  scroll sorted by `_doc`: the view is fixed at the first request, so findings written or removed
  during the read are neither skipped nor counted twice, and there is no 10,000-document window.
  (Point-in-time with `search_after` was considered; OpenSearch, which the Wazuh indexer is built
  on, lacks Elasticsearch's `_shard_doc` tiebreaker and discourages sorting on `_id`.)
- **Resolution needs a complete snapshot.** Each sync has a run ID. Every finding read is stamped
  with it; only when the snapshot is complete are open findings the run did not see resolved.
  The snapshot is incomplete, and nothing is resolved, when: the index does not exist, a shard
  failed, the indexer timed out, a page failed, fewer documents were read than the indexer said
  exist, or there were more than `PALISADE_VULNERABILITY_SYNC_MAX` (200,000). A document that
  cannot be parsed still counts as seen, so a finding never resolves because its data changed
  shape.
- **A failed vulnerability read does not fail the alerts read with it.** The sync records why
  ("incomplete read, nothing resolved: ..."), and the next run tries again.

## Decision: a decision about a finding is not its status
Accepting a risk, or marking a false positive, is a person's decision: requested by one role,
approved by the Vulnerability Manager under four eyes, with an expiry that reopens the finding
(Phase 0, ADR-0004, ADR-0005). It will be its own record beside the finding, never a status
value, so a sync can never overwrite a decision and a decision can never hide a finding.

## Decision: least privilege on the indexer
The `palisade` indexer user's role grants `read` on `wazuh-alerts-*`, only
`indices:data/read/search` on `wazuh-states-vulnerabilities-*` and `palisade-fixture-*`, and only
the two scroll actions
(which OpenSearch checks at cluster level). `make wazuh` re-applies the role on every run, so an
existing lab picks it up, and then proves it: the user can read alerts and search the vulnerability
index and the fixture indices, and is refused a write (to either), a delete, and an index it was
not given. A role that grew by mistake fails `make wazuh`.

## Decision: a fixture index proves the lifecycle (amended in Phase 2, Slice 6)
A healthy lab can have no findings at all: Wazuh's official agent images are rebuilt with current
packages, and the owner check after Slice 5 found Wazuh holding 116 packages from each lab agent,
scanning them twice against a complete feed, and finding nothing. Real detection depends on what
the lab happens to run, so it cannot be the test. Putting a deliberately outdated host in the lab
was rejected: a lab image with known vulnerabilities is the wrong habit to teach.

Instead each Wazuh indexer integration names the index it reads vulnerabilities from:

- **`integrations.vulnerability_index`**, set when the integration is registered and never changed
  (no update path; pointing a running integration at another index would resolve every finding it
  had opened). NULL means Wazuh's own `wazuh-states-vulnerabilities-*`, which every real
  integration uses.
- **Only two families of names**: one name or one trailing wildcard under
  `wazuh-states-vulnerabilities-` or `palisade-fixture-`, lower case, no commas, slashes, query
  characters or leading underscore. The API, the indexer client (before any request) and a
  database CHECK constraint enforce the same rule, and the indexer role grants search on exactly
  those two patterns. The constraint uses plain groups: SQLAlchemy reads the `:wazuh` of a
  non-capturing `(?:wazuh` as a bind parameter and silently replaces it with NULL, which the
  integration tests caught.
- **`make smoke-wazuh`** writes 1,203 clearly synthetic findings (host `smoke-fixture`, packages
  `palisade-smoke-fixture*`, CVE IDs in 2099) into `palisade-fixture-vulnerabilities-<run>` with
  `scripts/wazuh.sh fixture`, which writes and removes only one concrete `palisade-fixture-` index
  as the indexer admin. Only the integration its throwaway tenant registers with that index reads
  it, so the findings never reach another tenant. It then proves, against the real indexer: all
  findings open over two scroll pages, LIVE, with the fixed version Wazuh names and none where it
  names none; one finding removed is resolved; returned, it is reopened with the history opened,
  resolved, reopened; and the index dropped is an incomplete read that resolves nothing. The
  index is removed when the test ends, pass or fail.
- **CI uses the same path**, in place of the CI-only seeding script Slice 5 had, so CI and the
  owner's localhost check exercise identical code. The resolve and reopen halves are now proven
  against the real indexer, not only the stand-in.

## Decision: the interface groups by remediation
The Vulnerabilities page opens grouped by package and remediation ("Upgrade to 3.0.13: 3
findings, 2 CVEs, 2 hosts"), because that is the unit of work; a click shows each finding. Each
finding shows its description as text, its remediation, its history, and links to its host. Each
asset shows its open findings by severity, to the roles that may read vulnerabilities (the same
roles that may read assets today).

## Alternatives considered
- **A standalone vulnerabilities table.** Simpler now, but every later kind of finding would need
  its own SLA and reporting path. Phase 0 chose one findings table.
- **Columns for EPSS and KEV on each finding now.** EPSS and KEV describe a CVE, not one host's
  finding, so Phase 0 puts them in a per-CVE table, filled once from CISA's and FIRST's feeds and
  joined to every finding (Slice 6). Adding a nullable column later does not lock or rewrite a
  PostgreSQL table, so nothing is saved by adding them early.
- **Resolve per host after each host's pages.** Equivalent in safety only if each host is read
  completely; reading the whole snapshot and resolving only when all of it was read is simpler and
  never weaker.
- **An "exposure" badge from package names (openssh, nginx, curl).** A package name says nothing
  about whether a service listens: curl and openssl are libraries. Exposure will come from real
  evidence (Wazuh's per-agent open ports) when prioritization is built.
- **Grouping in SQL.** Grouping happens in the service over at most 100,000 open findings, which is
  ample for the lab and mid scale; at enterprise scale it moves into SQL or a materialized view.

## Enterprise path: one Wazuh, several tenants
In the lab each tenant connects its own tool. If one Wazuh cluster served several clients, each
client's agents would sit in their own Wazuh agent group, and each tenant's indexer user would be
restricted with document-level security to that group's documents, so the SIEM itself enforces
the tenant boundary in addition to Palisade's row-level security. That needs per-tenant users and
roles on the Wazuh side; it is designed here and built when a deployment needs it.

## Consequences
- Wazuh writes vulnerability data only after it has downloaded its vulnerability feed, which takes
  time on a new lab; until then the sync says "Wazuh has not written vulnerability data yet" and
  resolves nothing. A lab whose agents have no known CVEs reports zero findings, correctly; the
  smoke test reports that number rather than checking it.
- Restoring a backup restores findings and their history; the next complete read reconciles them
  with what Wazuh reports now.
- Slice 6 adds the per-CVE table (CISA KEV, EPSS), priorities and SLAs on top of `findings`.
