<div class="part" markdown="1">
<p class="part-num">Part III</p>
# Phase 2 · Operations and the first real tool {#part-3}
<p class="part-lede">Close the operational gaps first, then connect Wazuh: its agents become the asset inventory, its alerts become Detections, and Palisade's own audit trail becomes something Wazuh watches.</p>
</div>

# 11 · Slice 1: key rotation, backups and image scanning {#ch-11}

<p class="lede">Three gaps that stood between the lab and a deployment anyone should trust with real data (PR #23, ADR-0008).</p>

## Key rotation without downtime

The integration-credential key is derived from the MFA encryption key, so in Phase 1 changing that key would have locked out every MFA secret and stored credential at once. Slice 1 introduces **two key slots**: `PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY` is accepted for reading; `PALISADE_MFA_ENCRYPTION_KEY` is the only key that encrypts. MFA secrets use `MultiFernet`; a sealed credential is tried under the current then the previous key.

`make rotate-keys` re-encrypts everything under the current key, tenant by tenant inside each tenant's row-level security scope, and audits a `security.keys_rotated` record per tenant. It is idempotent. `make rotate-keys CHECK=1` reports without changing anything and exits non-zero while anything still needs the previous key, so "it is safe to remove the old key" is proven by a command, not remembered by an operator. If any secret is readable under neither key, nothing changes and the command exits 2. The procedure is Runbook R7.

## Encrypted, verified, restore-tested backups

- **Encrypted before it touches disk**: `pg_dump` inside the database container streams into `gpg --symmetric` (AES-256 with an integrity check) on the host. The passphrase is generated on first use, stored in `.env`, and reaches gpg through a file descriptor, never the command line where `ps` would show it.
- **Verified when taken**: each backup is decrypted in full and its table of contents listed; a backup that cannot be read is deleted, not kept.
- **Restore is all or nothing**: one transaction drops the application schema and rebuilds it, so tables added by a later migration cannot linger, and any failure leaves the database untouched.
- **A restore succeeds only if the evidence verifies**: after the API is back, `verify-audit` must pass for every tenant.
- **Tested on every change**: CI backs up, restores, verifies and re-runs the smoke tests.

## Image scanning and the SBOM

Trivy scans every image Compose runs on every change and blocks on fixable HIGH and CRITICAL findings; accepted findings must be listed in `.trivyignore` with who accepted them, why and a review date. Each image gets a CycloneDX SBOM. Trivy is installed from its release and checked against a pinned SHA-256 rather than through a third-party Action. The first scan found real issues: the stable nginx image lagged four critical fixes (the base moved to nginx's mainline Alpine image), and the PostgreSQL image's bundled `gosu` carried a year-old Go runtime (it was deleted and replaced with a two-line script over Alpine's `su-exec`).

## Found in CI and the owner's check

Backup verification first failed with a broken pipe (gpg checks integrity only at the end, so the whole file must be decrypted), restore needed a seekable file inside the container, and nginx resolves the API's address only once (so a restore now restarts the web proxy too). Each was fixed before merge.

# 12 · Slice 2: the Wazuh connector, pinning and assets {#ch-12}

<p class="lede">The first connector that signs in, over a certificate the engineer has verified, with a read-only account on the tool's side (PR #26, ADR-0009).</p>

## Trust a tool by pinning its certificate

Self-hosted security tools usually present self-signed certificates. The common answer, turning off TLS verification, would send the login to anyone who can answer on that address. Palisade instead sends a credential only to a **trusted server**: its certificate chains to a public CA and names the host, or it is exactly the certificate an engineer pinned by SHA-256.

<div class="callout" markdown="1">

**How pinning works.** Palisade reads the certificate the server presents, without trusting it, and shows its fingerprint, subject, issuer and validity. The engineer compares the fingerprint with one obtained independently (`make wazuh` reads it from inside the Wazuh container, never over the network) and pins it. The server must present that certificate at the moment of pinning. The TLS layer compares the digest after the handshake and before any byte of the request; a changed certificate fails closed. Changing the address forgets the pin.

</div>

Outbound connections share one implementation with the probe's defences (`SafeSession`): one DNS resolution, every address vetted, the connection pinned to the vetted IP, no redirects, capped time and response size, and errors as short categories.

## The Wazuh client and the asset inventory

`make wazuh` creates a Wazuh API user, `palisade`, with Wazuh's built-in **read-only** role. The client reads the server's identity, the agent summary and the paged agent list, and nothing else. Everything Wazuh returns is treated as untrusted input: parsed defensively, type-checked and truncated to column sizes. A health check with a usable login now signs in: *"signed in as palisade: Wazuh 4.14.11 on wazuh.manager, 2 of 2 agents active"*.

Assets are stored **one row per host per integration**, keyed by the Wazuh agent ID, labelled `LIVE` or `SIMULATED`. The label, owning integration and tool identifier are fixed at insert (the app role has column-level UPDATE on observed fields only) and hosts are never deleted: a host the tool stops reporting is marked removed and restored if it returns.

## The lab

`make wazuh` runs **Wazuh's own deployment at a pinned release** (v4.14.11), refusing it unless the tag points to the expected commit, with Palisade's changes in a separate override file: nothing listens beyond the machine except the agent ports, the API admin password is generated, and the manager joins an **internal** `palisade-tools` network that only Palisade shares. CI runs the whole deployment on every change. The procedure is Runbook R4.

## Found in CI and the owner's check

The owner's first health check timed out at the 5-second limit (Wazuh's first sign-in is slow); tool calls now allow 30 seconds. A Semgrep rule flagged the certificate-pinning code's `CERT_NONE` (verification is replaced by the pin comparison, not skipped); it carries a reviewed suppression.

# 13 · Slice 3: alerts into Detections, and the worker {#ch-13}

<p class="lede">Wazuh's alerts arrive without anyone pressing a button (PR #27, ADR-0010).</p>

## The indexer is its own integration

Wazuh's alerts live in its indexer (OpenSearch), in the `wazuh-alerts-*` indices, not in the server API. The indexer is therefore a **second connector**, `wazuh_indexer`, with its own address, login and pinned certificate: one integration is one endpoint, so the trust model applies unchanged. `make wazuh` creates an indexer user, also `palisade`, mapped to a role that can read `wazuh-alerts-*` and nothing else.

## Reading alerts incrementally

Alerts are read oldest first, sorted by (timestamp, alert id), with `search_after` from a cursor stored on the integration, so a sync resumes exactly where the last one stopped and alerts sharing a millisecond are neither lost nor read twice. The cursor advances past every hit, parsed or not, so one malformed alert cannot stall the integration. The first sync reaches back 24 hours; each run reads at most 5,000 alerts; levels below 3 are not stored.

## Detections are evidence

Detections are **append-only**: one row per alert per integration, keyed by Wazuh's alert id; the app role holds SELECT and INSERT only. Severity follows Wazuh's own bands so Palisade and the Wazuh dashboard agree:

| Wazuh rule level | Severity |
|---|---|
| 15 and above | Critical |
| 12 to 14 | High |
| 7 to 11 | Medium |
| 3 to 6 | Low |
{: .caption="Table 13.1 · Severity bands"}

A detection links to its asset through a tenant-composite foreign key when its agent is in the inventory. The raw log line is stored (up to 2,000 characters) and always shown as text, never markup.

## The worker

A separate `worker` container, built from the API's image with the same least-privilege role and outbound rules, holds the key that opens stored tool logins but **no JWT signing key and no published port**. Every `PALISADE_SYNC_INTERVAL_SECONDS` (default 300) it syncs every active integration, tenant by tenant, assets before alerts. A PostgreSQL advisory lock on a dedicated connection ensures one worker at a time; one failing integration does not stop the others. The audit log records events, not heartbeats: a scheduled run that changed nothing is not audited.

## Found in the owner's check

The owner's run surfaced five usability defects, each fixed before merge: an Administrator saw no way to register a tool (only engineers can; the page now says so), a wrongly stored password had no remedy in the interface (*Replace login*), `make wazuh-login` failed on an older lab state, the indexer's 400 answer carried no explanation (now OpenSearch's own reason is shown), and an indexer registered under the wrong connector now gets a message naming the right one.

# 14 · Slice 4: Palisade's audit trail into Wazuh {#ch-14}

<p class="lede">Palisade watches the tools; now a tool watches Palisade. Its hash-chained audit log flows to Wazuh, Wazuh's rules alert on it, and those alerts come back as Detections (PR #28, ADR-0011).</p>

## Why

The audit log is tamper-evident, but only someone who runs `verify-audit` finds out about tampering, and nobody was alerted when one address tried twenty passwords. A security team watches its own security tools with its SIEM; Palisade should be watched the same way. This also closes the Phase 1 gap of an audit log held in only one place.

## The worker exports, an agent collects

<figure>
<div class="diagram" markdown="0">
<svg viewBox="0 0 640 120" xmlns="http://www.w3.org/2000/svg" font-family="Inter" font-size="10.5">
<defs><marker id="b" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#3B5B80"/></marker></defs>
<g>
<rect x="4" y="34" width="92" height="48" rx="6" fill="#DCE8FF" stroke="#1E5FD9"/><text x="50" y="55" text-anchor="middle">audit_log</text><text x="50" y="70" text-anchor="middle" font-size="9" fill="#475569">hash chain</text>
<rect x="120" y="34" width="100" height="48" rx="6" fill="#DCE8FF" stroke="#1E5FD9"/><text x="170" y="55" text-anchor="middle">worker</text><text x="170" y="70" text-anchor="middle" font-size="9" fill="#475569">checks each link</text>
<rect x="244" y="34" width="100" height="48" rx="6" fill="#EEF2F7" stroke="#2A3550"/><text x="294" y="55" text-anchor="middle">audit.jsonl</text><text x="294" y="70" text-anchor="middle" font-size="9" fill="#475569">0640, own volume</text>
<rect x="368" y="34" width="110" height="48" rx="6" fill="#FFF4E0" stroke="#B26B00"/><text x="423" y="55" text-anchor="middle">Wazuh agent</text><text x="423" y="70" text-anchor="middle" font-size="9" fill="#475569">read-only mount</text>
<rect x="502" y="34" width="134" height="48" rx="6" fill="#FFF4E0" stroke="#B26B00"/><text x="569" y="55" text-anchor="middle">manager + rules</text><text x="569" y="70" text-anchor="middle" font-size="9" fill="#475569">100195–100299</text>
<line x1="96" y1="58" x2="118" y2="58" stroke="#3B5B80" marker-end="url(#b)"/>
<line x1="220" y1="58" x2="242" y2="58" stroke="#3B5B80" marker-end="url(#b)"/>
<line x1="344" y1="58" x2="366" y2="58" stroke="#3B5B80" marker-end="url(#b)"/>
<line x1="478" y1="58" x2="500" y2="58" stroke="#3B5B80" marker-end="url(#b)"/>
<path d="M569 82 C569 112, 50 112, 50 84" fill="none" stroke="#B26B00" stroke-dasharray="4 3" marker-end="url(#b)"/>
<text x="310" y="114" text-anchor="middle" font-size="9" fill="#B26B00">alerts return through the indexer integration as LIVE detections</text>
</g>
</svg>
</div>
<figcaption>Figure 14.1 · The audit trail's path</figcaption>
</figure>

- **The worker appends each tenant's new records** to a JSON-lines file in a volume of its own: tenant, sequence number, action, result, actor, source address, resource, the already-redacted details, and the record's hash and its predecessor's. A top-level `srcip` fills Wazuh's own address field.
- **A file, not a network push**: any SIEM's collector reads a file; the worker needs no SIEM credentials and no new outbound route; and the file survives the SIEM being down. It is written 0640 in a 0750 directory the worker alone owns; the API does not mount it.
- **A second Wazuh agent, `palisade-forged`**, mounts the volume read-only and ships the file. It belongs to a `palisade` agent group whose shared configuration names the file, so nothing on the manager is edited by hand.
- **At least once, in chain order**: a per-tenant cursor (`audit_exports`) moves only after lines are written and synced to disk. A crash re-sends a few lines; it never skips one. The app role can move the cursor's columns forward and has no DELETE, so the export cannot be rewound.

## The export checks the chain as it goes

Before a record is written, the worker checks that it links to the last one exported and that its hash is right. A record that fails is **not exported**: one `audit_chain_broken` event is written for that tenant, its export stops there, and the worker logs an error. Exporting stops rather than skips, because a gap in the SIEM's copy would itself hide something. Hourly, the whole chain is re-verified, so an edit to a record exported long ago is caught too. Resuming after a break is an operator's decision (Runbook R5).

## Palisade's rules, mapped to ATT&CK

`make wazuh` installs `palisade_rules.xml` through Wazuh's API, validates the manager's configuration, restarts the manager only when the rules changed, and then runs sample events through Wazuh's own rule engine (`wazuh-logtest`), failing if any rule does not match. The full rule list is Appendix D; the headline rules:

| Rule | Level | Fires on | ATT&CK |
|---|---|---|---|
| 100201 | 5 | A failed sign-in | T1110 |
| 100202 | 10 | 8 failed sign-ins from one address within 2 minutes | T1110 |
| 100204 | 12 | A refresh token reused (a stolen session) | T1550.001 |
| 100210 | 10 | A probe at a blocked address (SSRF attempt) | T1552.005 |
| 100211 | 10 | A monitoring tool paused or disconnected | T1562.001 |
| 100290 | 13 | The audit chain no longer verifies | T1565.001, T1070 |
{: .caption="Table 14.1 · Headline Palisade rules"}

## A tenant sees only its own trail

One Wazuh can collect every tenant's export, and its alerts would otherwise reach every tenant that connects that Wazuh. Each alert raised from a Palisade event names its tenant (`data.palisade.tenant`); the indexer integration leaves out alerts naming another tenant **in the OpenSearch query itself**, so they are never fetched. Alerts naming no tenant (agents, the manager) are unaffected.

## Smoke tests in throwaway tenants

Every smoke run now creates its own tenants with the schema owner's CLI and works only there, so repeated runs no longer add test accounts and integrations to the real `lab` tenant. `make smoke-wazuh` ends by sending twelve wrong passwords spread over three accounts (none reaches its lockout of five) and waiting for rule 100201 and then 100202 to come back as `LIVE` detections in its own tenant.

## What CI found: the real Wazuh is not the stand-in

Locally, the end-to-end test ran against a stand-in Wazuh that read the export the way the agent does. It passed. The CI job against the real Wazuh 4.14.11 failed three times before it passed, and each failure taught something a stand-in could not.

1. **No Palisade alerts at all.** The agent could enrol outside its group (the manager logged *"Unable to set agent centralized group"*), and an agent outside the `palisade` group never receives the configuration naming the export. `make wazuh` now waits until the agent is active with the group's configuration synced, and assigns the group through the API if enrolment did not.
2. **`<same_field>` failed validation.** Grouping the brute-force rule by the decoded `palisade.source_ip` made Wazuh's configuration check answer 500. The rule returned to `<same_srcip />`, which works because Wazuh's JSON decoder fills its static `srcip` from the export's top-level field. The validation's answer is now printed when it fails.
3. **Failed sign-ins never reached Palisade's rules.** With the `wazuh-logtest` check added, Wazuh answered that the failed sign-in sample matched rule **1002**, *"Unknown problem somewhere in the system"*. Wazuh tries its built-in root rules first, and 1002 claims any line containing words such as *failure*, *denied* or *refused*; rule 1003 likewise claims any line over 1,025 bytes. Palisade's events are now picked up in three places (as a root rule, and as children of 1002 and 1003: rules 100195 to 100197), and every Palisade rule hangs off them. The logtest samples cover a clean line, each bad-word path and a long line.

With those changes the CI run passed end to end: all six logtest samples matched, and twelve failed sign-ins came back as rule 100202 (medium, T1110) on the `palisade-forged` agent, in the run's own tenant.

## What the owner's check found: certificates regenerated

On the owner's machine, `make wazuh` stalled at *"still waiting for the Wazuh indexer to accept changes"* and failed with `curl: (60) ... unable to get local issuer certificate`. The cause dated from Slice 2. Wazuh's certificate generator leaves its output in a directory only root can open (`dr-x------ root`, confirmed with `ls -ld` on the owner's machine). The script's test for `root-ca.pem` therefore failed on every run although the file existed, and each run generated new certificates (two consecutive runs both printed *"Generating Wazuh's internal certificates"*). That went unnoticed until the first `make wazuh` with Wazuh already running: the containers kept serving the old certificates, and nothing could verify the indexer against the new CA. CI never runs `make wazuh` twice, so it could not see this.

The fixes, on the Slice 4 branch:

- generation is recorded in the lab state (`lab/wazuh/state/certificates-generated`), and a certificate directory the user cannot read counts as generated;
- if certificates are ever generated while Wazuh is running, the containers are recreated (their data volumes kept) so they load the new ones;
- the waiting message now shows the indexer's last error instead of only "still waiting";
- `make wazuh-destroy` removes the root-owned certificates from inside a container, where a plain `rm -rf` would stop at them.

The recovery (recreate the Wazuh containers, then `make wazuh`) exposed one more problem. Recreated agent containers lose their enrollment keys, and Wazuh refuses to enroll a new agent under a name whose old registration disconnected less than an hour ago: the old `palisade-forged` registration sat *disconnected* and `make wazuh` timed out waiting for it. `make wazuh` now waits for both lab agents, and an agent still disconnected after 45 seconds has its stale registration removed through Wazuh's API and its container restarted, once. CI now runs the owner's path on every change: after the end-to-end test it recreates the Wazuh containers and runs `make wazuh` again, which must neither regenerate certificates nor leave an agent disconnected.

The recovery for a lab already in this state is in Runbook R9, and both findings are recorded in the repository's Wazuh runbook and in ADR-0011.

# 15 · Slice 5: findings, and vulnerabilities from Wazuh {#ch-15}

<p class="lede">The second half of the platform: what could be exploited, as owned findings with a history, grouped into the upgrades that fix them (PR #31, ADR-0012).</p>

## Where the data comes from

Wazuh's agents report every installed package. Since Wazuh 4.8 the manager matches them against Wazuh's vulnerability feed and keeps the result in the indexer, in `wazuh-states-vulnerabilities-*`, not in the server API. The existing **Wazuh indexer** integration therefore reads vulnerabilities with each alerts sync. Field names and document identifiers were taken from Wazuh 4.14.11's own source (its index template, and the scanner code that builds each document's ID). A CI probe of a brand-new lab found the index created at once but empty for over twenty minutes while Wazuh downloaded its feed, so the end to end test reads a fixture index of that shape through the real indexer instead (see "A fixture index, not a vulnerable host" below).

That index holds **current state**, not events: one document per CVE per package per agent, rewritten on each scan and removed when the package is fixed. Palisade turns that state into findings with a lifecycle.

## One findings table, as Phase 0 designed

| Table | Holds | The app role may |
|---|---|---|
| `findings` | Every kind of finding: tenant, integration, kind, title, severity, score, host and asset, status, first-seen, opened, last-seen and resolved times, last sync run, provenance | Insert; update observed fields and status only |
| `finding_vulnerability` | A package vulnerability's CVE, package name, version, architecture and path, the tool's remediation statement, the fixed version when named, CVSS version, reference | Insert; update observed fields only (never the CVE or package) |
| `finding_events` | Every `opened`, `resolved` and `reopened` | Insert only |
{: .caption="Table 15.1 · The findings model (no DELETE on any of the three; row-level security on all)"}

A finding is keyed by the tool's own identifier. Wazuh builds a document's ID from the agent, the package's inventory item and the CVE, so the same CVE in an `x86_64` and an `i686` build of a library is two findings, never a duplicate that flaps between open and resolved. "Fixed version" is recorded only when the tool names one: *Package less than 3.0.13* means 3.0.13 fixes it; *less than or equal to 3.0.12* names the last vulnerable version, so no fix is claimed.

## An incomplete read resolves nothing

A finding **opens** when first read, **resolves** when a *complete* read no longer contains it, and **opens again** (with a `reopened` event) if it returns. The read is one consistent snapshot: a scroll sorted by `_doc` fixes the view at the first request and has no 10,000-document window (OpenSearch lacks the `_shard_doc` tiebreaker that point-in-time paging would need). Every sync has a run ID, and only a complete snapshot resolves the open findings the run did not see. The snapshot is incomplete, and nothing resolves, when the index is missing, a shard or page fails, the indexer times out, fewer documents arrive than it said exist, or the cap is exceeded. A document that cannot be parsed still counts as seen, so a finding never resolves because its data changed shape. Mutation testing confirmed it: allowing an incomplete read to resolve, or not counting unparsed documents as seen, each failed the suite.

## Decisions kept apart from status

Accepting a risk or marking a false positive is a person's decision, approved under four eyes with an expiry, and will be its own record beside the finding. It is never a status value, so a sync cannot overwrite a decision and a decision cannot hide a finding. CISA KEV and EPSS describe a CVE rather than a host's finding, so they arrive in Slice 6 in a per-CVE table joined to every finding.

## Least privilege, proven by `make wazuh`

The `palisade` indexer user may read the alerts, search the vulnerability index and the smoke test's fixture indices (`palisade-fixture-*`) and scroll through them, and nothing more. `make wazuh` re-applies the role on every run and then proves it: the user can read both, and is refused a write, a delete, and an index it was not given.

## The interface

The **Vulnerabilities** page opens grouped by remediation (*Upgrade to 3.0.13 · 3 findings · 2 CVEs · 2 hosts*), the unit of work for whoever patches; a click shows each finding, which opens to its description (as text, never markup), remediation, score and history. Filters cover severity, status (open, reopened, resolved), newly opened in the last 24 hours or 7 days, CVE, package and host. Each host on **Assets** shows its open findings by severity, linked to them.

## What the owner's check found: a lab with nothing to fix

On the owner's machine every check passed, but the vulnerability check printed SKIP: Wazuh had reported no findings. Three read-only queries settled why, and they are now in the runbook. The admin and the `palisade` user both counted 0 documents, so the role was hiding nothing. The manager's log showed the vulnerability writer connected and two feed updates completed, each followed by a re-scan; a single `array index 10 is out of range` error was Wazuh retrying a download. And the package inventory held 116 packages for each lab agent, both on Amazon Linux 2023, an operating system Wazuh's feed covers. Wazuh had scanned everything and found nothing, because its official agent image is rebuilt with current packages. Zero was the correct answer.

Renaming the agents' operating system was considered and rejected. Wazuh uses the name to choose which vendor's advisories to compare packages against, so a false name would produce false findings labelled LIVE. Adding a deliberately outdated host was rejected too: a lab image with known vulnerabilities is the wrong habit.

## A fixture index, not a vulnerable host (Phase 2, Slice 6)

Each Wazuh indexer integration now names the index it reads vulnerabilities from, fixed when it is registered (migration 0009, ADR-0012). It defaults to Wazuh's own `wazuh-states-vulnerabilities-*`. Otherwise it must be one name or one trailing wildcard under that prefix or `palisade-fixture-`, which the API, the indexer client and a database CHECK constraint all enforce, and which is all the indexer role can search. It can never be changed, because pointing a running integration at another index would resolve every finding it had opened.

`make smoke-wazuh` uses this to prove the whole lifecycle against the real indexer. With `scripts/wazuh.sh fixture`, which writes and removes only one concrete `palisade-fixture-` index, it loads 1,203 clearly synthetic findings (host `smoke-fixture`, packages `palisade-smoke-fixture*`, CVE IDs in 2099). An integration in the smoke test's throwaway tenant, registered with that index, then has to show: all findings open, read over two scroll pages and labelled LIVE, with the fixed version Wazuh names and none where it names none; one finding removed is resolved; put back, it is reopened with the history *opened, resolved, reopened*; and with the index dropped, the read is incomplete and resolves nothing. The index is removed when the test ends. No other tenant reads it, because every other integration reads Wazuh's own indices. CI now uses the same path in place of Slice 5's CI-only seeding script, so CI and the owner's check run identical code. The real indices are still read and their count reported.

The integration tests caught one bug before anything ran against Wazuh. The CHECK constraint was first written with a non-capturing group, `(?:wazuh-...`. SQLAlchemy took `:wazuh` for a bind parameter and stored `(?NULL-states-...`, an invalid expression that rejected every value. The constraint now uses plain groups, and a test proves it both refuses bad names and accepts good ones.

# 16 · Slice 6: remediation deadlines under BOD 26-04 {#ch-16}

<p class="lede">Every open finding gets a deadline from the facts CISA now uses: exposure, known exploitation, automation and control (ADR-0013).</p>

## A plan changed by what was found

The agreed plan was Phase 0's: a priority from CVSS severity, EPSS and asset criticality, with fixed 7, 30, 90 and 180-day SLAs. The search for current practice turned up CISA's Binding Operational Directive 26-04, issued on 10 June 2026. It supersedes BOD 22-01, which created the KEV catalogue with flat deadlines, and BOD 19-02, which used CVSS for internet-facing systems. Under BOD 26-04, CVSS severity no longer sets a deadline. Four yes-or-no facts do: whether the asset is publicly exposed, whether the CVE is in KEV, whether exploitation is automatable, and whether it gives total or partial control. The directive binds federal agencies, but vendors and FedRAMP already align to it. Work stopped, the owner saw both designs side by side, and chose the directive's.

| Asset | Automatable, total | Automatable, partial | Not automatable, total | Not automatable, partial |
|---|---|---|---|---|
| Exposed, in KEV | 3 days + forensic triage | 3 days | 3 days + forensic triage | 14 days |
| Exposed, not in KEV | 3 days | 14 days | 14 days | 60 days |
| Internal, in KEV | 3 days + forensic triage | 14 days | 14 days | 14 days |
| Internal, not in KEV | 60 days | 60 days | next system upgrade | next system upgrade |
{: .caption="Table 16.1 · BOD 26-04's 16 combinations and five outcomes, as app.core.remediation holds them"}

The directive's own page could not be fetched from the build environment, so the table was assembled from secondary sources whose row counts and named rows agree. It is kept as data in one module. Unit tests pin its shape (3, 2, 6, 3 and 2 rows per outcome), every row the sources name, and one property the reconstruction had to satisfy: making any one fact riskier never gives a later deadline. ADR-0013 asks for the table to be checked against the directive's Appendix A before anyone relies on it for compliance.

## Where the four facts come from

CISA publishes three of them. KEV is a feed, read in full (about 1,800 entries) from cisa.gov, falling back to CISA's own GitHub mirror, which it keeps in sync within minutes. Automatable and Technical Impact are SSVC decision points in CISA's Vulnrichment records, one file per CVE on GitHub. The real records drove the design. Log4Shell reads "Exploitation: active, Automatable: yes, Technical Impact: total". CISA also added a `forensicTriage` field to KEV entries this year, which Palisade stores and shows. FIRST's EPSS is not one of the four facts; it orders findings that share a deadline.

The fourth fact belongs to the organisation. A host starts as **exposure not set**, and an engineer marks it internet-facing or internal on **Assets**. The change is audited, and that host's deadlines move in the same transaction. Marking a host internal relaxes its deadlines, so it also raises a Wazuh alert (rule 100214, Appendix D): an insider cannot quietly push remediation out by relabelling hosts.

## Unknown means the riskier answer, said out loud

A fact nobody has supplied is taken as exposed, automatable and total control. A deadline can then only be too strict for lack of data, never too lenient. Every finding stores its basis in words, with each assumption named, for example "publicly exposed (assumed: exposure not set) · in KEV since 2021-12-10 · automatable · total control". A deadline counts from when the finding opened, so a reopened finding starts a new clock. It is recomputed whenever an input changes. It moves earlier when a CVE enters KEV and later when a host is confirmed internal, which is the directive's intent.

## Reading public feeds without trusting them blindly

These are Palisade's first outbound connections that no tenant configured, so they follow the integration rules and more. Only three hosts are ever contacted, over HTTPS with full certificate verification, through the same client that refuses private and metadata addresses. Parsing is strict. The catalogue's stated count must match its entries. A catalogue more than 10% smaller than the last good one is refused, so a truncated or substituted file cannot take findings out of KEV, while a genuine delisting of one entry is applied. Only CVE identifiers of open findings leave Palisade. A failed feed leaves the others, and everything already stored, untouched. `cve_intel` and `intel_feeds` are the first tables without a tenant besides two operational ones: what CISA and FIRST publish is the same for everyone and about no one. The deadlines themselves live on each tenant's findings, under row-level security.

## What testing found

- **Tests that reached the internet.** The CLI test's stand-in for the feeds never took effect, because the real fetch function had been bound as a default argument when the class was defined. The test fetched the real KEV catalogue from cisa.gov instead. That proved the real path worked, but a test must never depend on the network. The fetch is now looked up at call time, and every deadline test runs with the real fetch replaced by one that fails the test.
- **A filter with nothing to select from.** The `kev` filter's subquery correlated away its only table, because the listing already joins the intelligence. It is now a plain condition on the joined row.
- **An exposure change that did not move deadlines.** Autoflush is off in this codebase, so the recompute read the old exposure. The service now flushes first, and a mutation test proves the test suite catches the missing flush.
- **Impossible CVE identifiers.** The smoke test's 1,200 synthetic findings use 2099 identifiers and stay open in throwaway tenants. The refresh would have asked CISA and FIRST about them every week. A CVE year beyond next year is now never sent.

The end to end test adds Log4Shell, a real CVE, to the fixture index on a synthetic package. After `refresh-intel` reads the real feeds, it must be in KEV since 2021-12-10, with a deadline of three days and forensic triage, and say why.

## The interface

The Vulnerabilities page now leads with counts of overdue findings, findings needing forensic triage, findings due within seven days, and findings in KEV. Both views sort by deadline. Each finding shows its outcome, the time left or how overdue it is, a KEV badge and its EPSS. Opened, it explains why, with what CISA's KEV entry says and what forensic triage means. A line under the table names the KEV catalogue version and the EPSS date, and any feed whose last attempt failed.

# 17 · Slice 7: risk exceptions {#ch-17}

<p class="lede">An accountable, expiring way to say a deadline will not be met, without rewriting what was due (ADR-0014).</p>

## Why an exception, and why so strict

With every finding on a BOD 26-04 deadline, some deadlines will not be met: an appliance whose fixed build is not yet certified, a system weeks from replacement. Without a sanctioned way to say so, people either ignore a permanently red dashboard or quietly edit data, and both destroy the evidence. The owner's direction was that everything gets patched, so an exception has to be rare, short, visible and impossible where the risk is greatest.

| Rule | Where it is enforced |
|---|---|
| Asked for by one person, approved by a different one holding `exceptions:approve` | Approval workflow; CHECK `four_eyes` on both tables |
| Never for a finding in the forensic-triage tier | Service, when asked and again when approved |
| At most 90 days; 14 for a CVE in CISA KEV; never over 180 | Settings; schema; CHECK `days_range` and `expiry` |
| No renewal: a new exception is a new request and a new approval | Service; no update path for length or expiry; trigger |
| One exception in force, or one request waiting, per finding | Service; the approvals' one-pending index |
| Once granted, only a single, one-way revocation can be added | Column grants; trigger `risk_exceptions_guard` |
| Every grant raises a Wazuh alert | Audit `risk_exception.granted`; rule 100215 |
{: .caption="Table 17.1 · The rules of a risk exception, and where each is enforced"}

## A record beside the finding

The exception never touches the finding. Its deadline, status and history stay exactly as they were. While the exception is in force the finding reads "Risk accepted until …" and is left out of overdue counts. When it ends, by expiry or revocation, the deadline applies again; if its date has passed, the finding is overdue at once. A later report of deadlines met and missed can always tell a met deadline from a waived one.

## Built on the four-eyes workflow

Phase 1 built approvals for exactly this kind of action, and its module said so: risk exceptions would be the next policy. A request becomes `finding.risk_exception` on Approvals. The Vulnerability Manager, who owns the programme and so cannot request exceptions, approves it. Approval runs the grant, which checks every rule again at that moment: the CVE may have entered KEV, or the finding may have moved into forensic triage, since it was asked for. A failed check closes the request as FAILED and grants nothing. The integration test for that case adds Log4Shell's KEV entry between the request and the decision, and the 30-day request then fails with "at most 14 days".

## The evidence cannot be edited

The app role may insert and read exceptions, update only the four revocation columns, and never delete. A trigger freezes every granted field, so even the schema owner cannot lengthen an exception or reword its reason. It allows one revocation and refuses to undo it. The tests prove each refusal: by the app role (permission denied), by the owner (the trigger), and by CHECK constraints on a forged insert (self-approval, 181 days, an expiry that does not match the length). Mutation tests prove the suite notices a missing triage rule, a missing re-check at approval, the KEV limit ignored, and excepted findings still counted as overdue.

## Seen by the people watching

Each grant is audited with the CVE, host, length and requester, and Wazuh rule 100215 raises it. The end to end test waits for it to come back to Palisade's Detections, naming the CVE, alongside rule 100214 from Slice 6, which fires when a host is marked internal. Both are ways to relax a deadline, so neither stays between the two people who did it.

## The interface

An opened finding offers **Ask to accept the risk**, with the reason and the length, and states the limit. It is not offered at all for forensic triage. Approvals labels the request as a finding, with its length and whether the CVE is in KEV. The Exceptions page, planned since Phase 1, is now built. It shows exceptions in force, ending within seven days, ended and revoked, with days left, and lets a Vulnerability Manager revoke one with a reason.


# 18 · Slice 8: the manager report {#ch-18}

<p class="lede">Deadlines met, missed and accepted, how long fixes take, and what is open now, computed from records nobody can quietly edit (ADR-0015).</p>

## The question a lead is asked every month

Slices 6 and 7 gave every finding a deadline and an accountable way to carry one. The report turns those records into the answer a vulnerability-management lead gives each month. The owner chose to build it before OpenVAS: the definitions matter more than a second data source, and every source added later is reported the same way.

## Four outcomes, defined once

| Outcome | When | In the on-time rate |
|---|---|---|
| Met | Fixed on or before the deadline | Yes, as on time |
| Missed | Fixed after it, or still open after it, with no exception in force at the deadline | Yes, as late |
| Excepted | An approved risk exception was in force at the deadline | No, shown beside it |
| Pending | The deadline is in the period but has not arrived | No |
{: .caption="Table 18.1 · Deadline outcomes, and how the on-time rate treats them"}

On time is met / (met + missed). Counting an excepted deadline as met would let a programme except its way to 100%; counting it as missed would punish a decision made properly with four eyes and push people back to the workarounds Chapter 17 exists to prevent. So excepted deadlines stand beside the rate, where a manager can ask about them. Only LIVE and IMPORTED findings are counted; simulated and demonstration data never reach a management number.

## What the page shows

The headline tiles give the outcomes for the period. **By deadline** splits them by BOD 26-04 tier, with mean and median days from opening to fix. **Now** is the backlog at this moment: open, overdue, overdue and in CISA KEV (the number to act on first), and exceptions in force. Week by week shows findings opened and fixed. **Hosts** lists the most overdue machines, but only for a role that may read assets: an Executive sees the numbers, not the list of weak hosts. Periods are UTC days, at most 366, so two people in different time zones get the same answer.

## Evidence an auditor can check

A Vulnerability Manager or Auditor exports one CSV row per finding whose deadline fell in the period, with its outcome and the exception that carried it. Every count on the page is a count of those rows. Each export is audited as `report.exported`. CVE text, package and host names come from outside, so any cell beginning `=`, `+`, `-`, `@` or a control character is prefixed with `'`: a spreadsheet shows it as text instead of running it (CSV formula injection).

## What testing found

The integration test places five findings, one per outcome plus a fixed-late one, and a simulated one that must not count, and checks every number, the host gating and the export's audit record. The first version of the export lived at `/reports/vulnerabilities.csv`; the interface's own API guard, which allows no dots in a path, refused it, and the route became `/reports/vulnerabilities/export`. The browser test found the test runner's `Response.blob()` unimplemented, so the download builds its file from text. CI's Semgrep then refused the week-by-week bars, which set their width with an inline style. The project rule exists because the content security policy (`style-src 'self'`) drops style attributes written into markup; React sets them through the DOM, which the policy allows, so the bars had drawn locally, but the rule keeps every style in the stylesheet rather than relying on how a library applies them. The bars became SVG rectangles whose width is geometry, the browser test now checks they have width under the production policy, and the local gate runs Semgrep over the frontend as CI does, not only the backend and scripts. `make smoke-wazuh` now ends by reading the report and exporting it as the Vulnerability Manager, checking the fixture's excepted finding is marked excepted, and that an engineer is refused.

# 19 · Between phases: PostgreSQL 18 {#ch-19}

<p class="lede">A major database upgrade on the owner's machine, with the old data kept as the way back and CI rehearsing the owner's exact path (ADR-0016).</p>

## Why the version changed, and why not to 19

Dependabot proposed moving from PostgreSQL 17 to 19 by changing an image tag. Merged as it was, it would have stopped the owner's database from starting. A major version cannot open an older one's data folder, and from 18 the official image keeps its data in a version-named folder under a new mount point, `/var/lib/postgresql`, that the compose file did not use. The owner chose 18 rather than 19. PostgreSQL 19 was twelve days old and Amazon RDS, where the cloud deployment will run, offered it only in a 60-day preview, while 18 has been supported on RDS for a year. The lab runs what the cloud will run, and 19 follows through the same tooling once RDS supports it.

## The upgrade

`make upgrade-db` stops the stack, opens the old volume with PostgreSQL 17 in a throwaway container with no network, and counts every table. It writes an encrypted backup with 17's own `pg_dump`, exactly as `make backup` does, and checks it reads back. Then it starts the stack on 18 with a new volume and restores through `make restore`, which works in one transaction and verifies every tenant's audit hash chain. Finally it applies any newer migrations and requires every table to hold at least the rows it held before. Any failure stops it with the location of the data: the backup file, and the PostgreSQL 17 volume, which the upgrade never changes. A second run refuses. Until the upgrade has run, `make dev` refuses to start, because otherwise it would open an empty PostgreSQL 18 database and Palisade would look wiped.

`pg_upgrade --link` would be faster, but it rewrites the old data folder in place, which gives up the way back. For a lab database, a dump and restore takes seconds and reuses the restore path CI already drills.

## Proving the owner's path

A CI job checks out the last PostgreSQL 17 release, fills it with real data through the smoke tests, then switches to the new code. It checks that `make dev` refuses, runs `make upgrade-db`, repeats the smoke, hardening and audit-chain checks on 18, and confirms the old volume survives and a second upgrade refuses. The starting release is fixed, so the job keeps proving the path for anyone who has not upgraded yet. The test databases moved to 18 in the same change, so the tests run on the version that ships.

## What building it found

Running the CI workflow through `actionlint` turned up an older bug in the Wazuh job. Two `! grep` lines checked that Wazuh's management ports listen only on localhost, but bash's errexit ignores a negated command, so only the second line could ever fail the step. The ports were in fact bound to localhost; the check now uses explicit conditions and can fail. The PostgreSQL 18 image could not be run in Claude's workspace, which cannot reach Docker Hub, so the image digest came from the official images' published records, and the upgrade itself was first run for real by CI and on the owner's machine.

The owner's run moved every row and audit chain across, but the Wazuh smoke test that followed crashed on a response that was not JSON. The script's last step restarted the API and the worker, not the web proxy, and nginx looks the API's address up only once, when it starts. On the owner's machine the restarted API came back on a different address, so the proxy kept forwarding to the old one and answered with its own 502 page. CI had passed because there the address did not change. `make restore` already restarts the proxy with the API for this reason; the upgrade now does the same, and its final check goes through the proxy as a browser does, so a stale address fails the upgrade instead of the next command. The smoke test also reports a non-JSON answer plainly, with the fix, rather than a traceback.
