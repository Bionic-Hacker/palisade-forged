<div class="part" markdown="1">
<p class="part-num">Part IV</p>
# Phase 3 · Network scanning with Greenbone {#part-phase-3}
<p class="part-lede">An agent sees what is installed; a scanner sees what a host exposes. Greenbone's findings join Wazuh's in one table, with the same deadlines, and resolve only on proof.</p>
</div>

# 20 · Slice 1: reading Greenbone's scans {#ch-20}

<p class="lede">Greenbone's finished scan reports, read as a read-only Observer over its own protocol, become network findings with BOD 26-04 deadlines (ADR-0017).</p>

## A second kind of evidence

Wazuh's agents report the packages installed on each host. That misses what a host exposes on the network: a service listening that no package explains, a device that cannot run an agent, a server that answers with a weak protocol. Greenbone Community Edition, the open-source OpenVAS scanner, finds those from the outside. The owner gave it a phase of its own at the Phase 2 gate, and kept the first slice deliberately narrow: read what Greenbone has already found; start no scans; import only results that name a CVE.

## A protocol that is not HTTP

Greenbone's manager, gvmd, speaks the Greenbone Management Protocol: XML commands and responses over TLS, and in Greenbone's own containers only on a Unix socket. Palisade could have used python-gvm, Greenbone's library, but it is GPL-licensed and Palisade needs four commands, so `app/integrations/gmp.py` is a small client of its own. It keeps every protection the HTTP connections have: the address is resolved once and vetted, a credential goes only to a server whose certificate is verified or pinned, and the pin is compared, in constant time, before a single byte is written. A scanner's report carries text from the hosts it scanned, so the XML is parsed with defusedxml, which refuses DTDs, entity expansion and external references. The parser is fed as the answer arrives and stops when the response's root element closes, so an answer that never ends, or grows too large, fails on its caps.

In the lab, gvmd's socket is reached through `gmp-tls`, a small relay built from gvmd's own image, so there is no new image to trust. It presents a certificate that `make greenbone` generates, on Palisade's internal tools network as `greenbone-gmp:9390`, and runs unprivileged on a read-only filesystem with every capability dropped. Palisade signs in as `palisade`, a user with Greenbone's built-in Observer role, which reads only the tasks it is named an observer of and can change nothing.

## One finding per host, port, test and CVE

A network finding is a vulnerability finding of a second kind, in the same table. Its CVE lives where every vulnerability's CVE lives, so the BOD 26-04 deadlines of Chapter 16, the risk exceptions of Chapter 17 and the report of Chapter 18 apply to it without change. Where it was found lives beside it: the address, the port, the Greenbone test that found it, how confident the scanner is, and the fix it names. A result that names two CVEs is two findings, each with its own deadline. The same problem reported by two scan tasks is one finding. A finding finds its asset by address, so the exposure an engineer recorded for the host decides its deadline.

The database enforces the shape. A package finding must name its package and a network finding must not. Network details exist only for a network finding. The app role can change neither the package nor the host, port or test once they are written, and can delete neither.

| | Package finding (Wazuh) | Network finding (Greenbone) |
|---|---|---|
| Identified by | Agent, package, version, CVE | Address, port, test, CVE |
| Found by | The agent's package inventory | A scan from the network |
| Resolves when | A complete read no longer has it | Its host is scanned again in a finished report, and it is not reported |
| A host no longer covered | Its agent is removed | Its findings stay open, with the date last seen |
{: .caption="Table 20.1 · Two kinds of vulnerability finding, and what proves each fixed"}

## Resolved only on proof

Wazuh's inventory covers every host it has an agent on, so a package finding missing from a complete read has been fixed. A scan covers only the hosts its task targets, so missing from a report proves nothing about a host the scan did not reach. A network finding resolves only when the read was complete, its host appears in one of the finished reports read, and the finding is not among that host's results. A scan that is still running or was interrupted, or a report that arrives with fewer results than it says it holds, makes the read incomplete, and an incomplete read resolves nothing.

## What it leaves for later

Results without a CVE (weak ciphers, default logins, exposed management pages) are counted on every sync, "N without a CVE not imported", and wait for a slice that gives them a deadline policy of their own: BOD 26-04 is built around CVEs. Chapter 21 is that slice. Palisade does not start scans yet. A scan is active traffic against hosts, so starting one belongs behind an approved scan scope and four eyes, in a later slice.

## Proving it

Greenbone's feed takes 30 minutes to several hours, depending on the disk to load, too slow for every pull request, so CI runs the smoke test against a stand-in gvmd that speaks GMP over TLS with its own certificate. It is the same stand-in the unit and integration tests use. On the owner's machine, `make smoke-greenbone` runs against the real Greenbone. It imports a report into a container task: Log4Shell, found by a real Greenbone test looked up in the lab's own feed, on 192.0.2.10, an address reserved for documentation. A sync opens it with a three-day, forensic-triage deadline. A clean rescan of the same address resolves it.

## What testing found

The first run of the smoke test expected a login-free reachability check before the certificate was pinned. With TLS verification on, which is the default, the handshake failed at the CA check instead, before anything was sent. That is exactly what the Wazuh connector does, so the test was corrected, not the code. The browser walk-through confirmed the scanner's text, including a test name carrying a script tag, renders as text under the production content security policy. It also showed that the "By package" button now groups Greenbone tests too, so it became "By remediation".

The first run against a real Greenbone, on the owner's machine, found two faults that the stand-in could not. First, `make greenbone` created the `palisade` user, then stopped with "exists but is not an Observer". The health check that followed signed in as `palisade` without trouble, so the user was there; it was the role check that had failed. gvmd starts answering on its socket before it has finished setting itself up, and the check ran once, straight away, and blamed the role for whatever went wrong. A first fix retried the check and printed Greenbone's answer, and that answer showed the real fault: the admin's query for the user came back with no role in it to read. The same answer also showed a better way. Greenbone's reply to a sign-in names the role of whoever signed in. So the check now signs in as `palisade` itself and reads its role from that reply, which proves the password at the same time. It still retries for three minutes while gvmd finishes starting, and when it fails it says whether the sign-in was refused or the role is wrong. Second, the smoke test ran while the feed was still loading. With no Greenbone test yet for the fixture's CVE, it stopped, correctly, but nothing had said to wait. `make greenbone-wait` now waits for the feed and for that test, and `make greenbone-status` reports `Feed: loaded` or `Feed: still loading`.


The same run then showed the feed stuck at `0 tests so far`, with the desktop warning that under 1 GB of disk was left. The start had checked for 20 GB free, but Greenbone's images, its copied feed and the feed loaded into its database together need more than that, and the wait went on while the disk filled. A full disk endangers Palisade's own database, not only Greenbone's. Measured on that machine, Greenbone's images came to about 13 GB, its copied SCAP data to 12 GB, and its database had passed 20 GB with the load unfinished: about 50 GB in all, not 20. The start now asks for 50 GB free, both waits stop with instructions once less than 5 GB is left, and `make greenbone-status` shows the free space. Greenbone is by far the heaviest part of the lab; the Wazuh lab, with its vulnerability content, holds about 13 GB more.


Restarting after the disk was cleared found two more faults. Greenbone's database container had been removed mid-setup when the disk filled, and Docker kept its network entry, so `make greenbone` could not start it again (`endpoint ... already exists`). And `make greenbone-wait` then waited fifty minutes on `0 tests so far` for a manager that was not running: the shell helper that checks Greenbone's answers accepted an empty answer as success. Now `make greenbone` and `make greenbone-down` clear a stale entry from Greenbone's own network when none of its containers remain, an empty answer is an error, and both waits stop at once if Greenbone's manager is not running.

The reload then ran for more than seven hours. The CVE years before 2024 took a minute or two each, 2024 alone took two hours, and the step after the CVEs ran for hours with no log line while PostgreSQL wrote over 100 GB. The likely reason is the owner's root filesystem, btrfs, which copies data on every rewrite, where a database rewrites the same pages constantly. The two-hour limit on `make greenbone-wait` would have given up on a load that was still working, so it is now twelve hours (`GREENBONE_WAIT_HOURS` overrides it), and the messages no longer promise 90 minutes. Turning copy-on-write off for the database volumes is the next step for this machine.

When the feed finally loaded, the smoke test proved what the stand-in could not: Greenbone accepted the fixture's container task, imported its report, and found its real Log4Shell test. Then the sync saw no tasks at all. Asked directly, Greenbone showed the task owned by `admin` with an empty observer list: gvmd 26.43 ignores `<observers>` inside `create_task`. The Observer saw nothing because nothing had been shared with it, which is the access control working as intended. The lab script now names the observer after the task is created, falls back to granting the read permission directly, and confirms the share by signing in as the Observer instead of trusting that it took. The same change applies to the scan task that `make greenbone-scan` creates.

With the task shared, the next run saw the task but no report on it. A side-by-side check as admin and as the Observer showed why: gvmd imports a report in the background. For the first moments after `create_report`, the task is `Running` and the new report is its current report, with no last finished report, and the smoke test had synced within a second. Palisade was right to read nothing: it reads only finished reports, so a scan still in progress never resolves or opens anything. The fixture now waits until Greenbone reports the import done and the report is the task's last finished one.

With the import waited for, Palisade read the report and still opened nothing: "3 without a CVE not imported". One result, printed exactly as Greenbone sent it, showed a test whose only references were CERT advisories, and Greenbone's own web interface showed the same for a Log4Shell test, while its CVE record linked that test to CVE-2021-44228. Reading gvmd's database settled where the data was: 1.1 million CVE references stored, this test's among them. Reading gvmd's source settled why they were not sent: a test's references come from an in-memory cache that gvmd's main process builds when it starts, and this gvmd had started at 00:49, before its 196,161 tests were loaded at 08:08. The flag that asks for a rebuild had been cleared, yet the cache still described an empty feed, so every test went out without its own references; the CERT advisories arrive by a separate path that reads the database. Restarting gvmd rebuilt the cache, and the same request returned CVE-2021-44228 and CVE-2021-45046. Palisade's parser had been right throughout, and no workaround went into it. `make greenbone-wait` now checks that a test listed in the CVE record is sent with that CVE, restarts gvmd once if it is not, and the fixture uses only such a test. The same run showed that deleting a fixture while its import was still running answered OK but left the task behind, so deletion now waits for the task to settle and checks that it is gone, and `scripts/greenbone.sh fixture purge` removes tasks that earlier runs left.

Opening Greenbone's own web interface to compare showed one more fault in the lab: the address it printed answered only with a redirect. Greenbone's compose serves the interface over HTTPS on port 443 and keeps 9392 to redirect there; the lab had dropped 443, to stay off the machine's HTTPS port, and kept the redirect. It now publishes the HTTPS port itself, on this machine only, as 9443.

The first run with that check found the cache stale again a minute after the restart, and the log said otherwise: no feed update had run, the database still held every reference, and gvmd had logged `Received Aborted signal` every 35 seconds, the rhythm of the wait's own loop. Sending each of the script's requests alone, and checking the log after each, isolated it: `<get_info type="cve" details="1">`, the request that reads a CVE record and its list of tests, aborted gvmd's request handler, while every other request answered. The script had been reading the crash's empty answer as "no CVE references", so it restarted gvmd for nothing and blamed the cache. Palisade never sends that request. The script no longer does either: the fixture checks a fixed list of real Log4Shell tests, taken from the CVE record this lab returned before the crash began, reading each directly, and an empty answer is now an error that names gvmd's log, never a judgement about CVEs. Both gvmd faults, the stale cache after a first load and the abort, are worth reporting to Greenbone with these measurements.

With a test that carried its CVEs, the fixture finally went through Palisade end to end: one result opened two findings, CVE-2021-44228 and CVE-2021-45046, each with its address, port and Greenbone test, and Log4Shell's three-day deadline with its reasons. Then the clean rescan resolved nothing, and the sync said why: "0 hosts scanned". This one was Palisade's own fault. gvmd's report filter has a setting, `result_hosts_only`, that defaults to listing only hosts with a result that matches the filter. Palisade's filter asks for results with a severity above zero, so a host scanned clean, the very proof a fix needs, was left out of the report, and Palisade, holding to its rule, resolved nothing. In production, fixed findings would never have closed. The stand-in had listed every host whatever the filter said, which is why CI passed. Palisade now asks for `result_hosts_only=0`; the stand-in follows gvmd's default unless told otherwise, so CI would catch the same mistake; and a new test, which fails without the fix, checks that a host scanned clean still counts as scanned.

# 21 · Slice 2: results without a CVE {#ch-21}

<p class="lede">Weak ciphers, default logins and exposed management pages become findings, with a deadline policy of their own that names itself beside every deadline (ADR-0020).</p>

## What a scanner finds that a CVE list does not

Slice 1 imported only the results that name a CVE, and a network scan reports many that name none. Those are often the findings an attacker reaches first: a server that still accepts TLS 1.0, an SSH or RDP service offering weak ciphers, an admin console with its default password, a management page open to anyone. Counting them on every sync told an engineer they existed, but gave them no owner, no deadline and no history.

## Why BOD 26-04 cannot decide them

BOD 26-04 decides a deadline from four facts, and three of them are about a CVE: whether it is in CISA's KEV catalog, whether exploiting it can be automated, and how much control it gives. A weak cipher has no KEV entry and no Vulnrichment score to read. Faking those answers (treating every weakness as an unscored CVE) would have put almost all of them on 14 days, and a deadline people learn to ignore protects nothing. The owner chose a policy of its own, built from the two facts the scanner and Palisade do know: Greenbone's score, and whether the host is publicly exposed.

| Score | Publicly exposed | Internal, or exposure not set |
|---|---|---|
| Critical, High (7.0–10.0) | 14 days | 30 days |
| Medium (4.0–6.9) | 60 days | 90 days |
| Low (0.1–3.9) | Next system upgrade | Next system upgrade |
{: .caption="Table 21.1 · Deadlines for results without a CVE (ADR-0020)"}

The exposed column keeps BOD 26-04's own 14 and 60 days, so a weakness on an internet-facing host keeps the same clock as a CVE nobody is known to exploit. Three days and forensic triage never apply: both rest on known exploitation, which a result without a CVE cannot show.

## The opposite assumption, said out loud

For a CVE, a host whose exposure nobody has set counts as exposed, so a deadline can only be too strict for lack of data (Chapter 16). The owner set the opposite rule for results without a CVE: with most lab hosts still unclassified, "exposed" would have turned every weak cipher on every internal server into a 14-day deadline on no evidence. A host with exposure not set is treated as internal here, and every such deadline says so in its reason: *no CVE · internal (assumed: exposure not set) · medium (4.3)*. Marking the host exposed on Assets recomputes it at once, to 60 days in that example.

## Every deadline names its policy

With two policies, a 14-day deadline alone no longer says why it was given. Each finding now carries `remediation_policy` beside its tier and due date: `bod-26-04` or `adr-0020`. The database requires a policy with every tier, and checks that each policy uses only its own tiers, so a 30-day BOD 26-04 deadline or a three-day ADR-0020 one cannot be stored. The migration stamped every existing deadline `bod-26-04`; on the development database this slice was built against, that was 370 findings, every one of them accounted for. The policy appears in each finding's details, and in the report's CSV, which also gained the finding's title, so an auditor can read a row without a CVE.

## One table, a third kind

A result without a CVE is a finding of kind `network_weakness`, one per host, port and Greenbone test. It keeps where it was found exactly as a network vulnerability does, finds its asset by address, and resolves on the same proof. It has no vulnerability details, because those carry a CVE; a trigger refuses to add them. Everywhere the platform lists, counts, groups, excepts or reports findings, the third kind is now included: the queries that required a CVE row now allow its absence.

| | Network vulnerability | Network result without a CVE |
|---|---|---|
| Identified by | Address, port, test, CVE | Address, port, test |
| Deadline | BOD 26-04 (KEV, SSVC, exposure) | ADR-0020 (score, exposure) |
| Exposure not set | Counted as exposed | Counted as internal |
| Risk exception limit | 90 days, 14 if in KEV | 90 days |
{: .caption="Table 21.2 · The two kinds of network finding"}

## The interface

The Vulnerabilities page says "No CVE" where the CVE would be, marks the remediation group **NO CVE**, and offers "Network scans, no CVE" as a source. Search now also matches a test's name. A finding's details name the policy and the reason; there is no EPSS line or NVD link for something without a CVE, and the score reads *9.0 (Greenbone)* rather than claiming a CVSS version. The Command Overview's "Open by deadline" chart adds 30 and 90 days when something is in them. A risk exception for one of these findings is named by its test on Approvals and Exceptions.

## What testing found

The first browser walk-through showed the score as *9.0 (CVSS ?)*. Greenbone's score for a result without a CVE is its own, not a CVSS vector it was given, so the label now says so. The same walk showed the page's introduction and the deadline note at its foot still saying every deadline follows BOD 26-04; both now name the second policy.

Running the backend suite needed a database the workspace could not pull from Docker Hub, so it ran against a throwaway PostgreSQL started from the workspace's own packages, with the project's role bootstrap: 754 tests, 97% coverage, and the migration taken down to Slice 1's schema and back up with `alembic check` clean on both sides. The smoke test against the stand-in Greenbone then failed twice, and the code was not the cause: the stand-in had kept tasks from an earlier, interrupted run, so an old task still reported the finding a clean rescan should resolve. Started fresh, it passed.

# 22 · The POA&M, in NIST OSCAL {#ch-22}

<p class="lede">Open findings, their deadlines, the fixes and the risk accepted, exported as a Plan of Action and Milestones that other tools can read and check against NIST's own schema (ADR-0021).</p>

## Why a POA&M

Federal programs, and the private ones that copy them, track known weaknesses in a Plan of Action and Milestones: what was found, by when it must be fixed, what is being done about it, and what risk someone has accepted. FedRAMP requires one from cloud providers, and publishes guidance for writing it in OSCAL, NIST's machine-readable format for security documents. Palisade already held the content: every finding's deadline and the rule behind it (Chapters 16 and 21), the fix the tool names, the exceptions of Chapter 17 with who asked and who approved, and each finding's history. What it lacked was a way to hand that to a tool, an assessor or a customer without retyping it into a spreadsheet.

## The shape of the document

OSCAL's POA&M model is a set of linked records. Palisade writes one POA&M item per finding, and links each to an **observation** (what was seen, by which tool, on which host, when) and a **risk** (how severe, what is known about exploitation, the deadline, the status, the remediation and a log). The tools appear once as components and the hosts once as inventory items, and every observation points to both.

| Palisade | In the POA&M |
|---|---|
| An open finding | A risk with status `open`, its deadline, and the fix as a planned remediation with the deadline as a milestone |
| A risk exception waiting for approval | `deviation-requested` |
| A risk exception in force | `deviation-approved`, with who asked, who approved, why, and until when in the risk log |
| A finding resolved on proof | `closed`, the remediation `completed`, and the resolution in the risk log |
| Opened, resolved, reopened | Risk log entries, in time order |
| The CVE | A threat id pointing at its CVE record; none for a result without a CVE |
| Deadline tier and policy, provenance, overdue | Properties in Palisade's own namespace |
{: .caption="Table 22.1 · How a finding becomes a POA&M item"}

The same finding keeps the same item, risk and observation identifiers in every export, because they are derived from Palisade's own ids, so a tool importing the file monthly can follow an item over time. The document's own identifier changes each time, as OSCAL asks.

## Valid, not just well-formed

Writing JSON that looks like OSCAL is easy; writing JSON that OSCAL tools accept is the point. NIST publishes a JSON Schema for each model with every release. The schema for release 1.2.3, the latest when this was built, is kept in the repository with its hash, and every POA&M the tests produce is checked against it: items, risks, observations, statuses, dates, identifiers. One adjustment was needed, in memory: NIST's pattern for tokens uses Unicode classes that Python's regular expressions cannot read, so the test helper rewrites them to equivalents before validating.

The schema also settled a design question. OSCAL requires at least one POA&M item, so a tenant with nothing open cannot produce a valid POA&M. Rather than invent a placeholder row, Palisade answers that there is nothing to export, and says why.

## Demo data, clearly labelled

To try the export without a lab, `make demo-poam` builds a throwaway tenant the way a real one fills: through the API, from Palisade's built-in simulated Wazuh, Wazuh indexer and Greenbone, which now also report three results without a CVE. It marks a host exposed, asks for two risk exceptions and approves one, downloads the POA&M, checks it against the schema and saves it. A POA&M includes simulated findings only when asked, and then its title says so. Simulated tools never stop reporting what they report, so the demo has no closed items; the integration tests prove closing against the stand-in Greenbone.

## What it is not

It is not a FedRAMP POA&M. FedRAMP's template asks for fields Palisade does not hold (the controls each weakness affects, vendor dependencies, an owner per item), and the export uses none of FedRAMP's OSCAL extensions. It is the vulnerability part of a POA&M, in a standard format. Like everything in this book, it claims compliance with no framework.

## What testing found

The first export of the demo tenant had two package findings for the same CVE on the same host with the same title; item titles now name the package. A test expected the resolution to be the last entry in a risk log, and failed: a resolution is dated by the scan report that proved it, which can be earlier than an exception approved in between, so the log is in time order and the test now looks for the entry itself. The first run against the database also wrote times in the database session's time zone; OSCAL needs a zone, and Palisade now writes every time in UTC.

# 23 · FedRAMP's vulnerability reports {#ch-23}

<p class="lede">FedRAMP's 2026 rules report vulnerabilities by the provider's own evaluation. Engineers now record it on each finding, every evaluation kept, and Palisade produces FedRAMP's two reports in its published schemas (ADR-0022).</p>

## The rules changed

Building the POA&M export (Chapter 22) assumed FedRAMP still wanted a POA&M. The owner then found FedRAMP's schema page: eleven JSON Schemas dated 24 June 2026, none of them OSCAL, none of them a POA&M. FedRAMP's Consolidated Rules for 2026 split vulnerability work into detection and response (VDR) and evaluation and reporting (VER), and its FAQ says the new reporting replaces the old POA&M format once a provider adopts it. Vulnerabilities are reported in two documents: a Vulnerability Detail Report for those not accepted, and Accepted Vulnerability Info for those that are.

The rules apply to cloud service providers seeking FedRAMP certification. Palisade is not one; building the reports shows a platform can produce them from data it already holds, which is what an organisation that needs them would look for.

## Three judgments a tool cannot make

Every vulnerability needs three answers, and the rules make them the provider's: is it likely exploitable, is it reachable from the internet, and what is its Potential Agency Impact N-rating, N0 to N5? FedRAMP's FAQ is explicit that a severity score can inform the rating but does not decide it, and that most scanner findings are not likely exploitable. So the owner chose to have an engineer evaluate, with Palisade suggesting what it knows: reachable if the host is marked exposed, likely exploitable if CISA lists the CVE as exploited, each suggestion with its reason. The rating has no default.

Each finding's details gained a **FedRAMP evaluation** panel. An evaluation records the three answers, or that the finding is a false positive (with why, and no rating: FedRAMP asks providers not to invent one), how far it has been mitigated, the impact in words, notes for the report, and when the rating is planned to come down next. Every evaluation is a new record. The database refuses to edit or delete one, even for its owner, because the report must show the rating's history and every reduction in it.

| A finding | In the Vulnerability Detail Report |
|---|---|
| Not evaluated yet | Detection, description, and "Not yet evaluated"; no rating invented |
| Evaluated PAIN-4, likely exploitable, reachable | Rating 4, both flags, and whether it is overdue under the tenant's class |
| Evaluated again at PAIN-2, partially mitigated | Rating 2, a reduction event, "Partially Mitigated" |
| A false positive | "False Positive", no rating, the reason |
| Resolved on proof | "Remediated", and kept in the report for the period |
| A risk exception in force, or over 192 days since evaluation | Moved to Accepted Vulnerability Info, with why |
{: .caption="Table 23.1 · What the report says about a finding"}

## Two clocks, kept apart

FedRAMP sets its own timeframes, per certification class, from evaluation to a lower rating: for Class C, two days for a PAIN-5 vulnerability that is likely exploitable and reachable, up to 192 days for a PAIN-2 one that is not likely exploitable. They decide only what the FedRAMP report calls overdue. Every finding keeps its BOD 26-04 or ADR-0020 deadline everywhere else in Palisade, as the owner chose: FedRAMP's own FAQ warns not to assume one clock replaces another. The three classes' tables were read from their class-specific pages, because the combined page does not say which table is which class, and they are pinned by unit tests.

## Continuing from the last report

The rules ask each report to cover all activity since the previous one. Palisade remembers where the last report of each kind ended, and the next one starts there; the first covers the last month. A period chosen by hand is a one-off and moves nothing. The tenant's class and the Certification Package Overview link, which every report names, are set on Manager Report by a Vulnerability Manager, under a new permission, `reports:configure`, because exporting is defined as reading.

## Demo data

FedRAMP reports hold live findings only. For a demo, simulated data can be asked for, and then every entry's tracking id starts `PF-SIM-` and its text starts "SIMULATED data for a demo"; such a report does not move where the next real one starts. `make demo-poam` now also records four evaluations (a critical finding rated PAIN-4, then mitigated to PAIN-2; the exposed default login at PAIN-3; a false positive), sets Class C, and saves both FedRAMP reports beside the POA&M.

## What testing found

The demo's first run picked the same finding twice, once as the critical one and once as the false positive, so the false positive overwrote the reduction it was meant to show; the picks are now distinct. Reading the reports showed a doubled full stop where a scanner's title already ended in one, in this report and in the POA&M; titles are trimmed first. A test that rescanned one host expected a finding on the other to stay open, and failed: the stand-in scan had put that CVE on the rescanned host.

FedRAMP's site was blocked from the workspace where Palisade is built, so the feature was first finished with the schema check waiting; the owner then allowed the site and the three files were downloaded, hashed and added to the tests. Every report passed on the first try. Testing the check itself found two things. The validation library checks `uri` and `date-time` only with optional packages, so without them a report with a malformed date would have passed; the test helper now checks both formats itself, and a test feeds it bad reports to prove each one is rejected. And its first date check crashed on an impossible month instead of reporting it; it now reports it.


# 24 · Scans under approval {#ch-24}

<p class="lede">Palisade now starts Greenbone scans itself, but only inside a scope a second person approved, at the scope's hours, with a scan-only account that the web-facing API cannot use (ADR-0023).</p>

## The property at stake

Until this slice every tool account Palisade held was read-only (TB4): a stolen Palisade could read findings and change nothing. Starting a scan is an action on the network. It sends traffic to every address in its target, can upset a fragile device, and aimed at the wrong range it scans machines the organisation does not own. So the design starts from what has to stay true: nothing scans without two people agreeing on where and when, and the part of Palisade that faces the internet cannot start a scan in Greenbone by itself.

## Scopes, and four eyes on every one

A **scan scope** names the networks Palisade may scan with one Greenbone, the addresses to leave out, the hours scans may run (days of the week, a start and an end, a time zone; an end before the start runs overnight), and optionally how often to scan all of it. An engineer proposes one; it takes effect only when a second person with `scans:configure` approves it on Approvals, which shows the approver every network, exclusion and hour in words. Nobody approves their own.

The service checks this, and so does the database: a scope row can only exist with an approval of exactly that scope, decided by someone other than its requester. A deferred constraint trigger checks it when the transaction commits, so not even the application's own database role can insert a scope nobody approved. A scope is never edited; a change is a new scope that replaces the old one, through the same approval. A change can be proposed only while the scope is idle, with no scan in it queued or running, and approval checks that again in case a scan was queued in between. The owner asked for this during the first real scan test: at first, approving a change retired the old scope at once, which silently cancelled its waiting scans and stopped a running one. Now a busy scope's Propose a change button is disabled with the reason, a proposal is refused with `scope_busy`, and an approval that finds the scope busy fails and leaves the scope and its scans as they were. Retiring is still allowed at any time. Retiring one is immediate, because reducing what Palisade may scan should never wait: an engineer whose scan is hurting a network must be able to stop it now.

The same test showed the Scans page standing still: a scan at 30% stayed at 30% until the page was reloaded by hand. The page now reads the scans again every 10 seconds while any scan is waiting or running, says so above the list, and stops once none is. It reads only while its tab is in view, and once more when the tab comes back into view, so a page left open in the background does not keep asking.

The test also showed `make greenbone-status` listing only the scans Greenbone's admin had started. A task belongs to the account that created it, and the admin cannot see the scan-only account's tasks, so Palisade's own scan never appeared there. The status now signs in as `palisade-scanner` as well and lists Palisade's scans in their own section, with each one's progress.

| Rule | Why |
|---|---|
| At most 65,536 addresses in a scope | A typo like `/8` is refused, not scanned |
| Never loopback, link-local, multicast or reserved | Link-local includes cloud metadata services |
| Public addresses only when the deployment allows them | Scanning hosts you do not own can be unlawful |
| A scan's targets lie inside its scope | Checked by the service and again by a trigger with PostgreSQL's `<<=` |
| One scan at a time per Greenbone | The others wait their turn |
{: .caption="Table 24.1 · What a scope allows"}

## The worker scans, with an account of its own

People with `scans:run` (engineers and Vulnerability Managers) queue a scan of a scope, or of part of it. The API only records the request. The worker, on each pass, starts queued scans whose scope's hours are open, follows running ones, and stops a scan when its hours end, its scope is retired, or someone asks.

It signs in to Greenbone as a second account, `palisade-scanner`, whose Greenbone role allows only what a scan needs: create a target and a task, start, stop and read its own tasks, and name the Observer on them. It cannot delete anything, see other people's tasks or manage users. `make greenbone` creates the role and the account, then signs in as it to prove a command outside the role is refused. Palisade itself refuses to scan with a Greenbone administrator.

The login is sealed under a key only the worker is given, and it is set from the command line inside the worker's container (`make scan-key`, then `make scan-login`), never through the web interface. The API stores the sealed bytes with the integration but cannot open them. A stolen API can queue a scan inside an approved scope, which is what `scans:run` already allows; it cannot sign in to Greenbone as the scanner. The reading account stays an Observer, and a finished scan's report is read by the ordinary sync, so nothing about how findings open or resolve changed. TB4 now reads: every tool account the API can use is read-only; the worker holds one scan-only account, for scans inside an approved scope.

A simulated Greenbone scans too: a scan starts at once and finishes on the next pass, touching no network, so demos and the interface work without a lab. `make demo-poam` proposes a scope, has a second engineer approve it, and queues a scan of web01 inside it.

## What testing found

Real gvmd ignores observers named inside `create_task` (measured on 26.43 in an earlier slice), so the stand-in Greenbone now does the same, and the worker names the Observer afterwards with `modify_task`; a test proves the next sync reads the report through the Observer. The stand-in also gives each account only its role's commands, which let a test prove the Observer's login cannot start a scan. The proposal form's first browser run showed the simulated Greenbone's name followed by "(SIMULATED)" twice; the label now adds it only when the name does not already say so. The owner's first run against a real Greenbone (gvmd 26.45) stopped at the account check: it expected gvmd's answer to a sign-in to name the role, and got nothing. gvmd names only its built-in role types there (Admin, Observer, User), so an account whose only role is a custom one reads as empty. The check now asks Greenbone as admin which role the account holds, attaches the scan-only role by its id if it is missing (creating the account over GMP, since `gvmd --create-user` with no built-in role would make an administrator), and proves the account by what it can do: sign in, read its own tasks, and be refused the list of users. Its second run stopped on "Role exists already": Greenbone's name filter had not found the role the first run created, so the script tried to create it again. Roles are now found by reading the whole list and matching the exact name. The third run found the role but not the account: Greenbone's admin did not list an account made from gvmd's command line. So the script stopped relying on the admin's view of the account at all: it keeps an existing `palisade-scanner` only if the account proves itself (signs in, reads its own tasks, is refused the list of users), and otherwise removes it from the command line, handing anything it owned to admin, and makes it again as admin with the scan-only role attached by id. The first run also showed `make scan-login` failing on an integration name that did not match; it now lists the tenant's Greenbone integrations. The fourth run got further: a scope proposed and approved by two people, a scan queued, and the worker signing in as `palisade-scanner`. Greenbone then refused the first step, `create_target`, with "Failed to find port_list". The role was allowed to call `get_port_lists`, but in gvmd a command permission says only what an account may call, not which objects it may see. The port list and the "Full and fast" scan configuration come from Greenbone's feed and belong to the feed's owner, so the scan-only account could find neither. `make greenbone` now shares exactly those three objects with the role, by id (the port list, the scan configuration and the scanner), and nothing else; it then signs in as `palisade-scanner` and proves it can find all three. If the feed is still loading, `make greenbone-wait` does this once it has loaded. The stand-in Greenbone had shown every account every object, which is why CI passed; it now hides the feed's objects from an account they are not shared with, and a test proves such a scan fails without creating anything in Greenbone, with a message that says to run `make greenbone` again.
