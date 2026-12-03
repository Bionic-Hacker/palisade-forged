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

Results without a CVE (weak ciphers, default logins, exposed management pages) are counted on every sync, "N without a CVE not imported", and wait for a slice that gives them a deadline policy of their own: BOD 26-04 is built around CVEs. Palisade does not start scans yet. A scan is active traffic against hosts, so starting one belongs behind an approved scan scope and four eyes, in a later slice.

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
