# ADR-0017: Network vulnerability findings from Greenbone (OpenVAS)

- Status: Accepted
- Date: 2026-12-02
- Slice: Phase 3, Slice 1

## Context
Wazuh's agents report the packages installed on a host (ADR-0012). That misses what a host
exposes on the network: a service listening that no package explains, a device that cannot run
an agent, a misconfigured TLS endpoint. Greenbone Community Edition (OpenVAS) scans hosts from the
network and is free and open source. The owner gave it a phase of its own at the Phase 2 gate.

Greenbone's manager, gvmd, speaks the Greenbone Management Protocol (GMP): XML commands and
responses, not HTTP, and in its official containers only on a Unix socket.

## Decision: read finished scan reports, as a read-only Observer
Palisade Forged signs in as a GMP user with Greenbone's built-in **Observer** role, which can read
only the tasks it is named an observer of and can change nothing. It reads each visible task's
last finished report: the hosts scanned, and the results at or above Greenbone's default quality
of detection (70%) with a severity above zero, without overrides. It never starts a scan, edits a
task or deletes anything. Starting scans is a later slice, behind an approved scan scope.

## Decision: our own small GMP client, not python-gvm
python-gvm is GPL-3.0-or-later; Palisade needs four commands (authenticate, get_version,
get_tasks, get_reports). `app/integrations/gmp.py` sends them over a connection with the same
protections as every other tool connection (ADR-0006, ADR-0009): the address resolved once and
vetted, a credential sent only to a server whose certificate is verified or pinned, the pin
compared in constant time before a byte is written, and responses capped in size and time.

## Decision: the XML is parsed with defusedxml
A scanner's report holds text from the hosts it scanned. XML from it is parsed with defusedxml,
with DTDs, entity expansion and external references refused (XXE and "billion laughs", CWE-611,
CWE-776). The parser is fed incrementally and stops at the end of the response's root element, so
an endless or oversized answer fails on its caps rather than filling memory.

## Decision: a network finding is a vulnerability finding
One finding per host, port, Greenbone test (NVT) and CVE, kind `network_vulnerability`, in the
same `findings` table. Its CVE lives in `finding_vulnerability`, like every vulnerability
finding's, so BOD 26-04 deadlines (ADR-0013), risk exceptions (ADR-0014) and the manager report
(ADR-0015) apply unchanged. Where it was found (address, port, protocol, test, quality of
detection, the scanner's fix, the report) lives in `finding_network`, 1:1.

- `finding_vulnerability.package_name` becomes optional. A trigger requires it for a package
  vulnerability and forbids it for a network one, and allows `finding_network` only for a
  network vulnerability. The app role cannot update the package, the host, the port or the test
  after insert, and cannot delete either table's rows.
- A result that names two CVEs is two findings, each with its own deadline.
- The same problem reported by two tasks that scan one host is one finding.
- The finding finds its asset by address, so the exposure an engineer recorded for the host
  drives its deadline. An address no asset has stays unlinked; its exposure is unknown and taken
  as the riskier answer, and says so.

## Decision: a network finding resolves only on proof
Wazuh's inventory covers every host it has an agent on, so a package finding missing from a
complete read is fixed. A scan covers only the hosts its task targets. A network finding
therefore resolves only when the read was complete **and its host was scanned** in one of the
reports read, and the finding was not reported again. A host that drops out of every scan keeps
its findings open with the date they were last seen. A report that is still running, interrupted,
or arrives with fewer results than it says it holds makes the read incomplete, and an incomplete
read resolves nothing.

Which hosts a report scanned is read from the report itself, asked for with
`result_hosts_only=0`. gvmd's default lists only hosts that have a result matching the filter, so
a host scanned clean would be missing and its fixed findings would never resolve. The first run
against a real Greenbone (gvmd 26.43) found this; the stand-in now behaves the same way.

## Decision: results without a CVE wait
(Superseded by ADR-0020, Phase 3 Slice 2: they are now imported, with a deadline policy of their
own.) Weak TLS settings, default logins and other results without a CVE are counted on every sync
("N without a CVE not imported") but not imported in this slice. BOD 26-04's deadlines are built
around CVEs and CISA's data about them; findings without one need their own deadline policy,
which a later slice brings.

## Decision: the lab reaches GMP through a TLS relay
The lab runs Greenbone's official compose file, pinned by commit and SHA-256, with Palisade's
changes merged over it (`lab/greenbone/compose.palisade.yml`):

- a generated admin password instead of the published `admin`/`admin`;
- the web interface on this machine only, one port;
- `gmp-tls`, a socat relay from gvmd's own image (no new image to trust) that presents a
  certificate `make greenbone` generates, on Palisade's internal `palisade-tools` network as
  `greenbone-gmp:9390`, unprivileged, read-only, with every capability dropped. Palisade pins
  that certificate;
- the scanner joins `palisade-tools`, so a lab scan sees what that internal network holds and
  nothing beyond it.

`make greenbone` checks free memory first (about 4 GB, 8 GB recommended) and refuses to start
when the machine cannot hold it, naming the Wazuh lab when it is the reason; a first start also
needs about 50 GB of disk with its images and feed (measured on a first start).

## Decision: proving it without a feed in CI
Greenbone's feed takes 30 minutes to several hours, depending on the disk to load, too slow for every pull request. CI runs
`make smoke-greenbone` against a stand-in gvmd (`backend/tests/fake_gmp.py`) that speaks GMP over
TLS with its own certificate. On the owner's machine, the same smoke test runs against the real
Greenbone: it imports a report into a container task (Log4Shell, found by a real Greenbone test
looked up in the lab's own feed, on 192.0.2.10, a documentation address that is never a real
host), syncs, then imports a clean rescan of the same host and checks the finding resolves.

## In a cloud deployment
A network scanner has to sit where it can reach the hosts it scans. With Palisade in AWS, gvmd can
run beside it or at a site, and the scanners (ospd-openvas) at each site or VPC, connected back
over an authenticated, encrypted link, as commercial products deploy their sensors. The
connector does not change: Palisade talks GMP to one pinned gvmd.

## Consequences
- Integrations offers Greenbone OpenVAS on port 9390 with a signed-in health check and **Sync
  scan results**; the worker syncs it on its schedule like the Wazuh integrations.
- The Vulnerabilities page shows package and network findings together, with a Source filter;
  network findings group into remediations by Greenbone test, with the scanner's fix.
- The report's CSV gains a `port` column.
- Known gaps: the lab's Greenbone images are pulled by tag, as Greenbone publishes them; the
  compose file is pinned but the images are not yet pinned by digest. Results without a CVE are
  counted, not imported. Palisade does not yet schedule or start scans.
