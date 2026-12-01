# Runbook: remediation deadlines (CISA BOD 26-04)

Every open finding has a deadline worked out from four facts (ADR-0013): is the host publicly
exposed, is the CVE in CISA's Known Exploited Vulnerabilities catalog, is exploitation
automatable, and does it give total or partial control. The outcome is 3 days with forensic
triage, 3 days, 14 days, 60 days, or "at the next system upgrade".

## What you see

- **Vulnerabilities** leads with counts of findings that are overdue, need forensic triage, are
  due within 7 days, and are in KEV. Both views sort by deadline, soonest first, then by EPSS.
- Each finding shows its deadline ("3 DAYS + FORENSIC TRIAGE", "due in 2 days", "overdue by 4
  days"), a **KEV** badge when CISA lists the CVE, and its EPSS. Opening it shows **Why**: every
  fact, with any assumption named, for example "publicly exposed (assumed: exposure not set) · in
  KEV since 2021-12-10 · automatable · total control".
- The **Deadline** filter selects overdue, within 3 days, in KEV, or one outcome.
- The line under the table says which KEV catalog version is loaded, when it was read, the EPSS
  date, and any feed whose last attempt failed.

## Tell Palisade which hosts face the internet

Every host starts as **Not set (counted as exposed)**, so its deadlines are the strictest the
other facts allow. On **Assets**, a Security Engineer (any role with `assets:manage`) sets
**Internet exposure** to *Internet-facing* or *Internal only*. The change is audited
(`asset.exposure_set`) and that host's deadlines move at once. Expect internal hosts' non-KEV
findings to relax to 60 days or the next upgrade; KEV findings with total control stay at 3 days
with forensic triage wherever the host is.

Decide from evidence: a host behind a load balancer, with a public IP, or reachable through a
port forward is internet-facing even if it "only serves the VPN".

## When a deadline cannot be met

Ask for a risk exception on the finding: a reason, a length, and a Vulnerability Manager's
approval (see [risk-exceptions.md](risk-exceptions.md)). It never changes the deadline; it keeps
the finding from counting as overdue until it ends. Forensic-triage findings cannot be excepted.

## Forensic triage

A finding in the "3 days + forensic triage" tier is a CVE CISA has seen exploited that gives an
attacker total control. Patch it within three days **and** check whether the host is already
compromised: look in Detections for that host, review its Wazuh alerts and logins since the CVE
entered KEV, and escalate to incident response if anything is unexplained. Patching a compromised
host does not remove the attacker.

## The feeds

The worker reads them on its own: KEV and EPSS once a day, CISA's scoring for each CVE once a
week (up to 300 CVEs a run). To read them now:

```bash
make refresh-intel            # what is due
make refresh-intel FORCE=1    # every feed, now
```

It prints one line, for example `KEV: catalog 2026.11.27, 1808 entries; Vulnrichment: asked about
4 CVEs; CISA has scored 4 of them; EPSS: scores for 4 of 4 CVEs; 3 deadlines changed`. Exit
status 1 means a feed failed; the rest still ran.

Palisade connects only to `www.cisa.gov` (KEV), `raw.githubusercontent.com` (CISA's KEV mirror
and Vulnrichment) and `api.first.org` (EPSS), over HTTPS with full certificate checks. Behind an
egress proxy or firewall, allow exactly those three.

## Troubleshooting

- **"KEV: failed (www.cisa.gov answered 403; raw.githubusercontent.com ...)":** neither source
  could be read. Check outbound HTTPS from the API and worker containers
  (`docker compose exec worker python -c "import socket; print(socket.gethostbyname('www.cisa.gov'))"`).
  The last good catalog stays in use; nothing leaves KEV.
- **"KEV: failed (refused: N entries, last good read had M)":** the catalog that arrived is more
  than 10% smaller than the last good one, so it was not applied. Usually a truncated download:
  run `make refresh-intel FORCE=1` again later. If CISA really removed many entries, the next good
  read after that is applied once the drop is under 10% of the previous count; to accept a large
  drop deliberately, see ADR-0013.
- **"EPSS: failed (api.first.org ...)":** EPSS only orders work within a deadline; deadlines are
  unaffected. It is tried again within the hour.
- **A finding says "(assumed: not scored by CISA)":** CISA's Vulnrichment has no SSVC for that
  CVE yet (common for very new or low-profile CVEs). It is asked again weekly; until then the
  riskier answer applies.
- **Every deadline is 3 days:** no host's exposure has been set, and the feeds have not been read
  (a fresh lab). Set exposure on Assets and run `make refresh-intel`.
- **The table itself looks wrong for a case:** it was assembled from secondary sources (ADR-0013).
  Compare `backend/app/core/remediation.py` `TABLE` with Appendix A, Table 1 of BOD 26-04, correct
  the row, and run the tests: they show every effect.
