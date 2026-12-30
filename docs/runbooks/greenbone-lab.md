# Runbook: the Greenbone (OpenVAS) lab

Greenbone Community Edition scans hosts from the network. Palisade Forged reads its finished scan
reports as a read-only Observer and turns each CVE it found into a network finding with a BOD
26-04 deadline (ADR-0017). It can also start scans itself, inside a scope a second person
approved, with a separate scan-only account only its worker holds (ADR-0023; see "Scans from
Palisade" below).

## Before you start

- Palisade Forged is running (`make dev`): Greenbone joins its `palisade-tools` network.
- **Memory:** about 4 GB free for Greenbone (8 GB recommended). With the Wazuh lab running too,
  about 8 GB. `make greenbone` checks and stops if there is not enough; stop Wazuh first with
  `make wazuh-down` to run them one at a time.
- **Disk:** about 50 GB free for the vulnerability feed on a first start.

## Start it

```bash
make greenbone
```

*Expected:* the containers start, then `Waiting for Greenbone's manager`, then
`the palisade user is an Observer`, then `the palisade-scanner user can start and stop its own
scans, nothing else`, then the login to enter in Palisade Forged:

```
In Palisade Forged: Integrations > Register a tool
  Tool            Greenbone OpenVAS
  Mode            Live
  Server address  https://greenbone-gmp:9390
  Username        palisade
  Password        <generated>
...
Trust it only if its SHA-256 is exactly:
  AB:CD:...
```

Print it again any time with `make greenbone-login`. The admin password for Greenbone's own web
interface (https://localhost:9443) is printed there too. The lab's passwords and certificate are
in `lab/greenbone/state/`, which is git-ignored and readable only by you.

## Connect Palisade Forged

1. **Integrations > Register a tool**: Greenbone OpenVAS, Live, the address, `palisade` and the
   password from `make greenbone-login`.
2. **Certificate > Read the server's certificate.** Pin it only if the SHA-256 matches the one
   `make greenbone-login` printed.
3. **Check health.** *Expected:* `signed in as palisade: GMP 22.7, N scan tasks visible`.

Before the certificate is pinned, the health check says `TLS verification failed: ... pin it`
and no login is sent. That is the protection working, not a fault.

## Wait for the feed

```bash
make greenbone-wait
```

A first start copies Greenbone's feed and loads it into its database: 30 minutes to several hours, depending on the disk. Until
it has loaded there is nothing to scan with, and the smoke test cannot find the real Greenbone
test it imports its fixture under. `make greenbone-status` says `Feed: loaded`, or
`Feed: still loading` with how many tests have loaded so far (about 200,000 when complete).

## Scan

```bash
make greenbone-scan
```

On a first start this waits while Greenbone loads its feed (30 minutes to several hours, depending on the disk; Ctrl-C is safe and
you can run it again later). Then it creates the target **Palisade tools network**
(172.30.90.0/24, all IANA-assigned TCP ports) and the task **Palisade lab scan** (Full and fast),
names `palisade` as its observer, and starts it. A scan takes 20 to 60 minutes:

```bash
make greenbone-status
```

When it shows `Done`, use **Sync scan results** on the integration (the worker also syncs every
few minutes). *Expected:* `1 tasks, 1 reports, N hosts scanned, N results (QoD 70%+); ...`.

The lab's hosts are patched images, so a scan may find few or no CVEs. Results without a CVE (a
weak cipher, an old TLS version, a default login) are imported too, as findings marked **No CVE**,
with deadlines from ADR-0020: the score and the host's exposure, with exposure not set counted as
internal (`N without a CVE` in the sync line). On **Vulnerabilities**, choose Source
**Network scans, no CVE** to see only them. To see the full lifecycle with a known CVE, run the
smoke test.

## Smoke test

```bash
make smoke-greenbone
```

It registers Greenbone in a throwaway tenant, checks the certificate against the one `make
greenbone` made, refuses a wrong pin, signs in as the Observer, then imports a report into a
container task: Log4Shell, found by a real Greenbone test from your feed, on 192.0.2.10 (a
documentation address, never a real host). It syncs (a LIVE network finding with a deadline),
imports a clean rescan of that host (the finding resolves), and deletes the fixture. *Expected:*
`All Greenbone connector checks passed`.

## Stop, and remove

- `make greenbone-down` stops it; its data and feed are kept, and `make greenbone` starts it again
  in a few minutes.
- `make greenbone-destroy` deletes its data, feed, certificate and lab passwords (it asks you to
  type `destroy`). Remove the Greenbone integration in Palisade first: a new certificate will not
  match the old pin.

## Troubleshooting

| What you see | Meaning | Do |
|---|---|---|
| `About N MB of memory is free... Greenbone needs about 4000 MB` | Not enough memory | `make wazuh-down`, or close other programs |
| `start Palisade Forged first (make dev)` | The tools network does not exist yet | `make dev`, then `make greenbone` |
| `Greenbone is still loading its feed` | First start | Wait; it reports every 5 minutes |
| Health: `TLS verification failed: ... pin it` | The certificate is not pinned yet | Read it and pin it (above) |
| Health: `does not match the pinned one` | The relay's certificate changed (after `make greenbone-destroy`) | Unpin, read, compare with `make greenbone-login`, pin again |
| Health: `Greenbone refused the login` | Wrong password | `make greenbone-login`, then update the integration's credential |
| Sync: `incomplete read, nothing resolved: ... is running` | A scan is still running | Sync again when `make greenbone-status` shows Done |
| `N without a CVE` | Results Greenbone found that name no CVE, imported with ADR-0020 deadlines | Expected. Set each host's exposure on **Assets**: until then they count as internal |
| `the palisade user has the role '...', not Observer` | Someone changed its role in Greenbone | Delete the user in Greenbone's web interface, then `make greenbone` |
| `the palisade user could not sign in to Greenbone; it answered: ...` | Its password was refused | `make greenbone` again (it resets the password); `docker logs palisade-greenbone-gvmd-1` |
| `only about N MB of disk is left where Docker keeps its data` | The disk is nearly full (the feed stops loading: `0 tests so far`) | `make greenbone-down` at once; `docker builder prune -f` and `docker image prune -f` (never `docker volume prune`); if still under 50 GB free, move Docker's data to a larger disk |
| `endpoint with name palisade-greenbone-... already exists in network palisade-greenbone_default` | A container was removed mid-setup and left its network entry behind | `make greenbone-down`, then `make greenbone` (both now clear it); by hand: `docker network disconnect -f palisade-greenbone_default <name>` |
| `Greenbone's manager is not running (make greenbone did not finish)` | `make greenbone` stopped with an error, so there is nothing to wait for | Read the error from `make greenbone`, fix it, run it again |
| `Greenbone sends its tests without their CVE references (a stale cache after a first load)`, or results that should have CVEs show as **No CVE** findings | gvmd's in-memory cache of tests predates the feed load | `make greenbone-wait` restarts gvmd once to rebuild it; by hand: `docker restart palisade-greenbone-gvmd-1` |
| `Greenbone's manager gave no answer when asked for a test (did it abort?)` | A gvmd request handler aborted (`Received Aborted signal` in its log) | `docker logs palisade-greenbone-gvmd-1`; on gvmd 26.43, `get_info type="cve" details="1"` is known to abort |
| Scan failed: `Failed to find port_list` (or `config`, or `scanner`) | The feed's port list, scan configuration or scanner is not shared with the Palisade Scanner role | `make greenbone` (or `make greenbone-wait` if the feed was loading), then queue the scan again |
| `Greenbone's feed is still loading (no test for CVE-2021-44228 yet)` | The smoke test ran before the feed loaded | `make greenbone-wait`, then `make smoke-greenbone` |

## Scans from Palisade (ADR-0023)

`make greenbone` also creates `palisade-scanner`, with a Greenbone role, "Palisade Scanner",
that can only create targets and tasks, start, stop and read its own tasks, and name the Observer
on them. Its password is in `lab/greenbone/state/greenbone.env` (`PALISADE_SCANNER_PASSWORD`).
Store it for Palisade's worker, never through the web interface:

```bash
make scan-key                                   # once: the worker's own key, added to .env
docker compose up -d worker                     # the worker picks the key up
make scan-login INTEGRATION="Greenbone lab"     # the name you gave the integration
```

*Expected:* `Scan login for Greenbone lab set (hmac:…)`. Then on **Scans**, an engineer proposes a
scope (for the lab, the tools network `172.30.90.0/24`), a second engineer approves it on
**Approvals**, and anyone with scan rights queues a scan. The worker starts it within one sync
interval (5 minutes by default) when the scope's hours are open; Greenbone shows the task as
`Palisade <scope>: <id>`. When it is Done, the next sync reads its findings. Runbook R19 in the
book lists what each waiting or failed state means.
