# Runbook: the Wazuh lab

`make wazuh` runs the official Wazuh single-node deployment (manager, indexer, dashboard) beside
Palisade Forged, plus one small Linux agent, so the Wazuh connector has a real server to talk to.
It is optional: the core stack never depends on it.

**Needs:** about 4 GB of free memory while it runs, Docker Compose 2.24.4 or later, and Palisade
Forged running first (`make dev`). On Linux and WSL, the indexer also needs
`vm.max_map_count` of at least 262144 (the script tells you how if it is lower).

## Start it

```bash
make dev        # Palisade Forged first
make wazuh      # first run: about 3 to 5 minutes (downloads, certificates, first start)
```

What it does:

1. Fetches Wazuh's own Docker deployment at **v4.14.11**, and refuses it unless the tag points to
   the commit the script expects (a moved tag is not silently used).
2. Generates lab secrets into `lab/wazuh/state/` (git-ignored, private to you): a new password for
   Wazuh's API admin user (instead of the published default) and one for Palisade's own user.
3. Generates Wazuh's internal certificates, once.
4. Starts Wazuh with Palisade's changes merged over Wazuh's compose file
   (`lab/wazuh/compose.palisade.yml`): the API and dashboard listen on this machine only, the
   indexer not at all, and the manager joins Palisade's internal `palisade-tools` network.
5. Creates two users called **`palisade`**, one for each thing Palisade reads:
   - on the Wazuh **server API**, with Wazuh's built-in **read-only** role (agents);
   - on the Wazuh **indexer**, with a role that can only **read the `wazuh-alerts-*` indices**
     (alerts): no other index, no cluster settings, no writes.
6. Installs Palisade's own rules (`lab/wazuh/palisade/palisade_rules.xml`) and the `palisade`
   agent group through Wazuh's API, checks the manager's configuration is valid, and restarts the
   manager only when the rules changed.
7. Starts a second agent, **`palisade-forged`**, that reads Palisade's audit export read-only
   (see "Palisade's own audit trail" below).
8. Prints what to type into Palisade Forged for both, including each certificate's fingerprint:
   each read from inside its own container, never over the network.

`make wazuh-login` prints that again at any time.

## Connect it in Palisade Forged

Sign in as a **Security Engineer**, then **Integrations**:

1. **Register a tool:** Wazuh, mode Live, server address `https://wazuh.manager:55000`, username
   `palisade`, and the password `make wazuh` printed.
2. **Certificate > Read the server's certificate.** Wazuh uses its own (self-signed) certificate,
   so no public authority can vouch for it. Compare the SHA-256 shown with the one
   `make wazuh` printed. **Trust it only if every pair matches.**
3. **Trust this certificate.** From now on, Palisade sends the login only to a server presenting
   exactly that certificate. If the certificate ever changes, sign-in stops until an engineer
   looks at the new one and trusts it.
4. **Check health.** It now signs in: "signed in as palisade: Wazuh 4.14.11 on wazuh.manager,
   2 of 2 agents active".
5. **Sync assets.** Wazuh's agents appear on the **Assets** page, each labelled LIVE and naming
   the integration and the Wazuh agent ID it came from.

Then the alerts, the same way with the second block `make wazuh` printed:

6. **Register a tool:** Wazuh indexer, mode Live, `https://wazuh.indexer:9200`, username
   `palisade`, and the indexer password.
7. **Certificate**, compare with the indexer fingerprint, **Trust this certificate**.
8. **Check health:** "signed in as palisade: N alerts of level 3+ in the last 24 hours".
9. **Sync alerts and vulnerabilities.** The **Detections** page fills with Wazuh's alerts from the
   last 24 hours, each with its severity, MITRE ATT&CK technique and host, linked to the host in
   Assets. The **Vulnerabilities** page fills with the CVEs Wazuh found in the agents' installed
   packages, grouped into the upgrades that fix them (see "Vulnerabilities" below).

From then on you do not need the buttons: the **worker** syncs both every five minutes
(`PALISADE_SYNC_INTERVAL_SECONDS` in `.env` changes that).

`make smoke-wazuh` does all of this end to end and checks every step, in a throwaway tenant of
its own: your `lab` tenant gets no test accounts or integrations.

## Vulnerabilities

Wazuh's agents report every installed package; the manager matches them against Wazuh's
vulnerability feed and keeps the result in the indexer (`wazuh-states-vulnerabilities-*`). Each
alerts sync also reads that index, as one consistent snapshot, into **Vulnerabilities**
(ADR-0012):

- a finding **opens** the first time it is read, **resolves** when a *complete* read no longer
  contains it (the package was upgraded or removed), and **reopens** if it comes back. Every change
  is kept in its history;
- a read that is not complete (a failed page or shard, a timeout, a missing index) resolves
  nothing, and the integration's last sync says so: "incomplete read, nothing resolved: ...";
- **By package** shows each upgrade that fixes something, across hosts; **By host** shows every
  finding, and a finding opens to its description, remediation and history;
- each host on **Assets** shows its open findings by severity;
- each finding has a remediation deadline under CISA BOD 26-04, from the host's internet exposure
  and what CISA publishes about the CVE (see [remediation-deadlines.md](remediation-deadlines.md)).

**A new lab has no vulnerability data at first.** The manager downloads its vulnerability feed
after it starts, then scans each agent's packages. Until then the sync reads "Wazuh has not
written vulnerability data yet", which is expected; findings appear on their own once Wazuh writes
them.

**A healthy lab can show no findings at all.** The lab's agents run Wazuh's official agent image,
which is rebuilt with current packages, so Wazuh often finds no known CVE in them. That is a real
result, not a fault. `make smoke-wazuh` reports how many findings Wazuh holds, and proves the
whole lifecycle against a fixture index instead (below). The lab never runs a deliberately
vulnerable host.

The `palisade` indexer user can search the vulnerability index and the smoke test's fixture
indices (`palisade-fixture-*`) and scroll through them, and nothing more; `make wazuh` re-applies
its role on every run and checks it is refused a write, a delete and any index it was not given.

### The smoke test's fixture index

`make smoke-wazuh` writes 1,203 clearly synthetic findings (host `smoke-fixture`, packages
`palisade-smoke-fixture*`, CVE IDs in 2099) into `palisade-fixture-vulnerabilities-<run>`, and
registers an indexer integration in its throwaway tenant that reads only that index. It checks
that the findings open over two pages, one removed is resolved, returned is reopened, and a
dropped index resolves nothing, then removes the index. Your own tenant never sees them: an
integration reads Wazuh's own indices unless it was registered with another index, and that
choice cannot be changed afterwards.

`./scripts/wazuh.sh fixture drop palisade-fixture-vulnerabilities-<run>` removes a fixture index
a crashed run left behind (it refuses any name outside `palisade-fixture-`).

## Palisade's own audit trail

The worker appends every tenant's audit records to `audit.jsonl` in the `palisade-audit-export`
volume, checking each record's hash chain as it goes (ADR-0011). The `palisade-forged` agent ships
that file to Wazuh, and Palisade's rules (ids 100195 to 100299) alert on it, mapped to MITRE
ATT&CK: repeated failed sign-ins from one address, a reused refresh token, a blocked SSRF probe, a
monitoring tool paused or disconnected, account changes, and a broken audit chain. Those alerts
come back on **Detections** like any other, on the host `palisade-forged`, and each tenant sees
only alerts from its own trail.

To see it work: sign in with a wrong password eight or more times within two minutes (spread
over a few accounts so none locks), wait a minute or two, and look for **"repeated failed
sign-ins"** on Detections. In the Wazuh dashboard: **Threat Hunting**, agent `palisade-forged`.

**If Detections shows "Palisade Forged: the audit chain is broken":** a record in that tenant's
audit log no longer matches its hash, so someone changed the database directly. The tenant's
export has stopped at that record, on purpose. Do not restart anything to make it go away:

1. `make verify-audit` names the tenant and the first broken record.
2. Treat it as an incident: who has database access, and what changed (the record's neighbours,
   database logs, your last good backup).
3. When it is understood and the evidence is preserved, restoring the last good backup
   (`docs/runbooks/backup-restore.md`) brings back an intact chain, and the export resumes.

## Add your own machines

Install a Wazuh agent (same version, 4.14.11) on a machine on your network and point it at this
computer's address: agents connect to ports 1514 and 1515, the only ports the lab opens beyond
this machine. Then **Sync assets** again. Wazuh's documentation covers installing agents on
Windows, macOS and Linux.

## Day to day

| Command | What it does |
|---|---|
| `make wazuh-status` | What is running |
| `make wazuh-down` | Stop Wazuh; its data is kept (frees the memory) |
| `make wazuh` | Start it again (fast after the first time) |
| `make wazuh-destroy` | Delete Wazuh's data, certificates and lab passwords |

After `make wazuh-destroy` and a new `make wazuh`, both servers have new certificates and the
`palisade` users new passwords: disconnect the old integrations in Palisade Forged and register
new ones (or set the new passwords and trust the new certificates).

## Known lab limitations

- **The indexer's `admin` password is Wazuh's published default** (`SecretPassword`), used to
  sign in to the dashboard. The indexer is not published at all and the dashboard listens only on
  this machine, so nothing beyond this computer can use it. Changing it means rehashing Wazuh's
  internal users file and re-running its security tool (Wazuh's documentation: "Changing the
  default password of Wazuh users"); the cloud deployment does that from the start.
- **Wazuh's images are pinned by version tag**, not by digest, as Wazuh publishes them.
- **The indexer's `palisade` user is created with the indexer's `admin` account**, which has
  Wazuh's lab default password (above). Inside the indexer container only.

## Troubleshooting

- **"start Palisade Forged first":** run `make dev`; Wazuh joins its network.
- **`make wazuh` keeps printing "still waiting for the Wazuh indexer to accept changes", then
  `curl: (60) ... unable to get local issuer certificate`:** the indexer is serving different
  certificates from the ones on disk. Before the fix in Slice 4, `make wazuh` could not see the
  certificate generator's root-owned files, so every run after the first made new ones while the
  running containers kept the old ones. With the current version, recreate the containers once
  so they load what is on disk (their data is kept), then start again:

  ```bash
  docker compose -p palisade-wazuh down   # no -v: Wazuh's data stays
  make wazuh
  ```

  The indexer then presents the new certificate: on Integrations, check the **Wazuh Indexer**
  row's certificate again and trust the fingerprint `make wazuh` printed. The browser warns about
  the dashboard's certificate once more. `make wazuh` now records that it generated the
  certificates (`lab/wazuh/state/certificates-generated`), never regenerates them under running
  containers, and recreates the containers itself if it ever has to generate new ones.
- **The API does not come up:** `make wazuh-status`, then
  `docker compose -p palisade-wazuh logs wazuh.manager`. Low memory is the usual cause.
- **Check health says "TLS verification failed ... pin it":** the certificate has not been
  trusted yet (step 2 above).
- **"the server's certificate does not match the pinned one":** Wazuh now presents a different
  certificate. Expected after `make wazuh-destroy`; otherwise find out why before trusting the new
  one.
- **"Wazuh refused the stored login":** the password changed on the Wazuh side. Put the current
  one in (from `make wazuh-login`).
- **"the Wazuh indexer has no wazuh-alerts-\* indices yet":** a brand-new lab has not written an
  alert yet. Give it a few minutes; the worker keeps trying.
- **`make wazuh`: "the palisade-forged agent did not become active" (last: `…|disconnected|…`):**
  the agent's container was recreated and lost its enrollment key, and Wazuh will not enroll a
  new agent under the same name for an hour after the old one disconnected. Current versions of
  `make wazuh` remove the stale registration and restart the container themselves; run
  `make wazuh` again.
- **Vulnerabilities stays empty; the last sync says "Wazuh has not written vulnerability data
  yet":** the manager is still downloading or applying its vulnerability feed (a new lab), or the
  agents have not been scanned yet. `docker compose -p palisade-wazuh logs wazuh.manager | grep -i
  vulnerab` shows its progress. One "Error updating feed: [json.exception.out_of_range.401] array
  index ... is out of range" is Wazuh retrying a download; it is harmless if a later line says
  "Feed update process completed".
- **Vulnerabilities stays empty, and the last sync reads "0 vulnerabilities" without "incomplete":**
  Wazuh read completely and holds nothing. To tell whether that is because the agents' packages
  have no known CVE (the usual case), ask the indexer as its admin how many findings it holds and
  how many packages each agent reported. curl asks for the admin's password (the lab default,
  shown by `make wazuh-login`):

  ```bash
  docker exec -it palisade-wazuh-wazuh.indexer-1 curl -sk -u admin \
    "https://localhost:9200/wazuh-states-vulnerabilities-*/_count?pretty"
  docker exec -it palisade-wazuh-wazuh.indexer-1 curl -sk -u admin \
    "https://localhost:9200/wazuh-states-inventory-packages-*/_search?size=0&pretty" \
    -H 'Content-Type: application/json' \
    -d '{"aggs":{"by_agent":{"terms":{"field":"agent.name"}}}}'
  ```

  A count of 0 with about a hundred packages per agent: the packages are current, and there is
  nothing to fix. No packages for an agent: it has not sent its inventory yet (`docker restart
  palisade-wazuh-lab-agent-1` makes it send one). Findings in the count while Palisade's sync reads
  0: run `make wazuh` again to re-apply the role, which checks it.
- **"incomplete read, nothing resolved":** part of the read failed; nothing was marked fixed. The
  next sync tries again. If it persists, the reason after the colon says why.
- **`make wazuh`: "the palisade indexer user was not refused ...", "cannot search the
  vulnerability index" or "cannot search the smoke test's fixture indices":** the indexer role is not what Palisade expects. Run `make wazuh` again
  (it re-applies the role); if it persists, the indexer's security configuration was changed by
  hand.
- **Nothing new on Detections:** `docker compose logs worker` shows each run and why a sync failed.
- **No Palisade alerts (rules 100195 to 100299):** `docker compose -p palisade-wazuh logs palisade-audit-agent`
  should show the agent enrolled in group `palisade` and reading `/var/log/palisade/audit.jsonl`;
  `docker compose logs worker | grep "audit exported"` shows the worker writing it. "the
  palisade-audit-export volume does not exist" from `make wazuh` means `make dev` has not run
  with this version yet.
