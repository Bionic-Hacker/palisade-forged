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
6. Prints what to type into Palisade Forged for both, including each certificate's fingerprint:
   the API's read from inside the Wazuh manager, the indexer's from the file Wazuh's certificate
   generator wrote on your machine.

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
9. **Sync alerts.** The **Detections** page fills with Wazuh's alerts from the last 24 hours, each
   with its severity, MITRE ATT&CK technique and host, linked to the host in Assets.

From then on you do not need the buttons: the **worker** syncs both every five minutes
(`PALISADE_SYNC_INTERVAL_SECONDS` in `.env` changes that).

`make smoke-wazuh` does all of this end to end and checks every step.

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
- **Nothing new on Detections:** `docker compose logs worker` shows each run and why a sync failed.
