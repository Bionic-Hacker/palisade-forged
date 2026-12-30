<div class="part" markdown="1">
<p class="part-num">Part V</p>
# Runbook {#part-4}
<p class="part-lede">Procedures to build, verify, operate and repair the lab. Each uses the same layout: When, Before you start, Steps, Expected result, If it fails.</p>
</div>

# R1 · Build the lab from nothing {#r-1}

<div class="proc" markdown="1">

**When:** a new machine, or a fresh clone.

**Before you start:** Linux or WSL with Docker and Docker Compose 2.24.4 or later (the Wazuh lab needs it), `make`, `openssl`, `git`, and Python 3.10 or later (the smoke tests use only its standard library). Ports 8080 and 8000 free on `127.0.0.1`, or see step 3.

</div>

**Steps**

1. Clone the repository and enter it.

    ```bash
    git clone https://github.com/Bionic-Hacker/palisade-forged.git
    cd palisade-forged
    ```

2. Build and start the stack. The first run creates `.env` with a different random secret for every placeholder (mode 600, ignored by git), then builds and starts the containers.

    ```bash
    make dev
    ```

    *Expected output (last line):*

    ```
    Palisade Forged:  http://localhost:8080   API health: http://localhost:8000/api/v1/health
    ```

3. **Only if** another stack already uses 8080 or 8000 (SentinelEdge uses both): set `PALISADE_WEB_PORT` and `PALISADE_API_PORT` in `.env`, keep the first `PALISADE_PUBLIC_ORIGINS` entry in step with the web port, then recreate the stack.

    ```bash
    docker compose down && make dev
    ```

4. Put `PALISADE_MFA_ENCRYPTION_KEY` from `.env` into a password manager now. `PALISADE_BACKUP_PASSPHRASE` joins it after the first backup (R6).

<div class="warn" markdown="1">

**Data warning.** `make clean` and `docker compose down -v` delete the database volume: every account, the audit chains and the integration registry. Use `make down` to stop the stack and keep the data. Take a backup (R6) before anything that recreates volumes.

</div>

**Expected result:** five containers: `web` and `api` running, `db` healthy, `worker` running, `migrate` exited after applying migrations.

**If it fails:** the start-up diagnosis prints the reason. `docker compose down && make dev` recreates any half-configured container. "A `.env` from an older slice" means a new slice needs a secret your `.env` lacks: `make env-check` names it.

# R2 · Create accounts and sign in {#r-2}

<div class="proc" markdown="1">

**When:** after R1 on a new database; whenever a second administrator or a new tenant is needed.

**Before you start:** an authenticator app (any TOTP app). There are no default credentials: every account starts from the CLI or from an administrator.

</div>

**Steps**

1. Create the first administrator in the `lab` tenant.

    ```bash
    make create-admin EMAIL=<you@example.com>
    ```

    The command prints `One-time password: <value>`. It works once.

2. Open <http://localhost:8080>, sign in with the email and the one-time password, choose your own password, scan the QR code into your authenticator and enter its code, then store the recovery codes shown (they are shown once).

3. Create a **second administrator** the same way (step 1, another address). Four-eyes approvals need two people; through the API, granting administrator access itself needs a second approver, so the CLI is the audited break-glass path.

4. Create **Security Engineers** (they register tools) from **Administration** in the interface. Each receives a temporary password and goes through step 2.

5. Optional: another tenant, then its administrator.

    ```bash
    make create-tenant SLUG=acme NAME="Acme Corp"
    make create-admin EMAIL=admin@acme.example TENANT=acme
    ```

**Expected result:** you reach the overview page; the sidebar shows only the modules your role may use.

**If it fails:** a temporary password expires after 72 hours; an administrator reissues it. Five wrong passwords lock an account for 15 minutes.

# R3 · Verify a build {#r-3}

<div class="proc" markdown="1">

**When:** after every `make dev` that follows a code change, and before reporting a slice as working.

</div>

**Steps**

1. Platform and identity checks end to end, in throwaway tenants of their own.

    ```bash
    make smoke
    ```

    *Expected output (last line):* `All identity and tenancy checks passed`

2. Container, network and HTTP hardening.

    ```bash
    make verify-hardening
    ```

    Every line must read `PASS`: non-root users, read-only filesystems, no capabilities, `no-new-privileges`, the database unpublished and on an internal network, only the API on the tools network, the worker without a port or JWT key, the audit export owned by the worker alone, localhost-only bindings, and the security headers.

3. Every tenant's audit chain.

    ```bash
    make verify-audit
    ```

    *Expected output:* one line per tenant, each `intact`, with its record count and head hash.

**If it fails:** the failing line names the check. A broken audit chain is an incident: go to R5.

# R4 · Run and connect the Wazuh lab {#r-4}

<div class="proc" markdown="1">

**When:** to give Palisade a real SIEM: agents into Assets, alerts into Detections, and Palisade's own audit trail watched by Wazuh.

**Before you start:** the stack running (R1) and a Security Engineer account (R2). About 4 GB of free memory. On Linux and WSL, `vm.max_map_count` of at least 262144 (the script checks and says so if it is lower):

```bash
sudo sysctl -w vm.max_map_count=262144
```

</div>

**Steps**

1. Start Wazuh. The first run takes about 3 to 5 minutes.

    ```bash
    make wazuh
    ```

    It fetches Wazuh's own deployment at v4.14.11 (refused unless the tag points to the expected commit), generates lab secrets in `lab/wazuh/state/`, generates Wazuh's internal certificates once, starts the manager, indexer, dashboard and the `lab-linux-01` agent, creates the two read-only `palisade` users, installs Palisade's rules and tests them (`rule 100201 matches its sample event`, and so on), starts the `palisade-forged` audit agent and waits for its configuration, then prints what to enter in Palisade, including both certificate fingerprints. `make wazuh-login` prints that again at any time.

2. In Palisade, as the engineer: **Integrations → Register a tool**: Wazuh, mode Live, `https://wazuh.manager:55000`, username `palisade` and the printed password.

3. **Certificate → Read the server's certificate.** Compare the SHA-256 with the one `make wazuh` printed. **Trust it only if every pair matches**, then **Trust this certificate**.

4. **Check health**, then **Sync assets.** *Expected:* "signed in as palisade: Wazuh 4.14.11 on wazuh.manager, N of N agents active"; the agents appear on **Assets**, labelled `LIVE`.

5. Repeat steps 2 to 4 for the indexer: connector **Wazuh indexer**, `https://wazuh.indexer:9200`, the indexer password, the indexer fingerprint, then **Sync alerts and vulnerabilities**. *Expected:* Detections fills with the last 24 hours of alerts, each with severity, ATT&CK technique and host, and Vulnerabilities fills with the CVEs in the agents' packages once Wazuh has downloaded its vulnerability feed (on a new lab, the sync first reports "Wazuh has not written vulnerability data yet").

6. Prove the whole chain end to end (about 8 minutes):

    ```bash
    make smoke-wazuh
    ```

    *Expected output (last line):* `All Wazuh connector checks passed`

From then on the worker syncs both integrations every five minutes (`PALISADE_SYNC_INTERVAL_SECONDS` in `.env`).

| Command | What it does |
|---|---|
| `make wazuh-status` | Show the Wazuh containers |
| `make wazuh-down` | Stop Wazuh; its data is kept |
| `make wazuh` | Start it again (fast after the first time) |
| `make wazuh-destroy` | Delete Wazuh's data, certificates and lab passwords |
{: .caption="Table R4.1 · Day-to-day Wazuh commands"}

**If it fails:** see the Wazuh rows of R9. After `make wazuh-destroy` and a new `make wazuh`, both servers have new certificates and new `palisade` passwords: re-trust the certificates and replace the logins (or register new integrations).

# R5 · Palisade's audit trail in Wazuh {#r-5}

<div class="proc" markdown="1">

**When:** to confirm the trail works; and immediately if Detections shows *"Palisade Forged: the audit chain is broken"*.

</div>

**Confirm it works**

1. Sign in with a wrong password eight or more times within two minutes, spread over two or three accounts so none locks.
2. Wait a minute or two (the worker exports every 30 seconds; the next alert sync brings it in).
3. On **Detections**, look for *"Palisade Forged: repeated failed sign-ins from &lt;address&gt; (brute force)"* on host `palisade-forged`, labelled `LIVE`. In the Wazuh dashboard: **Threat Hunting**, agent `palisade-forged`.

**If the audit chain is broken**

<div class="warn" markdown="1">

A record in that tenant's audit log no longer matches its hash: someone changed the database directly. The tenant's export has stopped at that record **on purpose**. Do not restart anything to make the alert go away.

</div>

1. Find the tenant and the first broken record.

    ```bash
    make verify-audit
    ```

2. Treat it as an incident: establish who has database access and what changed (the record's neighbours, database logs, the last good backup). Preserve the evidence before changing anything.
3. When it is understood and the evidence preserved, restore the last good backup (R6). The restore verifies every chain, and the export resumes from the restored position (records after it are sent to Wazuh again; nothing is lost).

**If no Palisade alerts arrive:** see R9.

# R6 · Back up and restore {#r-6}

<div class="proc" markdown="1">

**When:** back up daily (or before any risky change); restore after data loss or a confirmed tampering incident.

**Before you start:** a restore needs two secrets, both kept in a password manager **apart from the backups**: `PALISADE_BACKUP_PASSPHRASE` (created by the first backup) and the `PALISADE_MFA_ENCRYPTION_KEY` in use when the backup was made.

</div>

**Take a backup**

```bash
make backup
```

*Expected output:*

```
Backup written: backups/palisade-<time>.dump.gpg (<size>, <n> archive entries, verified readable)
```

Copy the file off the machine. It is encrypted, so it is safe in storage you do not fully trust. The newest 14 are kept (`BACKUP_KEEP=30 make backup` keeps more; `BACKUP_DIR=/mnt/usb make backup` writes elsewhere). To schedule it daily at 02:15, add with `crontab -e`:

```
15 2 * * * cd /path/to/palisade-forged && ./scripts/backup.sh >> backups/backup.log 2>&1
```

**Restore**

<div class="warn" markdown="1">

A restore **replaces the whole database**. Anything written after the backup was taken is gone.

</div>

```bash
make restore FILE=backups/palisade-<time>.dump.gpg
```

Type `restore` when asked. The script decrypts the file (a wrong passphrase or a single changed byte stops it with nothing changed), stops the API, worker and web proxy, rebuilds the schema in one transaction (any failure rolls back), starts them again and verifies every tenant's audit chain. *Expected output:* `Restore complete: every tenant's audit chain verifies.` Then run `make smoke`.

- **On a new machine:** clone, put back `.env` (or `make env`, then restore the two secrets), `make dev`, then restore.
- **A backup from before a key rotation:** put its key in `PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY`, `make dev`, restore, then `make rotate-keys` (R7).
- **A backup from an older version:** after the restore, `make migrate`.

**Test the restore monthly**, and after any change to the database or these scripts:

```bash
make backup && RESTORE_CONFIRM=yes make restore FILE="$(ls -1 backups/*.dump.gpg | tail -n 1)" && make smoke
```

**If it fails:** `Could not decrypt`: wrong passphrase or altered file. `The restore failed and was rolled back`: nothing changed; the line above is PostgreSQL's reason. A chain that does not verify after restore: restore an earlier backup and treat it as an incident.

# R7 · Rotate the encryption key {#r-7}

<div class="proc" markdown="1">

**When:** yearly, when someone who could read the key leaves, or at once if it may have leaked. No downtime; nobody is signed out.

</div>

**Steps**

1. Back up (R6). That backup can only be read with the **old** key.
2. Make a new key: `make new-key`.
3. In `.env`, move the current value to the previous slot and put the new key in the current slot:

    ```
    PALISADE_MFA_ENCRYPTION_KEY=<the new key>
    PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY=<the old key>
    ```

4. Restart with both keys: `make dev`.
5. Re-encrypt everything under the new key: `make rotate-keys`. It prints per-tenant counts and audits `security.keys_rotated`. Safe to run again.
6. Confirm nothing is left under the old key:

    ```bash
    make rotate-keys CHECK=1
    ```

    *Expected output:* `Nothing is under the previous key: it can be removed.` (exit code 0)

7. Delete the `PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY` line and `make dev` again.
8. Verify: sign in with MFA, run an integration health check, `make verify-audit`.

**If it fails:** exit code 2 with `UNREADABLE` secrets means neither key reads them: put the right old key back in the previous slot and run again. **Never remove the previous key while anything is unreadable.** Credential fingerprints change after a rotation; that is expected (they are keyed).

# R8 · Make a change: the gate {#r-8}

<div class="proc" markdown="1">

**When:** for every change to code, configuration or scripts. The rule: **tested on localhost before it is pushed to GitHub.**

</div>

1. Work on a branch named for the slice, never on `main`.
2. Run everything CI runs, locally:

    ```bash
    make check
    ```

    (lint, strict types, tests against a real PostgreSQL with the 90% coverage gate, Bandit, pip-audit, npm audit, Gitleaks)

3. Run the stack and its checks: `make dev && make smoke && make verify-hardening`, plus `make smoke-wazuh` if the change touches integrations or the Wazuh lab.
4. Push the branch and open the pull request **as a draft**, so CI runs while the owner tests.
5. The owner runs steps 2 and 3 on their machine and confirms. Anything found becomes a fix on the same branch, a test or check where possible, and a line in the slice's ADR.
6. When CI is green on the final commit: **squash-merge**. The owner tags releases.
7. Update the book: the slice's chapter in Part II or III, and any runbook procedure it changed.

# R9 · Troubleshooting {#r-9}

| Symptom | Cause | Fix |
|---|---|---|
| `make dev` stops partway | A container started half-configured | Read the diagnosis; `docker compose down && make dev` |
| "a `.env` from an older slice" | The new slice needs a secret `.env` lacks | `make env-check` names it; add it (or `make env` for a new lab) |
| Port already in use | Another stack on 8080/8000 | R1 step 3 |
| Sign-in refused after correct password | Account locked (5 failures, 15 minutes) or rate limited (429, `Retry-After`) | Wait; an administrator can reset the password |
| Integration: "TLS verification failed ... pin it" | The certificate has not been trusted | R4 step 3 |
| Integration: "the server's certificate does not match the pinned one" | The tool presents a new certificate | Expected after `make wazuh-destroy` or certificate regeneration; otherwise investigate before re-trusting |
| Integration: "Wazuh refused the stored login" | The password changed on the Wazuh side | **Replace login** with the value from `make wazuh-login` |
| Indexer: "has no wazuh-alerts-\* indices yet" | A new lab has not written an alert | Wait a few minutes; the worker keeps trying |
| Nothing new on Detections | A sync is failing | `docker compose logs worker` shows each run and its reason |
| Vulnerabilities empty; sync says "Wazuh has not written vulnerability data yet" | A new lab: the manager is still downloading its vulnerability feed or scanning agents | Wait; `docker compose -p palisade-wazuh logs wazuh.manager \| grep -i vulnerab` shows progress |
| Sync says "incomplete read, nothing resolved" | Part of the vulnerability read failed | Nothing was marked fixed; the next sync tries again; the text after the colon says why |
| Vulnerabilities empty; sync says "0 vulnerabilities", complete | Wazuh scanned the agents and holds nothing: the official agent images carry current packages | Nothing to fix. The runbook's troubleshooting compares the admin's count, Palisade's count and each agent's package inventory to confirm |
| A `palisade-fixture-vulnerabilities-*` index left after a crashed smoke run | The run stopped before removing it | `./scripts/wazuh.sh fixture drop <index>` |
| Every deadline is 3 days | No host's exposure is set and the feeds have not been read | R10: set exposure on Assets; `make refresh-intel` |
| "KEV: failed (… answered 403 …)" | Neither cisa.gov nor CISA's GitHub mirror could be read | Check outbound HTTPS from the worker; the last good catalogue stays in use |
| "KEV: failed (refused: N entries …)" | The catalogue that arrived was over 10% smaller than the last good one | Usually a truncated download: `make refresh-intel FORCE=1` later |
| "(assumed: not scored by CISA)" on a finding | Vulnrichment has no SSVC for that CVE yet | Nothing; asked again weekly, and the riskier answer applies meanwhile |
| `make wazuh`: "start Palisade Forged first" | The stack is not running | `make dev` first |
| `make wazuh`: "the palisade-audit-export volume does not exist" | `make dev` has not run with Slice 4 or later | `make dev`, then `make wazuh` |
| Wazuh API never comes up | Usually low memory | `make wazuh-status`; `docker compose -p palisade-wazuh logs wazuh.manager` |
| No Palisade alerts (rules 100195–100299) | Agent not reading the export, or worker not writing it | `docker compose -p palisade-wazuh logs palisade-audit-agent` (enrolled in group `palisade`, reading `/var/log/palisade/audit.jsonl`); `docker compose logs worker` (look for `audit exported`) |
| `make wazuh`: "the palisade-forged agent did not become active" (last: `…disconnected…`) | Its container was recreated and lost its key; Wazuh will not re-enroll the same name for an hour | Current `make wazuh` removes the stale registration and restarts the agent; run `make wazuh` again |
| `make wazuh` repeats "still waiting for the Wazuh indexer to accept changes", then `curl: (60) ... unable to get local issuer certificate` | Certificates regenerated while Wazuh kept running on the old ones (Chapter 14) | One-time recovery below |
{: .caption="Table R9.1 · Symptoms, causes and fixes"}

**One-time recovery: certificates regenerated under running containers.** With the Slice 4 version of the scripts checked out:

```bash
docker compose -p palisade-wazuh down   # removes the Wazuh containers; no -v, so Wazuh's data stays
make wazuh
```

Then, on **Integrations**, re-check the **Wazuh Indexer** certificate and trust the fingerprint `make wazuh` printed; the browser will warn about the dashboard's certificate once more.

<div class="callout" markdown="1">

**Confirmed in CI**, which recreates the Wazuh containers and runs `make wazuh` a second time on every change.

</div>

# R10 · Remediation deadlines {#r-10}

Every open finding has a CISA BOD 26-04 deadline (Chapter 16). This procedure makes those deadlines reflect the real estate.

1. Read the public feeds now (the worker also reads them daily):

    ```bash
    make refresh-intel FORCE=1
    ```

    *Expected output:* one line such as `KEV: catalog 2026.11.27, 1808 entries; Vulnrichment: asked about 4 CVEs; CISA has scored 4 of them; EPSS: scores for 4 of 4 CVEs; 3 deadlines changed`. Exit status 1 means a feed failed; the others still ran.

2. On **Assets**, set **Internet exposure** for each host: *Internet-facing* if anything on the internet can reach it (a public address, a port forward, a load balancer), otherwise *Internal only*. Until set, a host counts as exposed. *Expected:* the row shows who set it; marking a host internal raises rule 100214 in Wazuh, which comes back on Detections.

3. On **Vulnerabilities**, choose **Deadline → Overdue**, then **Within 3 days**. Work the list top down. For anything marked **3 days + forensic triage**, patch it **and** check the host for compromise: its Detections, its logins and its Wazuh alerts since the CVE entered KEV.

4. When a deadline looks wrong, open the finding: **Why** names each fact and any assumption. Fix the input (the host's exposure), or wait for CISA to score the CVE. Never edit a deadline: none can be typed in.

Palisade reaches only `www.cisa.gov`, `raw.githubusercontent.com` and `api.first.org` for this, over HTTPS with full certificate checks; an egress allow-list names exactly those three.

# R11 · Risk exceptions {#r-11}

When a deadline genuinely cannot be met (Chapter 17). Two people are involved: an engineer or analyst asks, a Vulnerability Manager decides.

1. **Ask** (engineer): **Vulnerabilities → By host**, open the finding, fill in **Why, and what protects it meanwhile** and **Days** (at most 90, or 14 for a CVE in KEV), then **Ask to accept the risk**. *Expected:* "Sent for approval." The form is absent for a finding needing forensic triage: that one is patched, never excepted.

2. **Decide** (Vulnerability Manager): **Approvals** shows *Finding: CVE on host* with the length and reason. Approve only a real reason, with controls in place, for the shortest length that works. *Expected:* the finding reads **Risk accepted until …**, **Exceptions** lists it **In force**, and within a couple of minutes **Detections** shows rule 100215 naming the CVE.

3. **Watch**: **Exceptions** shows those ending within 7 days. Nothing renews: to carry the risk longer, ask again. To end one early: **Revoke**, with a reason; the deadline applies again at once.

| Message | Meaning | Do |
|---|---|---|
| "At most 14 days for a CVE in CISA KEV" | The CVE is known exploited | Ask for 14 or fewer and fix inside that |
| "This finding needs forensic triage" | Exploited, total control | Patch and check the host; no exception exists |
| "Approved, but it could not be carried out" | The finding changed after the request | Nothing was granted; ask again if still needed |
| "A request for this is already waiting" | One request per finding | Withdraw it on Approvals to change it |
{: .caption="Table R11.1 · Risk exception messages"}


# R12 · The manager report {#r-12}

Monthly, and whenever someone asks how the programme is doing (Chapter 18).

1. **Read**: **Overview → Manager Report**, choose the **Period** (this month so far, last month, last 90 days; UTC days). *Expected:* tiles for On time, Deadlines met, Missed, Risk accepted and Still ahead; **By deadline** by tier; **Now** with the backlog; **Hosts** for roles that may read assets.

2. **Export** (Vulnerability Manager or Auditor): **Export the evidence (CSV)**. *Expected:* `vulnerability-report-<from>-to-<to>.csv`, one row per finding whose deadline fell in the period, and a `report.exported` audit record.

3. **Monthly routine**: on the first working day, choose **Last month** and export. Explain every Missed row, review every Risk accepted row against its exception, and report the on-time rate with the excepted count and overdue-in-KEV beside it.

| What you see | Meaning | Do |
|---|---|---|
| On time shows a dash | No deadline in the period has been met or missed yet | Nothing; check Still ahead |
| No Hosts section | Your role does not hold `assets:read` | Expected for Executive |
| No export button | Your role does not hold `reports:export` | Ask a Vulnerability Manager or Auditor |
| "A report covers at most 366 days." | The period is too long | Shorten it |
| All zeros | No LIVE or IMPORTED finding had a deadline in the period | Check Vulnerabilities and `make refresh-intel` (R10) |
{: .caption="Table R12.1 · Reading the manager report"}

# R13 · Upgrading the database to PostgreSQL 18 {#r-13}

Once, after pulling the PostgreSQL 18 change (Chapter 19, `docs/runbooks/database-upgrade.md`).

1. **Upgrade**: `make upgrade-db`, then type `upgrade`. *Expected:* four steps ending `all N tables hold every row they held before` and `Upgrade complete`. Then sign in, and run `make smoke` and `make smoke-wazuh`.

2. **Remove the old volume** once you are satisfied (for example, after a day of normal use): `docker volume rm palisade_db-data`. Until then it is the way back. Keep the `backups/palisade-pg17-*.dump.gpg` file until the volume is gone.

3. **Go back** if needed: `docker compose down`, `docker volume rm palisade_db-data-18`, `git checkout 2d08b31`, `make dev`. The PostgreSQL 17 data is exactly as it was.

| What you see | Meaning | Do |
|---|---|---|
| `make dev` says the database is still on PostgreSQL 17 | The upgrade has not run | `make upgrade-db` |
| `the backup did not read back` | The dump or its encryption failed | Nothing changed; check disk space, run again |
| `the restore did not complete` or `data is missing` | PostgreSQL 18 did not take the data whole | Go back (step 3), then report it |
| `the PostgreSQL 18 volume already exists` | It finished before, or an earlier attempt stopped part way | Follow the message |
{: .caption="Table R13.1 · Upgrading the database"}

# R14 · Run and connect the Greenbone lab {#r-14}

To scan the lab's hosts from the network (Chapter 20, `docs/runbooks/greenbone-lab.md`).

**Before you start:** `make dev` is running; about 4 GB of memory free (8 GB recommended, about 8 GB with the Wazuh lab too); about 50 GB of disk free on a first start (13 GB of images; the feed and its database take the rest).

1. **Start it**: `make greenbone`. *Expected:* `the palisade user is an Observer`, then the login and the certificate fingerprint to enter in Palisade Forged. If memory is short it stops and says so; `make wazuh-down` frees the Wazuh lab's share.

2. **Connect**: Integrations > Register a tool > Greenbone OpenVAS, Live, `https://greenbone-gmp:9390`, user `palisade` and the printed password. Read the certificate, pin it only if the SHA-256 matches, then Check health. *Expected:* `signed in as palisade: GMP 22.7, N scan tasks visible`.

3. **Wait for the feed**: `make greenbone-wait`. A first start loads Greenbone's feed for 30 minutes to several hours, depending on the disk; `make greenbone-status` shows `Feed: loaded` when it is done. The smoke test and the scan need it.

4. **Scan**: `make greenbone-scan`. A first start waits for the feed (30 minutes to several hours, depending on the disk), then scans the tools network (20 to 60 minutes). `make greenbone-status` shows progress. When it is Done, **Sync scan results**.

5. **Prove the lifecycle**: `make smoke-greenbone`. *Expected:* `All Greenbone connector checks passed`.

6. **Stop**: `make greenbone-down` (data and feed kept). `make greenbone-destroy` deletes everything, including the certificate: remove the integration in Palisade first.

| What you see | Meaning | Do |
|---|---|---|
| `Greenbone needs about 4000 MB` | Not enough free memory | `make wazuh-down`, or close other programs |
| `Greenbone is still loading its feed` | First start | Wait; it reports every 5 minutes |
| Health: `TLS verification failed: ... pin it` | Not pinned yet | Read the certificate and pin it |
| Health: `Greenbone refused the login` | Wrong password | `make greenbone-login`; update the credential |
| Sync: `incomplete read, nothing resolved` | A scan is still running, or a report was cut short | Sync again when the scan is Done |
| `N without a CVE` | Results that name no CVE, imported with ADR-0020 deadlines | Expected; set each host's exposure on Assets |
| Results that should have CVEs show as **No CVE** | gvmd's cache of tests predates the feed load, so it sends them without CVE references | `make greenbone-wait` (it restarts gvmd once); the next sync opens the CVE findings, and the No CVE ones resolve |
{: .caption="Table R14.1 · The Greenbone lab"}

# R15 · Docker's data without copy-on-write (btrfs machines) {#r-15}

Once, on a lab machine whose root filesystem is btrfs (`docs/runbooks/docker-on-btrfs.md`). btrfs copies data on every rewrite; a database rewrites the same pages constantly, so Greenbone's first feed load wrote over 100 GB and took more than seven hours (Chapter 20), and Docker's data sat inside every system snapshot. A subvolume of its own, with copy-on-write off, fixes both. The trade-off: no btrfs checksums or compression for Docker's data, and system snapshots no longer include it; `make backup` covers Palisade's database.

1. **Look first** (read-only): `findmnt -no FSTYPE -T /var/lib/docker` must say `btrfs`; `docker info` shows whether images live under `/var/lib/containerd` too.
2. **Back up**: `make backup`.
3. **Stop**: `make greenbone-destroy`, `make wazuh-down`, `docker compose down` (never `-v`), then `sudo systemctl stop docker.socket docker.service`.
   Then delete Docker's `br-` network bridges: the new Docker reuses their addresses, and a stale bridge keeps the route (the stack runs, but nothing reaches it).

4. **New subvolume**: move `/var/lib/docker` aside to `/var/lib/docker.old`, `btrfs subvolume create /var/lib/docker`, `chattr +C` on it. *Expected:* `lsattr -d` shows `C`.
5. **Copy the volumes**: `cp -a --reflink=never`, volume by volume, Greenbone's left out. *Expected:* no `FAILED`, equal counts. Images are rebuilt, not copied.
6. **Start and rebuild**: start Docker; `make dev`, `make smoke`, `make wazuh`, `make smoke-wazuh`, `make greenbone`, `make greenbone-wait`; re-pin Greenbone's new certificate in Palisade; `make smoke-greenbone`.
7. **After a day**: delete `/var/lib/docker.old`. Until then it is the way back: swap the two folders with Docker stopped. If `df` barely moves, system snapshots hold the old data: delete the snapshots taken before the move or while the old folder existed, then take a fresh one (on the owner's machine, 48 GB came back this way).

On the owner's machine the move went through with every smoke test passing on the new subvolume (Palisade, Wazuh and Greenbone), after three surprises now in the runbook: bridges left by the old Docker held the routes for the reused subnets, `df` could not read the root-only subvolume as an ordinary user, and the space freed by deleting the old folder stayed held by system snapshots until they were deleted.

# R16 · The labs' data on another disk (an external SSD) {#r-16}

When the labs outgrow the internal disk, or the machine has to travel (`docs/runbooks/lab-storage.md`, ADR-0018). The labs (Wazuh, Greenbone, later ones) keep their data in folders on another disk; Palisade Forged, Docker and the images stay on the internal one, so Palisade runs with that disk unplugged and only the labs refuse to start without it.

1. **Move the data once**: `make labs-storage DIR=/mnt/evo/palisade-labs`. It stops the labs, copies each volume with owners and modes, compares entries and sizes, and only then removes the old volume. *Expected:* `N volume(s) moved and checked`. Then `make wazuh`, `make greenbone` and their smoke tests, as usual.
2. **Before unplugging**: `make ssd-check` names everything using the disk (lab containers, running virtual machines, your own programs); `make ssd-eject` stops the labs, unmounts it and powers it off. *Expected:* `Safe to unplug`.
3. **After plugging it back in**: `make ssd-mount`, then start the labs.
4. **Back to the internal disk**: `make labs-storage-internal`, the same copy and check the other way.

The guard is the point: with the setting on, a lab starts only when its folder is on a mounted disk other than the one holding `/`. Otherwise Docker would quietly create empty folders on the internal disk, and a lab would start from nothing and fill it.

Tested before the owner's run with a stand-in Docker that kept volumes as real folders and ran the copies through real bind mounts. The data came back identical in both directions (paths, owners, modes, symlinks and SHA-256 of every file); the guard refused a folder recreated on the internal disk; and without the setting both labs build exactly the Docker command they built before. The tests found three places where a failed lookup ended a script silently under its strict error settings, the same mistake as the `df` lookup in R15; every lookup in the new script now reports instead of failing.

The owner's week with the SSD taught the rest. It dropped three times: once when the laptop slept, once when the screen timeout triggered USB power saving, and once when the adapter's fast mode (UAS) hung and the kernel reset it, each time while mounted. A disk that drops while mounted stays in the mount table with every read failing, so Greenbone's containers restarted in a loop against it, a lab start failed with `Input/output error`, and VirtualBox lost track of the VM stored on it. The filesystem check afterwards found only what an unclean drop leaves (a journal to replay, a few orphaned files, wrong free-block counts), and nothing was lost.

Three changes came of it. First, the scripts recognise a dropped disk, from the `shutdown` mark Linux puts on an ext4 filesystem it can no longer reach, or from reads that fail: the labs refuse to start against it, and status, check and mount say so and print the recovery steps. Eject clears the dead mount for you. Second, `make ssd-stable-mode` puts the disk's USB adapter in its stable mode. It finds the adapter from `/etc/fstab` itself rather than from an ID typed by hand, does nothing if the adapter is already stable, and refuses while the disk is mounted. That refusal came from experience: following a manual version of the step while the disk was mounted dropped it, the same as pulling the cable. Third, the runbook records the three causes and their fixes: no sleep on AC power, a udev rule and a TLP setting that keep the adapter awake, and the stable mode made permanent in the boot image.

The drop handling was tested on a real ext4 filesystem put into that same `shutdown` state through the kernel's own request. Every command reported the drop. Eject cleared the mount, and after `fsck` and a remount the data was byte-identical and the labs could start again. The original move tests were run again too, with the same identical round trip. Status also had a display bug: `du` cannot read every folder a lab's containers create as root, so it printed a size, failed, and the fallback added a stray `?` on its own line. It now says `at least` before a size it could not fully count.

# R17 · The POA&M in OSCAL, and demo data to try it {#r-17}

When a GRC tool, an assessor or a customer asks for the plan of action and milestones in a machine-readable form (Chapter 22, ADR-0021).

1. **Download** (Vulnerability Manager or Auditor): **Overview → Manager Report**, the **Plan of Action and Milestones (OSCAL)** section. Choose how long closed findings stay in (left out, 30 days, 90 days, a year), and tick **Include simulated data** only for a demo. *Expected:* `poam-<date>.json`, a `report.exported` audit record naming `poam`, and in the file one POA&M item per finding.

2. **Try it without a lab**: `make dev`, then `make demo-poam`. It creates a throwaway tenant, `demo-poam-<run>`, fills it from the SIMULATED Wazuh, Wazuh indexer and Greenbone, marks web01 exposed, asks for two risk exceptions and approves one, then downloads the POA&M with simulated data, checks it against NIST's schema and saves it to `lab/demo/`. *Expected:* every line `PASS`, ending with four sign-ins for the demo tenant (a second engineer approves the demo scan scope). To browse it, add the printed TOTP secret to an authenticator app by hand. Run it inside the backend's virtual environment (`source backend/.venv/bin/activate.fish`) so the schema check runs; without it, the check is skipped and says so.

3. **Check a file by hand**: from the backend's virtual environment, `python -c "import json,sys; sys.path.insert(0,'backend'); from tests.oscal import errors; print(errors(json.load(open('lab/demo/<file>.json'))) or 'valid')"`.

| What you see | Meaning | Do |
|---|---|---|
| "No findings are in scope, and an OSCAL POA&M needs at least one item." | Nothing open or recently closed from live tools | Expected on a new tenant. For a demo, tick Include simulated data |
| Title ends "(includes SIMULATED data)" | Simulated findings were asked for | Never send that file as real evidence |
| No POA&M section | Your role does not hold `reports:export` | Ask a Vulnerability Manager or Auditor |
| `NOTE NIST schema check skipped` or `NOTE FedRAMP schema check skipped` | `make demo-poam` ran outside the backend's virtual environment | Activate it (`make install` first, if needed) and run it again |
| A closed item missing | Its finding resolved before the window you chose | Choose a longer window |
{: .caption="Table R17.1 · The POA&M export"}

# R18 · FedRAMP evaluation and reports {#r-18}

When findings need FedRAMP's evaluation, or a FedRAMP vulnerability report is due (Chapter 23, ADR-0022).

1. **Configure once** (Vulnerability Manager): **Manager Report → FedRAMP vulnerability reports → Change FedRAMP settings**. Choose the certification class (B, C or D) and paste the Certification Package Overview link (https). *Expected:* the class and link shown, and a `fedramp.settings_changed` audit record.

2. **Evaluate** (Security Engineer or Vulnerability Manager): **Vulnerabilities → By host**, open a finding, **FedRAMP evaluation → Evaluate**. Check the suggested answers against what you know, choose the PAIN rating, and save. To lower a rating later, evaluate again: earlier evaluations stay. For a false positive, tick it and say why. *Expected:* the current evaluation and the earlier ones in the panel; the "Awaiting evaluation" count on Manager Report goes down. Class C asks for evaluation within 5 days of detection.

3. **Report** (monthly at least; Vulnerability Manager or Auditor): **Download the Vulnerability Detail Report (JSON)** and **Download the Accepted Vulnerability Info (JSON)**. *Expected:* `fedramp-vdt-<date>.json` and `fedramp-avi-<date>.json`, each starting where the previous one ended, and `report.exported` audit records naming `fedramp-vdt` and `fedramp-avi`.

4. **Demo without a lab**: `make demo-poam` (R17) also evaluates four simulated findings and saves both FedRAMP reports to `lab/demo/`, every entry marked SIMULATED.

| What you see | Meaning | Do |
|---|---|---|
| Download buttons greyed out | No package link is set | Step 1 |
| "Set the Certification Package Overview link first" (409) | The same, from the API | Step 1 |
| An entry says "Not yet evaluated" | Nobody has evaluated that finding | Step 2 |
| `overdueStatus` true with an explanation | The rating was not lowered within the class's timeframe, or the planned reduction is later than it | Mitigate, then evaluate again with the lower rating |
| A finding in Accepted Vulnerability Info without an exception | It was not fully mitigated or remediated within 192 days of its first evaluation | Expected (VER-TFR-MAV); fix it, or record full mitigation |
| Entries starting `PF-SIM-` | Simulated data was included for a demo | Never send that file as real evidence |
| "Evaluate" missing | Your role does not hold `vulnerabilities:triage`, or the finding is resolved | Ask an engineer |
{: .caption="Table R18.1 · FedRAMP evaluation and reports"}


# R19 · Scans under approval {#r-19}

When Palisade should scan with Greenbone on its own, inside agreed networks and hours (Chapter 24, ADR-0023).

1. **Give the worker its scan account, once** (an owner, on the host): `make greenbone` (creates `palisade-scanner`; on a lab set up before this slice, run it again), then `make scan-key`, restart the worker (`docker compose up -d worker`), then `make scan-login INTEGRATION="<the Greenbone integration's name>"`. *Expected:* `the palisade-scanner user can start and stop its own scans, nothing else`, then `Scan login for … set (hmac:…)`, and an `integration.scan_login_set` audit record. The login never passes through the web interface.

2. **Propose a scope** (Security Engineer): **Scans → Propose a scope**. Name it, list the networks (one per line) and anything to leave out, choose the days and hours (an end before the start runs overnight) and the time zone, optionally a regular scan every N days, and say why. *Expected:* "waiting on Approvals"; nothing is scanned yet.

3. **Approve it** (a second Security Engineer): **Approvals**, read the networks, exclusions and hours, **Approve and run**. *Expected:* the scope on Scans as Active, with who proposed and who approved it, and a `scan.scope_activated` audit record.

4. **Scan** (Security Engineer or Vulnerability Manager): **Scans → Scan** on the scope, optionally naming only some addresses. *Expected:* the scan Waiting, then Running with its progress once the worker's next pass falls inside the scope's hours, then Done; the Greenbone integration's next sync reads what it found into Vulnerabilities.

5. **Stop** (anyone who can scan): **Stop** on a running scan, or **Retire** the scope (engineers; immediate, no second person). *Expected:* Stopped on the worker's next pass, in Greenbone too.

| What you see | Meaning | Do |
|---|---|---|
| "waiting: this worker holds no scan key" | `PALISADE_SCAN_CREDENTIAL_KEY` is not set in the worker | Step 1: `make scan-key`, restart the worker |
| "waiting: no scan login is set" | The login was not stored for this integration | Step 1: `make scan-login` |
| "waiting for the scope's hours" | It is outside the scope's days and hours | Wait, or propose a change to the hours |
| "waiting: another scan is running on this Greenbone" | One scan at a time per Greenbone | Wait for it, or stop it |
| Failed: "… is a Greenbone administrator" | The stored scan login is an admin account | Store `palisade-scanner`'s login instead |
| Failed: "Greenbone refused create_task (400: Permission denied)" | The scan account's role is missing a permission | `make greenbone` again: it recreates and checks the role |
| A public range refused | Public addresses are off in this deployment | Scan only what you own; an owner sets `PALISADE_SCAN_ALLOW_PUBLIC=true` if that is truly intended |
| "has no Greenbone integration called …" from `make scan-login` | The name does not match | Use one of the names it lists, in quotes |
| "That is the reading (Observer) account" from `make scan-login` | The Observer's login was given as the scan login | Use `palisade-scanner` |
| Propose a change is disabled, or "A scan in this scope is queued or running" | A scope changes only while idle | Cancel the scan or let it finish, then propose the change; to stop scanning at once, retire the scope |
| Failed: "… Failed to find port_list" (or config, or scanner) | The feed's objects are not shared with the scan-only role (a lab set up before this fix, or the feed was still loading) | `make greenbone` (or `make greenbone-wait`), then queue the scan again; no new scan login is needed |
{: .caption="Table R19.1 · Scans under approval"}
