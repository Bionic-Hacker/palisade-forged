# ADR-0011: Palisade's audit log into Wazuh, watched by Wazuh's own rules

- **Status:** Accepted
- **Date:** 2026-11-29
- **Phase:** 2, Slice 4

## Context
Palisade Forged keeps a per-tenant, hash-chained audit log (ADR-0003): every sign-in, refusal,
role change, tool registration and approval. It is tamper-evident, but only someone who runs
`verify-audit` finds out about tampering, and nobody is alerted when one address tries twenty
passwords. A security team watches its own security tools with its SIEM, so Palisade should be
watched the same way: its audit trail in Wazuh, Wazuh's rules alerting on it, and those alerts
back in Palisade's Detections beside every other host's.

## Decision: the worker exports, a Wazuh agent collects
- **The worker appends each tenant's new audit records to a JSON-lines file**
  (`PALISADE_AUDIT_EXPORT_DIR`, in compose a volume of its own, `palisade-audit-export`). One line
  per record: tenant, sequence number, action, result, actor, source address, resource, the
  already-redacted details, and the record's own hash and its predecessor's. A top-level `srcip`
  fills Wazuh's own address field, which its dashboards show and the brute-force rule groups by.
- **A file, not a network push.** Any SIEM's collector reads a file (Wazuh's agent, Splunk's
  forwarder, Elastic's Filebeat); the worker needs no SIEM credentials and no new outbound route;
  and the file survives the SIEM being down. The worker writes it 0640 in a 0750 directory it
  alone owns; the API does not mount it.
- **A second lab agent, `palisade-forged`**, mounts that volume read-only and ships the file. It
  enrolls into a `palisade` agent group whose shared configuration names the file, so nothing on
  the manager is edited by hand. `make wazuh` waits until the agent is active with that
  configuration, and puts it in the group through the API if enrollment did not.
- **At least once, in chain order.** A per-tenant cursor (`audit_exports`: last sequence number and
  hash) moves only after the lines are written and synced to disk. A crash between the two
  re-sends a few lines; it never skips one. The app role may move the cursor's columns forward and
  nothing else: no DELETE, so the export cannot be rewound to hide what it already sent.

## Decision: the export checks the chain as it goes
- Before a record is written, the worker checks that it links to the last one exported and that
  its hash is right. A record that fails is **not exported**; instead one `audit_chain_broken`
  event is written for that tenant, the tenant's export stops there, and the worker logs an error.
  Exporting stops rather than skips: a gap in the SIEM's copy would itself hide something.
- **Hourly, the whole chain is verified** (`PALISADE_AUDIT_VERIFY_INTERVAL_SECONDS`), so an edit
  to a record exported long ago is caught too. A break is reported once, not every hour.
- Resuming after a break is an operator's decision, after finding out why (runbook).

## Decision: Palisade's rules, in Wazuh, mapped to ATT&CK
`make wazuh` installs `palisade_rules.xml` (rule ids 100195 to 100299) through Wazuh's API,
validates the manager's configuration, restarts it only when the rules changed, and runs sample
events through Wazuh's own rule engine (`wazuh-logtest`), failing if a rule does not match.

Wazuh tries its built-in root rules before custom ones, and two of them claim lines like ours:
1002 matches any line containing words such as "failure" or "denied", and 1003 any line over
1025 bytes. A failed sign-in would therefore never reach Palisade's rules. Palisade's events are
picked up in three places (as a root rule, and under 1002 and 1003), and every Palisade rule
hangs off those; CI found this, and the logtest samples cover each path. Among the rules:

| Rule | Level | What | ATT&CK |
|---|---|---|---|
| 100201 | 5 | A failed sign-in | T1110 |
| 100202 | 10 | 8 failed sign-ins from one address within 2 minutes | T1110 |
| 100204 | 12 | A refresh token reused (a stolen session) | T1550.001 |
| 100210 | 10 | A probe at a blocked address (cloud metadata, SSRF) | T1552.005 |
| 100211 | 10 | A monitoring tool paused or disconnected | T1562.001 |
| 100222 | 9 | An account deleted | T1531 |
| 100290 | 13 | The audit chain is broken | T1565.001, T1070 |

Their alerts come back through the indexer integration (ADR-0010) as ordinary LIVE detections,
on the `palisade-forged` host.

## Decision: a tenant sees only its own trail
One Wazuh can collect every tenant's export, and its alerts would otherwise reach every tenant
that connects that Wazuh. An alert raised from a Palisade audit event names its tenant
(`data.palisade.tenant`); the indexer integration leaves out alerts that name another tenant, in
the query itself, so they are never fetched. Alerts that name no tenant (any agent's, the
manager's) are unaffected.

## Decision: the smoke tests use throwaway tenants
Every smoke run now creates its own tenants with the schema owner's CLI and works only there, so
repeated runs no longer add accounts and test integrations to the real `lab` tenant.

## Alternatives considered
- **Send audit events to Wazuh's API or syslog directly from the API.** Couples every request to
  the SIEM's availability, and puts SIEM credentials in the API. Rejected.
- **Let Wazuh read PostgreSQL.** It would need a database login and would read raw rows, not the
  redacted, chain-checked view. Rejected.
- **Write the file from the API process.** Several API replicas would race on one file; the
  worker already runs alone (its advisory lock).
- **Skip a broken record and carry on.** Keeps the feed flowing, but the SIEM's copy would quietly
  differ from what happened. Stopping is louder and is what the alert is for.

## Consequences
- `make wazuh` needs `make dev` first (the export volume must exist) and now starts a third agent.
- Restoring a backup restores the cursor too: records after the backup's point are exported again
  with the same sequence numbers. Wazuh sees them twice; the chain check is unaffected.
- The export directory holds the audit trail's content (account addresses, source addresses), so
  it is protected like the database: the worker's alone, read-only to the collector.
- In the cloud deployment the same file is read by the platform's collector, or replaced by a
  push to a managed SIEM; the cursor and the chain check stay the same.

## Found in the owner's localhost check
- **Certificates regenerated on every `make wazuh`.** The certificate generator (from Slice 2)
  leaves its output owned by root, in a directory only root can open (`dr-x------ root`, confirmed
  on the owner's machine), so the test for `root-ca.pem` failed on every run although the file
  existed, and every run generated new certificates. That
  went unnoticed until the first `make wazuh` with Wazuh already running: the containers kept the
  old certificates, nothing could verify the indexer against the new CA, and the indexer-user
  step failed with `curl: (60)`. CI never runs `make wazuh` twice, so it could not see this.
  Fixes: generation is recorded in the lab state and a directory the user cannot read counts as
  generated; if new certificates are ever generated under running containers, they are
  recreated (volumes kept); the waiting message shows the indexer's last error; and
  `make wazuh-destroy` removes the root-owned certificates from inside a container. Recovery for
  a lab already in this state: `docs/runbooks/wazuh-lab.md`, Troubleshooting.
- **Agents disconnected after their containers were recreated.** The recovery above
  (`docker compose -p palisade-wazuh down`, then `make wazuh`) recreates the agent containers,
  which lose their enrollment keys. Wazuh refuses to enroll a new agent under a name whose old
  registration disconnected less than an hour ago, so the old registration sat "disconnected"
  and `make wazuh` timed out waiting for `palisade-forged`. `make wazuh` now waits for both lab
  agents, and an agent still disconnected after 45 seconds has its stale registration removed
  through the API and its container restarted, once. CI now runs that path: after the end-to-end
  test it recreates the containers and runs `make wazuh` again, which must neither regenerate
  certificates nor leave an agent disconnected.
- **A slow manager is not an invalid configuration.** A later CI run had Wazuh's configuration
  check answer "Timeout executing API request" while the manager was still starting. `make wazuh`
  now asks again for up to a minute and fails only on a real answer that is not OK. (The earlier
  500 attributed to `<same_field>` may have been the same timeout; `<same_srcip />` works and
  stays.)
