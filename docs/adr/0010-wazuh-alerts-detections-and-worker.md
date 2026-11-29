# ADR-0010: Wazuh alerts into Detections, and a scheduled worker

- **Status:** Accepted
- **Date:** 2026-11-28
- **Phase:** 2, Slice 3

## Context
Slice 2 connected Wazuh's server API: agents into Assets, synced when an engineer pressed a button.
Wazuh's alerts are not in that API. The manager writes them to the Wazuh indexer (OpenSearch), in
the `wazuh-alerts-*` indices. Detections are the first thing an analyst opens, and they are only
useful if they arrive without anyone pressing anything.

## Decision: the indexer is its own integration
- **A second connector, `wazuh_indexer`,** with its own address (`https://wazuh.indexer:9200`), its
  own login and its own pinned certificate. One integration is one endpoint, so the trust model of
  ADR-0009 (a login only to a verified or pinned server) applies unchanged, and either side can be
  paused, re-pinned or rotated alone.
- **Least privilege on the indexer too.** `make wazuh` creates an indexer user, `palisade`, mapped
  to a role that can `read` the `wazuh-alerts-*` indices and nothing else: no cluster permissions,
  no other index, no writes. Its health check is a count of recent alerts (it needs no more).
- The `wazuh` connector now lists only what the server API provides (assets, and vulnerabilities
  later); the catalog says alerts come from the indexer.

## Decision: reading alerts incrementally
- Alerts are read oldest first, sorted by (timestamp, alert id), with `search_after` from a cursor
  stored on the integration: the last pair stored. A sync resumes exactly where the last one
  stopped, and alerts sharing one millisecond are neither lost nor read twice at a page boundary.
- The cursor advances past every hit returned, including any that cannot be parsed, so one
  malformed alert cannot stall the integration forever. Parsing is defensive and truncates to
  column sizes, as for agents.
- The first sync reaches back 24 hours (`PALISADE_ALERT_FIRST_SYNC_HOURS`), not the whole history.
  Each run reads at most 5,000 alerts; the rest follow on the next run.
- Levels below 3 (`PALISADE_ALERT_MIN_LEVEL`) are not stored: Wazuh uses them for noise.

## Decision: detections are evidence
- **Append-only.** One row per alert per integration, keyed by Wazuh's alert id (a re-read alert is
  recognised, never stored twice). The app role holds SELECT and INSERT only: no UPDATE, no DELETE.
  Triage (acknowledge, assign, close) will be recorded beside a detection, never by editing it.
- **Labelled** LIVE (with the integration) or SIMULATED (a simulated indexer produces a plausible day
  of alerts against the simulated Wazuh's hosts, deterministic per hour so nothing doubles).
- **Linked to the asset** when the alert's Wazuh agent is in the inventory, through a
  tenant-composite foreign key: a detection can only point at an asset of its own tenant.
- **Severity uses Wazuh's own bands** (15+ critical, 12 to 14 high, 7 to 11 medium, below 7 low),
  so Palisade and the Wazuh dashboard agree; the rule level is kept beside it.
- The raw log line is stored (truncated to 2,000 characters) and shown as text, never as markup:
  it comes from the monitored host and may contain anything.

## Decision: a worker, not a timer in the API
- **Its own container** (`worker`) from the API's image: same least-privilege database role, same
  outbound rules, the key that opens stored tool logins, and **no JWT signing key and no published
  port**. The API stays a request/response service; a slow tool never ties up its workers.
- Every `PALISADE_SYNC_INTERVAL_SECONDS` (default 300) it syncs every active integration that
  syncs something, tenant by tenant inside that tenant's row-level security scope, through the same
  service code as the button: assets before alerts, so a new host's first alerts can link to it.
- **One worker at a time:** a PostgreSQL advisory lock, held on one dedicated connection outside any
  transaction for the whole run. A second worker started by mistake skips its run.
- **One failure does not stop the others.** A failing integration is recorded (on the integration
  and in the audit log) and the run moves on.
- **The audit log records events, not a heartbeat.** The worker appears as `scheduler`. A scheduled
  run that changed nothing is not audited (the integration's last-synced time still moves); one
  that added or changed anything, or failed, is. A sync an engineer asks for is always audited.
- The container is healthy while runs keep finishing (a heartbeat file, checked against twice the
  interval).

## Alternatives considered
- **Read alerts through the Wazuh server API.** It does not serve them.
- **Have Wazuh push alerts to Palisade** (Wazuh's integrator, or Filebeat to an ingest endpoint).
  Real-time, and right for a large deployment, but it needs an inbound, authenticated ingest
  service and changes to Wazuh's own configuration. Pulling is simpler to reason about and keeps
  Wazuh untouched; push can be added beside it later.
- **One `wazuh` integration holding two endpoints.** Fewer clicks, but two addresses, two
  certificates and two logins in one row would weaken every rule built on "one integration, one
  server".
- **Scheduling inside the API process** (a background thread or APScheduler). Every API replica
  would run it, and a slow tool would compete with requests. A separate worker is how this runs
  in Kubernetes or ECS too.
- **Use the indexer's `admin` user.** It can delete every index. Rejected.

## Consequences
- Two integrations to register for Wazuh; `make wazuh` prints both, with both fingerprints.
- After `make wazuh-destroy`, both certificates change: both integrations stop signing in until
  their new certificates are trusted.
- Alerts arrive within one interval of being indexed (five minutes by default).
- Detections are read-only for now; triage comes with Incidents.
