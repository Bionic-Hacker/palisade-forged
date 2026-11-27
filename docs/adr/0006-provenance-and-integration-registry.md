# ADR-0006: Provenance labels on security data, and the integration registry

- **Status:** Accepted
- **Date:** 2026-11-27
- **Phase:** 1, Slice 5

## Context
From Phase 2, Palisade Forged ingests alerts, assets, vulnerabilities and endpoint telemetry from
several tools (Wazuh, Velociraptor, Fleet, MeshCentral, Suricata, Zeek, OpenVAS, Nuclei, Nessus
Essentials exports). Two things have to be true before any of that arrives:

- **Every record must say where it came from.** An analyst must be able to tell a live Wazuh
  alert from a simulated one or a demo seed. An executive metric must never count a simulation.
  SentinelEdge proved the idea (REAL vs SIMULATED); a multi-tool platform needs more labels.
- **Connecting a tool must be safe.** A connection holds a credential and makes outbound
  requests to an address someone typed in. That is two classic weaknesses waiting to happen:
  credential leakage, and server-side request forgery (SSRF, CWE-918).

## Decision: provenance labels
- **Five labels:**
  - `LIVE`: from a connected tool;
  - `IMPORTED`: from a tool's export file;
  - `MANUAL`: entered by a person;
  - `SIMULATED`: from a simulator or a simulated connector;
  - `DEMO`: seed data.
- **Each record also carries:**
  - the source integration;
  - the tool's own identifier for the record (`source_ref`);
  - when the tool observed it (`observed_at`), as opposed to when Palisade Forged stored it.
- **The rule:** `LIVE` and `IMPORTED` data names its integration; `MANUAL`, `SIMULATED` and `DEMO`
  data never does. A simulation can never pose as a real tool. It is enforced three times: in
  code (`check_label`), by a CHECK constraint on every labelled table, and by a test that scans
  the metadata.
- **Only `LIVE` and `IMPORTED` data counts towards posture, SLAs and executive metrics**
  (`COUNTS_TOWARDS_POSTURE`). Everything else is shown, labelled, and kept out.
- **One mixin, `ProvenanceMixin`,** plus `provenance_constraints()`, so every Phase 2 table gets the
  same columns, constraint and key. Integration health checks are the first table to use it.
- **The source integration is a composite `(tenant_id, id)` foreign key.** PostgreSQL checks
  foreign keys *without* row-level security, so a plain key on the integration ID would let a row
  point at another tenant's integration. A test proves the database refuses it.

## Decision: the integration registry
- **A reviewed connector catalog in code**, covering free tools only. Nessus Essentials is free
  but not open source, and is labelled so. For each connector the catalog records:
  - how data arrives: pull, push or file import;
  - how health is known: an HTTPS probe, data arrival, or nothing for imports;
  - which credential it needs, and what data it produces.

  A tenant connects *integrations*: instances of a connector, each with its own address,
  credential, mode and health.
- **Credentials:**
  - **write-only:** sealed on arrival with Fernet under a key derived by HKDF from the
    deployment key (never the MFA key itself), and bound by HMAC to the integration's ID and
    tenant, so a ciphertext copied to another row does not open;
  - **never returned or logged:** only a keyed fingerprint is shown and audited;
  - **destroyed on disconnect.**

  The `SecretBox` interface is where Vault or a cloud KMS plugs in at enterprise scale.
- **Changing an integration's address destroys its credential.** A credential issued for one
  server is never sent to another, so editing the address cannot exfiltrate it.
- **The health probe is built against SSRF:**
  - **Strict parsing:** https only, with http allowed outside deployed environments. No
    credentials in the URL, and no user path; the connector supplies the path.
  - **Address vetting:** every resolved address is checked. Link-local and metadata ranges
    (169.254.0.0/16, fd00:ec2::254, 100.100.100.200), multicast and reserved ranges are always
    refused; loopback is refused when deployed. An optional egress allow-list
    (`PALISADE_INTEGRATION_EGRESS_CIDRS`) narrows it to the tool networks.
  - **Pinning:** the connection goes to the vetted IP, with TLS verified against the original
    name. DNS rebinding cannot redirect it.
  - **Bounded:** no redirects, capped time, and at most 64 KiB read.
  - **No credential sent,** so a mistyped or malicious address harvests nothing.
  - **Opaque errors:** short categories, never raw exception text.
  - **Own budget:** 30 probes per user per 5 minutes (the server must not become a port
    scanner). A refused address is audited as denied.
- **Four eyes for blinding the monitoring.** Pausing or disconnecting a `LIVE` integration needs a
  second Security Engineer (approval policies `integration.pause` and `integration.disconnect`).
  It is the first thing an intruder with an engineer's account would do. `SIMULATED`
  integrations touch nothing real and change at once.
- **Integrations are never deleted.** `DISCONNECTED` is final; data keeps a valid provenance
  reference. Health checks are append-only. The app role has no DELETE on either table.
- **TLS verification cannot be turned off in a deployed environment.**
- **Modes:** a `SIMULATED` integration makes no network call at all. Its data is labelled
  `SIMULATED`, which makes the lab demo-able without any tool installed.

## Consequences
- Phase 2 connectors add a client, ingestion and an authenticated health check each. The
  catalog, credential handling, probe, provenance model and approval policies stay as they are.
- Push connectors (Suricata, Zeek, Nuclei) need ingest tokens issued *by* Palisade Forged. Those
  arrive with ingestion; until then they register, and their health is "from data".
- Private networks are allowed by default because lab tools live on them. An enterprise
  deployment sets the egress allow-list to its tool subnets.
