# ADR-0009: The Wazuh connector, certificate pinning, and the asset inventory

- **Status:** Accepted
- **Date:** 2026-11-27
- **Phase:** 2, Slice 2

## Context
Phase 1 built the integration registry with an unauthenticated health probe: it proves a tool is
reachable and never sends the stored credential (ADR-0006). The first real connector has to sign
in. Wazuh's server API, like most self-hosted security tools in a lab, presents a self-signed
certificate. The usual answer, "turn off TLS verification", would send the login to anyone who can
answer on that address.

Wazuh is also the first source of the asset inventory, which every later module (vulnerabilities,
detections, response) joins against.

## Decision: trust a tool by pinning its certificate
- **A credential is sent only to a trusted server:** its certificate chains to a public CA and names
  the host, or it is exactly the certificate an engineer pinned (its SHA-256). Otherwise only the
  unauthenticated probe runs. This is enforced where connections are made
  (`app/integrations/safe_http.SafeSession` refuses to open one) and again in the service.
- **Pinning is a deliberate act.** Palisade reads the certificate the server presents without
  trusting it and shows its fingerprint, subject, issuer and validity. The engineer compares the
  fingerprint with one obtained independently (`make wazuh` reads it from inside the manager) and
  pins it. The server must present that certificate at the moment of pinning, so a typo or a
  changed server is refused rather than locking the integration out. Pinning and unpinning are
  audited with the fingerprint.
- **A pin replaces the CA check for that server only**, and the TLS layer compares the digest after
  the handshake and before any byte of the request. A changed certificate fails closed: no login
  is sent until someone looks.
- **Changing the address forgets the pin, as it already destroyed the credential.** A new address is
  a new server.
- **Deployed environments keep their rule** that TLS verification cannot be switched off. Pinning
  works alongside it, so an enterprise's self-signed Wazuh is usable without weakening the rule.
- Outbound connections share one implementation with the probe's defences: one DNS resolution,
  every address vetted, the connection pinned to the vetted IP, no redirects, capped time and
  response size, errors as short categories.

## Decision: the Wazuh client
- **Least privilege on the tool's side too.** `make wazuh` creates a Wazuh API user, `palisade`,
  with Wazuh's built-in `readonly` role. The client reads `GET /`, `/agents/summary/status` and
  `/agents` (paged), and nothing else.
- The password crosses the wire once per operation, to obtain a short-lived token.
- Everything Wazuh returns is untrusted input: parsed defensively, type-checked, truncated to
  column sizes, and an implausible inventory (over 20,000 agents) is refused, not half-stored.
- Health with a usable login means signing in: "signed in as palisade: Wazuh 4.14.11 on
  wazuh.manager, 2 of 3 agents active". A refused login is DEGRADED (the tool answered); a
  transport failure is DOWN.

## Decision: assets
- **One row per host per integration**, keyed by the tool's own identifier (the Wazuh agent ID).
  Reconciling one machine across tools is a later slice; keeping each tool's view first means
  every row has one honest provenance label.
- **Rows are labelled** LIVE (with the integration) or SIMULATED (a simulated Wazuh produces six
  realistic hosts with no network call). The label, the owning integration and the tool's
  identifier are fixed at insert: the app role holds column-level UPDATE on observed fields only,
  and no DELETE.
- **Never deleted.** A host the tool stops reporting is marked removed, and restored if it returns.
- **A sync holds no database lock while it talks to the tool,** then writes everything it learned
  in one transaction under the integration's row lock (concurrent syncs serialise), and is audited
  with counts (`integration.synced`). A failed sync is audited as a failure with its reason.
- Syncs and certificate reads spend the per-user outbound budget, like health checks.

## Decision: the lab
- `make wazuh` runs **Wazuh's own deployment at a pinned release**, verified against the commit the
  tag should point to, with Palisade's changes in a separate override file: nothing listens beyond
  the machine except the agent ports, the API admin password is generated, and the manager joins
  an **internal** `palisade-tools` network that only the Palisade API shares.
- CI runs the whole thing on every change: `make wazuh`, the hardening checks, a port check, and
  `make smoke-wazuh` (register, compare and pin the certificate, sign in, sync, LIVE assets).

## Alternatives considered
- **Turn TLS verification off for lab tools.** The login would go to whoever answers. Rejected.
- **Trust a private CA (upload `root-ca.pem`).** Right for an enterprise PKI, and a natural
  addition later. Wazuh's API generates its own self-signed certificate on first start, not one
  issued by the deployment's CA, so pinning is what works for it today.
- **Pin the public key instead of the certificate.** Survives renewal with the same key, but a
  lab Wazuh regenerates both, and a certificate fingerprint is what engineers can compare with
  `openssl x509 -fingerprint -sha256`.
- **Use Wazuh's admin user.** Simpler, and a read-only integration would hold the keys to change
  agent configuration and run active responses. Rejected.
- **Upsert assets with `INSERT ... ON CONFLICT`.** Cannot tell new, changed, unchanged, removed and
  restored apart for the audit record and the sync summary.

## Consequences
- After `make wazuh-destroy`, the server has a new certificate: the integration stops signing in
  until a new one is trusted. That is the pin working.
- Syncs are on demand for now; scheduled syncs arrive with Wazuh alerts (Slice 3).
- The indexer's dashboard admin password stays Wazuh's lab default, unreachable beyond the
  machine (runbook: known limitations).
