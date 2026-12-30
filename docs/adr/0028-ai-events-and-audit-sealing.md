# ADR-0028: AI events in their own append-only store, sealed into the audit chain

- **Status:** Proposed
- **Date:** 2026-12-29
- **Phase:** AI ControlPlane, Phase A (slices A3 and A5)

## Context
Each tenant's audit log is a SHA-256 hash chain written under a per-tenant advisory lock
(ADR-0011). That serialisation is what makes the chain unbroken, and it suits security decisions
made by people, a few a minute. A gateway can make thousands of decisions a minute for one tenant.
Writing each into the chain would queue every call behind the lock and make the audit log the
gateway's bottleneck.

The events still have to be tamper-evident, attributable, isolated per tenant and visible in the
customer's SIEM, and their content (prompts, tool arguments, results) may hold customer data.

## Decision
1. **`ai_events`, an append-only tenant table.** RLS like every tenant table; UPDATE and DELETE
   refused by trigger. Each row records the tenant, the agent, the agent's owner, the integration
   (MCP server), the tool, the operation, the decision (allowed, denied, held, would-deny,
   would-hold, error), the policy version and rule, the grant if any, the provenance, sizes and
   timings, and classifications (for example "secret pattern found in result").
2. **Sealed into the audit chain at intervals.** The worker, each pass, takes the tenant's events
   since the last seal, computes the SHA-256 over their canonical rows in order, and writes one
   audit record, `ai.events_sealed`, holding the count, the first and last event IDs and the digest.
   `verify-audit` recomputes it, so an edited, deleted or inserted event breaks a seal the hourly
   chain walk already checks.
3. **What goes straight into the chain** (decisions people care about, at human volume): agent
   registration, suspension and token issue or revocation; MCP server and tool approval,
   quarantine and blocking; policy drafts and publication; approval requests and decisions; grant
   consumption and voiding; and configuration changes. The gateway writes its share of these only
   through `palisade.ai_audit_append`, whose event types are a fixed list (ADR-0025 item 2).
4. **Content retention is off by default.** Events store hashes, sizes and classifications, not
   arguments, prompts or results. A tenant may turn on retention of tool arguments with a period
   (at most 90 days), as an audited setting; retained content is purged by the worker.
5. **Wazuh.** The worker exports AI events as NDJSON beside the audit export (ADR-0011), with a
   `palisade.ai` source. Decoders and rules in `lab/wazuh/` raise alerts for denials, quarantined
   tools, approvals that expire unanswered, and bursts of denials from one agent. Splunk and
   Microsoft Sentinel read the same NDJSON when those connectors are built.

## Security impact
- **Tampering with AI events:** append-only by trigger; seals in the hash chain; `verify-audit`
  detects it.
- **Customer data in logs:** content not stored by default; retention opt-in, bounded and audited.
- **Cross-tenant exposure:** RLS on the table; each tenant's export holds only its events (tested).
- **Audit chain throughput:** unchanged; human-rate decisions only.

## Alternatives considered
- **Every AI event in the hash chain.** Rejected: serialises the gateway behind the audit lock.
- **A chain per gateway instance.** Rejected for Phase A: more moving parts than periodic seals for
  the same tamper evidence.
- **A separate event store (Kafka, OpenSearch).** Deferred until measured volume needs it;
  PostgreSQL with monthly partitions carries MVP volumes.

## Consequences
- The time between an event and its seal is one worker pass; the interface shows unsealed events
  as such.
- The AI dashboard and reports read `ai_events`; every figure comes from it or reads "no data".
