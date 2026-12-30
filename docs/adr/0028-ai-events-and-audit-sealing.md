# ADR-0028: AI events in their own append-only store, sealed into the audit chain

- **Status:** Accepted (2026-12-30)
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
2. **Sealed into the audit chain at intervals, behind a safety margin.** Event IDs come from a
   sequence, and a sequence hands out numbers in one order while transactions commit in another, so
   an event with a lower ID can commit after one with a higher ID. The worker therefore seals only
   events older than a margin (60 seconds by default, longer than the gateway's longest
   transaction, which the gateway enforces with a statement timeout). Each pass takes the tenant's
   unsealed events inside the margin, ordered by ID, computes the SHA-256 over their canonical rows,
   marks them with the seal's ID in a separate `ai_event_seals` link table (the events themselves
   stay untouched), and writes one audit record, `ai.events_sealed`, holding the count, the event
   IDs' range and the digest. `verify-audit` recomputes every seal, so an edited, deleted or
   inserted event breaks a seal the hourly chain walk already checks, and it flags any event that
   is older than the margin yet in no seal: a late commit, or a row inserted behind the worker's
   back. The next pass seals a late commit in its own seal, recorded as late.
3. **What goes straight into the chain** (decisions people care about, at human volume): agent
   registration, suspension and token issue or revocation; MCP server and tool approval,
   quarantine and blocking; policy drafts and publication; approval requests and decisions; grant
   consumption and voiding; and configuration changes. The gateway writes its share of these only
   through `palisade.ai_audit_append`, whose event types are a fixed list (ADR-0025 item 2).
4. **Content retention is off by default, and content lives apart from events.** Events store
   classifications, sizes and HMAC-SHA-256 digests of arguments and results under a per-tenant key,
   so a short argument cannot be guessed by hashing candidates. A tenant may turn on retention of
   tool arguments for a period (at most 90 days), as an audited setting. Retained content goes in
   its own tenant table, `ai_event_content`, one row per event, which allows DELETE by the worker
   alone and nothing else; `ai_events` stays append-only. Seals cover each event's content digest,
   never the content, so purging content on schedule leaves every seal valid, while the digest
   still proves what the content was for as long as someone holds a copy.
5. **Wazuh.** The worker exports AI events as NDJSON beside the audit export (ADR-0011), with a
   `palisade.ai` source. Decoders and rules in `lab/wazuh/` raise alerts for denials, quarantined
   tools, approvals that expire unanswered, and bursts of denials from one agent. Splunk and
   Microsoft Sentinel read the same NDJSON when those connectors are built.

## Security impact
- **Tampering with AI events:** append-only by trigger; seals in the hash chain; `verify-audit`
  detects it.
- **Customer data in logs:** content not stored by default; retention opt-in, bounded, audited and
  kept in a separate table the worker purges; digests keyed per tenant.
- **Late commits and inserted rows:** sealing waits out a margin; `verify-audit` flags any event
  that should be sealed and is not.
- **Cross-tenant exposure:** RLS on the table; each tenant's export holds only its events (tested).
- **Audit chain throughput:** unchanged; human-rate decisions only.

## Alternatives considered
- **Every AI event in the hash chain.** Rejected: serialises the gateway behind the audit lock.
- **A chain per gateway instance.** Rejected for Phase A: more moving parts than periodic seals for
  the same tamper evidence.
- **A separate event store (Kafka, OpenSearch).** Deferred until measured volume needs it;
  PostgreSQL with monthly partitions carries MVP volumes.

## Consequences
- The time between an event and its seal is the margin plus one worker pass; the interface shows
  unsealed events as such.
- Migration adds `ai_events`, `ai_event_seals` and `ai_event_content`.
- The AI dashboard and reports read `ai_events`; every figure comes from it or reads "no data".
