# ADR-0024: AI ControlPlane: the AI security domain, agent identity and the MCP registry

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-29
- **Phase:** AI ControlPlane, Phase A (slice A1); brings Phase 6 forward as a parallel track

## Context
The roadmap planned AI application security as Phase 6: a gateway with provider adapters and
guards, RAG with per-user authorization, scoped MCP tools and an attack harness (Tables 2.1
and 2.4). The owner has decided to make AI security a product area of Palisade Forged, named AI
ControlPlane, beside Security Operations, Vulnerability Management and Governance and Risk, all
on one shared foundation: identity, tenancy, permissions, audit, integrations, policy and
approvals.

Nothing AI-specific exists yet: no agent, model, MCP server, tool or policy appears anywhere in
the code. Before anything can be enforced, Palisade has to know which agents exist, who owns
them, which MCP servers they may reach and which tools those servers offer, and it has to be able
to tell one agent from another on every call.

Phase 6 is brought forward and run as a second track beside the vulnerability work, not after it:
nothing in Phases 3 and 4 depends on it, and Phase 4's executor (ADR-0019) needs the same
single-use grants the gateway builds (ADR-0027). The MCP gateway comes first because what an agent
is allowed to *do* can be enforced deterministically; screening what it *says* cannot, and comes
later (Phase B).

## Decision
1. **A domain of its own inside the backend**, `app/ai/` (models, services, schemas, the policy
   evaluator), used by the API for management and by the gateway (ADR-0025) for enforcement. It is
   a module of the existing monolith, not a separate service: same repository, same database,
   same migrations, same tests.
2. **Every AI table is a tenant table** under ADR-0003: a `tenant_id`, the `tenant_isolation` RLS
   policy, the tenant bound from the session or the agent's token, never taken from a request.
   Grants to the app role are explicit per table; append-only records refuse UPDATE and DELETE by
   trigger, as audit and evaluations already do.
3. **Agents are registered records.** `ai_agents` holds a name, an owner (a user), a purpose, a
   risk tier and a status (active, suspended, retired). Suspending an agent stops it at the
   gateway on its next call.
4. **Agent identity is a Palisade-issued token.** `ai_agent_credentials` stores the SHA-256 of a
   random 256-bit token, a short display prefix, an expiry and `revoked_at`. The token is shown
   once, never stored or logged in clear, and an agent may hold at most two live tokens so it can
   rotate without downtime. Tokens are bearer secrets: they travel only over TLS and are
   accepted only by the gateway.
5. **MCP servers are integrations.** An `mcp_server` connector joins the catalogue (ADR-0006), so
   a server's address, certificate pin, egress check (ADR-0009) and sealed credential reuse what
   Wazuh and Greenbone already use. `mcp_servers` links each to its integration and records its
   transport (Streamable HTTP only in Phase A; ADR-0025).
6. **Tools are pinned by their definition.** Discovery lists a server's tools; each is stored in
   `mcp_tools` with the SHA-256 of its canonical definition (name, description, input schema) and
   a status: approved, quarantined or blocked. A tool is usable only once a person approves it,
   and a later definition with a different hash quarantines it until someone approves it again
   (ADR-0025). Descriptions are untrusted text and are shown as text, never rendered.
7. **Permissions, mapped to the existing roles** (ADR-0004), no new role: `ai:read` (every role
   but Executive), `ai:agents_manage` (Security Engineer), and the policy and approval
   permissions of ADR-0026 and ADR-0027. Every route declares its permission and the
   route-declaration test covers it.
8. **Provenance as everywhere else** (ADR-0006): agents, servers and events carry LIVE, IMPORTED,
   MANUAL, SIMULATED or DEMO, and a simulated MCP server exists for demos and tests.

## Security impact
- **Cross-tenant use of an agent:** RLS on every table; the gateway resolves the tenant from the
  token (ADR-0025), so a request cannot name one.
- **Stolen agent token:** stored hashed; revocable at once; expiry; usable only at the gateway and
  only for that agent's permitted tools; every use recorded (ADR-0028).
- **Tool substitution ("rug pull"):** definitions pinned by hash; any change quarantines the tool.
- **SSRF through a registered server address:** registration and discovery through the existing
  egress allow-list and pinning.
- New risk: a new class of long-lived bearer credential. Mitigated by hashing, expiry, a two-token
  limit, revocation, and an audit record for every issue and revocation.

## Alternatives considered
- **A separate AI ControlPlane product and codebase.** Rejected: it would duplicate tenancy,
  identity, approvals and audit, and an MSP would run two platforms.
- **Agents sign in as users.** Rejected: an agent is not a person, cannot do MFA, and would
  inherit a person's whole permission set; a confused deputy by design.
- **Mutual TLS for agent identity in Phase A.** Deferred: stronger, but most agent frameworks and
  Copilot Studio cannot present a client certificate today. Tokens first, mTLS as an option later.

## Consequences
- Migration 0016 (or the next free number) adds `ai_agents`, `ai_agent_credentials`,
  `mcp_servers` and `mcp_tools`; its downgrade drops them, and nothing else reads them until the
  gateway exists, so A1 can be reverted on its own.
- The interface gains an AI ControlPlane group: Agents and MCP first.
- MSP delegated access (ADR-0029) is designed now, so no AI table assumes one organization.
