# ADR-0025: The AI gateway: a separate enforcement process, and the MCP it supports

- **Status:** Proposed
- **Date:** 2026-12-29
- **Phase:** AI ControlPlane, Phase A (slice A3)

## Context
A dashboard can tell an administrator what an agent did. Only something on the execution path can
stop an agent doing what it must not. For MCP that path is the connection between an agent (the
MCP client) and an MCP server: whatever sits there can see every `tools/list` and `tools/call` and
can refuse one before it reaches the server.

Part I chose one service and one worker because microservices would add cost and operating
surface without teaching much (Chapter 2). The gateway is different on three counts that are about
security, not appearance. It faces agent traffic, which the API does not. It must hold the
credentials that reach MCP servers and, later, model providers, which the API must not be able to
read (as the worker alone holds the scan login in ADR-0023). And it sits on every agent's critical
path, so it needs its own availability and its own failure behaviour. ADR-0019 already set this
pattern for the remediation executor.

The book reserved TB5 and TB6 for this boundary (Table 2.2).

## Decision
1. **`ai-gateway` is a separate process from the same codebase**: a second ASGI entry point,
   `app.gateway`, built from the backend image and run as its own container on its own network. It
   shares the `app/ai/` domain code and the database; it is not a separate product.
2. **Its own database role**, `palisade_gateway`: SELECT on the agent, server, tool, policy and
   grant tables; INSERT on `ai_events`; UPDATE only on the grant column that records consumption
   (ADR-0027); nothing on users, sessions, findings or audit except through a narrow function. The
   API's role cannot do what the gateway's can, and the reverse.
3. **Its own key**, `PALISADE_GATEWAY_CREDENTIAL_KEY`, seals the credentials the gateway uses
   upstream. The API is never given it; a test proves the API container lacks it. Credentials are
   set through the gateway's command line (`make gateway-login`), never through the web interface,
   as `make scan-login` does for the scanner.
4. **Tenant resolution before RLS.** A `SECURITY DEFINER` function takes a token hash and returns
   only the agent and tenant for an active, unexpired, unrevoked token. Every later query runs bound
   to that tenant, exactly as the API binds a session's.
5. **Boundaries.** TB5: agents and AI applications → the gateway (agent token, TLS at the edge).
   TB6: the gateway → MCP servers, and later model providers (registered address only, egress
   allow-list, pinned certificate, sealed per-server credential added only to the outbound
   request).
6. **What Phase A supports, stated plainly.**
   - Agents connect with MCP over **Streamable HTTP**.
   - The gateway connects to upstream servers over **Streamable HTTP** with a static bearer token
     or API key.
   - **Not supported:** stdio servers (they need a sandboxed process runner; a later ADR), the
     older HTTP+SSE transport, OAuth to upstream servers, MCP sampling and elicitation, and agent
     frameworks that call tools directly rather than through MCP. Inbound OAuth (Copilot Studio
     signs in to MCP servers with OAuth) is a planned addition, decided before A3 is built.
   - The gateway **refuses** what it does not support. It never passes an unknown method through.
7. **What the gateway does on each request.**
   - `tools/list`: returns only tools that are approved, whose current definition matches the
     pinned hash, and that the published policy does not deny to this agent. A changed definition
     quarantines the tool and records an event.
   - `tools/call`: authenticate, bind tenant, check the tool, evaluate the published policy
     (ADR-0026), and then allow, deny, or hold for approval (ADR-0027). Allowed calls are sent
     upstream with the server's sealed credential; results are size-capped and treated as
     untrusted input, never as instructions to the gateway.
   - Every decision is written to `ai_events` (ADR-0028).
8. **Fail closed.** If the database, the published policy, the tool's pinned definition or the
   grant check is unavailable, the call is denied with a clear error and an event. No cache serves
   a stale "allow".
9. **Enforced or observed, never confused.** A server is shown as *enforced* only when its
   credential lives only in the gateway or it accepts traffic only from the gateway's network,
   and that has been verified; otherwise it is *observed*, because an agent could reach it around
   the gateway. The interface and reports say which.
10. **Rate limits per agent and per tool**, reusing the PostgreSQL rate limiter (ADR-0005).

## Security impact
- **Prompt injection that steers an agent to a harmful call:** stopped by tool allow-lists and
  approvals that do not depend on the model's text.
- **Confused deputy:** every call authorized for the calling agent; upstream credentials scoped per
  server; the gateway holds no credential broader than one server's.
- **Credential leakage:** upstream credentials sealed under a key the API lacks; never returned to
  the agent; logs filtered and tested for sealed values and tokens.
- **SSRF:** registered addresses only, through the egress allow-list.
- **Gateway outage:** fails closed; the API and the rest of Palisade keep working.
- New risk: a new internet-facing process holding credentials. Mitigated by a narrow database role,
  its own key, a minimal image built and scanned like the others, and the hardening checks the
  stack smoke test already runs.

## Alternatives considered
- **Gateway inside the API.** Rejected: the API would hold upstream credentials, and an agent flood
  would compete with people using the interface.
- **A third-party MCP proxy.** Rejected for Phase A: none reuses Palisade's tenancy, approvals and
  audit, and wiring one in would put enforcement outside the code the tests cover. Revisit if a
  standard one matures.
- **Monitoring only (reading logs from agent frameworks).** Rejected as the product: it cannot stop
  anything. Kept as a source for Phase B observability.

## Consequences
- Compose gains `ai-gateway`; the stack smoke test and hardening checks cover it; CI runs a
  stand-in MCP server that records what it receives, so tests can prove a denied call never
  arrived.
- A new `make gateway-key` and `make gateway-login`.
- stdio support, inbound OAuth and model providers each need their own ADR before they are built.
