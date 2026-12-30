# ADR-0027: Human approval of tool calls as single-use execution grants

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-29
- **Phase:** AI ControlPlane, Phase A (slice A4); reused by Phase 4's executor (ADR-0019)

## Context
Approvals today (ADR-0005) run their action inside the API at the moment a second person approves:
the executor re-checks and acts in the same transaction. A tool call cannot work that way. It
executes in the gateway (ADR-0025), later, when the agent sends the call again, and between
approval and execution several things could change: the arguments, the agent, the tool's
definition, the approver's permissions, or the policy.

An approval that is not bound tightly to one call is a replay token: approve "delete one record"
once and an agent, or someone holding its token, could repeat it or change the record.

## Decision
1. **The approval engine is unchanged.** A new action, `ai.tool_call`, is requested by the gateway
   through `palisade.ai_request_tool_call_approval` (ADR-0025 item 2) on the agent owner's behalf (`requested_by` is the owner, so the existing rule stops the owner
   approving their own agent's call) and approved by a holder of `ai:calls_approve` (Security
   Engineer, Vulnerability Manager). Its frozen payload shows the agent, server, tool, full
   arguments, the policy version and the rule that asked for approval.
2. **The executor issues a grant; it does not run the call.** On approval it inserts one row in
   `ai_execution_grants`:
   - `binding`: SHA-256 over tenant, agent, server, tool, the tool's pinned definition hash, and
     the canonical arguments (keys sorted, numbers normalised, no insignificant whitespace);
   - the policy version that required approval;
   - who approved it, and when;
   - `expires_at`, minutes ahead (default 15, at most 60);
   - `consumed_at`, empty;
   - `voided_at` and `void_reason`, empty.
3. **The gateway consumes it atomically.** When the same call arrives again it computes the same
   binding and runs one UPDATE that sets `consumed_at` where the binding matches, `consumed_at` and
   `voided_at` are null and `expires_at` is in the future. One row updated means this call, once; none means no
   grant, and the call is held or denied. Two concurrent attempts cannot both succeed.
4. **Re-validation immediately before execution**, in the same transaction:
   - the agent is still active and its token unrevoked;
   - the tool is still approved, with the same definition hash;
   - the approver still holds `ai:calls_approve` and their account is active;
   - the currently published policy still requires approval for this call, or allows it. If it now
     denies it, the grant is void.

   The approver check goes through `palisade.ai_approver_still_valid`, so the gateway never reads
   user records. Any failure: deny, record an event, and set `voided_at` with its reason. A void
   grant can never be consumed, and a consumed one can never be voided (ADR-0025 item 2).
5. **What the agent sees.** A held call returns an MCP tool error naming the approval and its
   expiry. Once approved, the agent sends the same call again. Agents that cannot retry are not
   supported for held calls in Phase A; MCP elicitation may replace the retry later.
6. **Fail closed.** If the grant table or the approval cannot be read, the call is denied.
7. **Reusable.** Grants are general: one row binds one approved action to its exact parameters.
   Phase 4's executor (ADR-0019) consumes them the same way for remediation jobs.

## Security impact
- **Replay:** single use, atomic consumption, short expiry.
- **Changed arguments, another agent, a substituted tool:** each changes the binding, so no grant
  matches.
- **Self-approval:** the owner is the requester, and the engine refuses a requester's approval.
- **Approver's rights removed after approving:** re-checked before execution.
- **Policy tightened after approval:** re-checked; a deny voids the grant.
- **Request, decision, consumption and voiding** are all in the audit chain.

## Alternatives considered
- **Execute the call in the API on approval.** Rejected: the API would need upstream credentials
  (ADR-0025), and the agent would never receive the result.
- **Long-lived "approved for this agent and tool" permissions.** Rejected for sensitive calls:
  that is an allow rule, and belongs in the policy (ADR-0026), where it is reviewed as one.
- **Signed grant tokens handed to the agent.** Rejected for Phase A: a database row consumed
  atomically is simpler to make single-use than a token the agent carries.

## Consequences
- Migration adds `ai_execution_grants`; downgrading it means held calls are denied, the safe
  direction.
- The Approvals page shows a tool-call card with the agent, server, tool, arguments, rule and
  expiry.
- Every negative case (replay, changed arguments, another agent, the owner approving, a revoked
  approver, a tightened policy, expiry, concurrent use) is a test in slice A4.
