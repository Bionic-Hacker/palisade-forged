# ADR-0026: The AI policy model: versioned, immutable, default deny

- **Status:** Accepted (2026-12-30)
- **Date:** 2026-12-29
- **Phase:** AI ControlPlane, Phase A (slice A2)

## Context
The gateway (ADR-0025) needs a rule to apply to every tool call: allow it, deny it, or hold it for
a person. The rule must be something a tenant's security team writes and can read back, that an
auditor can tie to each decision, and that cannot change silently between an approval and the call
it approved (ADR-0027).

## Decision
1. **A policy is a list of rules with explicit priorities.** A rule matches on the agent (by name
   or risk tier), the MCP server, the tool, and optional argument conditions, and gives a
   decision: allow, deny or require approval. The first matching rule by priority wins. **No match
   means deny.**
2. **Argument conditions are data, not code**: equality, prefix, membership in a list, and numeric
   bounds, on named arguments of the tool's input schema. No expressions, no regular expressions
   written by tenants, no embedded language in Phase A. This keeps evaluation total, fast and easy
   to test exhaustively.
3. **Versions are immutable.** `ai_policy_versions` refuses UPDATE and DELETE by trigger. A change
   is a new draft; publishing it makes it the one active version for the tenant.
4. **Publishing needs four eyes.** A new approval action, `ai.policy_publish`, uses the existing
   engine (ADR-0005): requested by one holder of `ai:policies_manage`, approved by another holder
   of `ai:policies_publish`, never by the requester. The approval card shows the difference from
   the active version.
5. **Every decision records the version and the rule** that made it, so an auditor can rebuild
   why any call was allowed, denied or held.
6. **Enforce or observe, per rule.** A rule in observe mode records what it would have decided
   ("would deny", "would hold") and then **evaluation moves on to the next rule**, as if the observe
   rule were absent. An observe rule never decides a call: the call gets whatever the enforcing
   rules below it give, and if none matches, the default deny, which always enforces and cannot be
   set to observe. An observe rule therefore cannot let through a call that would otherwise be
   denied. Observe decisions are counted and shown separately and are never reported as blocks.
   Observe exists for rollout: run a week in observe, review, then enforce. A table-driven test
   proves that adding an observe rule anywhere in a version never changes any enforced decision.
7. **Evaluation is a pure function** (`app/ai/policy.py`): inputs are the published version, the
   agent, the server, the tool and the canonical arguments; output is the decision, the rule and
   the mode. It touches no database and no network, so it is unit-tested by tables of cases,
   including every way a rule can fail to match.
8. **Fail closed.** No published version, a version that cannot be loaded, or arguments that do not
   validate against the tool's pinned schema: deny.

## Security impact
- **A policy weakened without review:** publication needs a second person; versions cannot be
  edited; every publish is in the audit chain.
- **An approval outliving the rule that required it:** grants record the version, and the gateway
  re-checks the current version before executing (ADR-0027).
- **Ambiguous or unexpected matches:** explicit priorities, default deny, no free-form expressions.
- **Observe mode mistaken for protection:** labelled everywhere; counted apart from blocks.
- **Observe mode used as a bypass:** an observe rule only records; evaluation continues to the
  enforcing rules and the default deny, which cannot be observed.

## Alternatives considered
- **Open Policy Agent (Rego) or Cedar from the start.** Deferred: both are capable, but each adds a
  language tenants must learn and a component to run and secure. The Phase A rules are simple
  enough to express as data. Cedar is the first candidate if rules outgrow this; a later ADR would
  translate stored rules, not discard them.
- **Mutable policies with history.** Rejected: editing in place makes "which rule applied at 14:02"
  a reconstruction instead of a lookup.

## Consequences
- Migration adds `ai_policies` and `ai_policy_versions`; permissions `ai:policies_manage` and
  `ai:policies_publish` (Security Engineer).
- The interface gains Policies: drafts, the published version, a diff, and "test a call" against a
  draft before asking for approval.
