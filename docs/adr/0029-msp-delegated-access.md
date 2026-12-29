# ADR-0029: MSP delegated access across customer tenants

- **Status:** Proposed
- **Date:** 2026-12-29
- **Phase:** Commercial foundation, Phase M (after AI slice A2; timing confirmed then)

## Context
Every user belongs to exactly one tenant (ADR-0003), and RLS keeps each tenant's data apart. That
is right for isolation, but a managed service provider runs many customers. Today its engineers
would need one account per customer, with separate passwords, MFA and audit trails, and no view
across customers. That is the single largest obstacle to an MSP adopting Palisade Forged, larger
than any missing feature, and it must be designed before AI tables multiply so nothing assumes one
organization.

## Decision
1. **Two kinds of tenant.** A *customer* tenant holds data, as every tenant does today. An
   *operator* tenant represents an MSP: it holds the MSP's own users and the list of customers it
   serves, and no security data of its own. A customer has at most one operator.
2. **Delegations, not shared accounts.** An operator user acts in a customer tenant only through a
   *delegation*: operator user, customer tenant, a role from the existing six, a reason and an
   expiry. The customer's own administrator can see and revoke every delegation. Creating one is
   four-eyes in the operator tenant and is recorded in both tenants' audit chains.
3. **One tenant at a time.** An operator user chooses a customer; the session binds that customer's
   tenant exactly as a normal sign-in does. RLS, permissions and audit work unchanged, and audit
   records name the operator user and the delegation they acted under. There is no query across
   tenants inside the application.
4. **Views across customers are built from per-tenant reads.** An MSP overview (open findings,
   overdue deadlines, AI denials per customer) is computed by visiting each delegated tenant in
   turn under its own binding, never by a query that bypasses RLS.
5. **Single sign-on for the operator's staff** (OIDC first, SAML later), so an MSP's joiners and
   leavers are handled in its identity provider. Local accounts with MFA remain for customers
   without one.
6. **Tenant lifecycle.** Provisioning creates a customer tenant from the operator tenant;
   offboarding exports the customer's data and then deletes it, both recorded.
7. **Usage counters per customer** (managed assets, registered agents, gateway calls) so an MSP can
   bill its own customers; counting starts before any pricing is set.

## Security impact
- **An MSP engineer reaching a customer they do not serve:** only through a delegation, visible to
  and revocable by the customer, with an expiry.
- **Cross-tenant leakage in MSP views:** no RLS bypass; each tenant read under its own binding.
- **Attribution:** every action in a customer tenant names the operator user and delegation.
- New risk: an operator account is a key to many customers. Mitigated by SSO with MFA required,
  delegation expiry, four-eyes on creating delegations, and alerts in Wazuh on delegation changes.

## Alternatives considered
- **A super-user role across all tenants.** Rejected: it defeats RLS and is the account an
  attacker most wants.
- **One user in many tenants with one session.** Rejected: blurs which tenant a request is for,
  the very ambiguity RLS was built to remove.

## Consequences
- New tables (`operator_tenants`, `delegations`) and a session that records the delegation; a
  tenant switcher in the interface for operator users.
- Each slice of Phase M gets its own PR: delegations, SSO, provisioning and offboarding, usage
  counters.
