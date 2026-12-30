# ADR-0029: MSP delegated access across customer tenants

- **Status:** Accepted (2026-12-30)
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
2. **The customer consents to its operator first.** An operator can serve a customer only after
   that customer's own Administrator accepts the link, in the customer tenant, once; the
   acceptance and any later withdrawal are recorded in both tenants' audit chains. Withdrawing it
   ends every delegation at once. A tenant the operator provisions itself (item 7) records who at
   the customer accepted on the customer's behalf, and that person becomes its first
   Administrator.
3. **Delegations, not shared accounts.** An operator user acts in a customer tenant only through a
   *delegation*: operator user, customer tenant, a role, a reason and an expiry (at most 90 days,
   renewable). The role is one of the existing six **except Administrator**: a delegation can never
   carry the customer's Administrator role, so no operator user can create, change or hide
   delegations, change the customer's users, or withdraw the customer's consent. Delegations are
   managed only from the operator tenant and are read-only to anyone acting under one. The
   customer's own Administrator can see and revoke every delegation at any time. Creating one is
   four-eyes in the operator tenant and is recorded in both tenants' audit chains.
4. **One tenant at a time.** An operator user chooses a customer; the session binds that customer's
   tenant exactly as a normal sign-in does. RLS, permissions and audit work unchanged, and audit
   records name the operator user and the delegation they acted under. There is no query across
   tenants inside the application.
5. **Views across customers are built from per-tenant reads.** An MSP overview (open findings,
   overdue deadlines, AI denials per customer) is computed by visiting each delegated tenant in
   turn under its own binding, never by a query that bypasses RLS.
6. **Single sign-on for the operator's staff** (OIDC first, SAML later), so an MSP's joiners and
   leavers are handled in its identity provider. Palisade checks the token's `amr` or `acr` claim
   and refuses an operator sign-in that does not show multi-factor authentication. Local accounts with MFA remain for customers
   without one.
7. **Tenant lifecycle.** Provisioning creates a customer tenant from the operator tenant;
   offboarding exports the customer's data and then deletes it, both recorded.
8. **Usage counters per customer** (managed assets, registered agents, gateway calls) so an MSP can
   bill its own customers; counting starts before any pricing is set.

## Security impact
- **An MSP engineer reaching a customer they do not serve:** only through a delegation, under a
  link the customer accepted, visible to and revocable by the customer, with an expiry.
- **An operator hiding its own access:** delegations never carry the customer's Administrator role
  and are read-only to anyone acting under one.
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
- New tables (`operator_tenants`, `operator_links` for the customer's consent, `delegations`) and a session that records the delegation; a
  tenant switcher in the interface for operator users.
- Each slice of Phase M gets its own PR: delegations, SSO, provisioning and offboarding, usage
  counters.
