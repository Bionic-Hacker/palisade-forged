# ADR-0031: Palisade Forged roles

- **Status:** Accepted
- **Date:** 2026-11-25
- **Phase:** 1 (Palisade Forged)

## Context
Palisade Forged's specification names six roles: Administrator, Security Engineer, Security
Analyst, Vulnerability Manager, Auditor and Read-only Executive. The code inherited from
SentinelEdge had five: ADMIN, SECURITY_ENGINEER, DEVELOPER, ANALYST and VIEWER. DEVELOPER carries
SentinelEdge's object-level authorization (owners see only their own applications), which is the
best demonstration of resource-level access control in the codebase.

## Decision
Seven roles, enforced by the same route guards and the same route-table sweep:

| Role | Display name | Reads | Writes | MFA |
|---|---|---|---|---|
| ADMIN | Administrator | Everything | Users, configuration, all leads' actions | Yes |
| SECURITY_ENGINEER | Security engineer | Everything | Security configuration, investigations, risk decisions | Yes |
| ANALYST | Security analyst | Everything except the audit log and API inventory | Incidents and investigations | No |
| VULNERABILITY_MANAGER | Vulnerability manager | Everything except security operations, the audit log and API inventory | Finding status, risk acceptance on findings, exception and change requests, AI analyses | Yes |
| AUDITOR | Auditor | Everything, including the audit log and API inventory | Nothing | Yes |
| EXECUTIVE | Read-only executive (was VIEWER) | Dashboards, findings, governance, incidents | Nothing | No |
| DEVELOPER | Application owner | Their own applications only | Their own findings and requests | No |

Migration 0018 renames existing VIEWER accounts to EXECUTIVE and widens the role check.

## Security impact
- Separation of duties is unchanged: exception decisions stay with ADMIN and SECURITY_ENGINEER, and
  nobody decides their own request. The vulnerability manager accepts risk on findings only.
- Auditor and executive hold no write route; `test_authz_matrix.py` proves it for every route, and
  `test_palisade_roles.py` pins the role sets that the sweep cannot see.
- New risk: more roles can read everything. Mitigated by MFA on AUDITOR and VULNERABILITY_MANAGER.

## Alternatives considered
- Exactly six roles, dropping DEVELOPER: loses the owner-scoped access tests. Rejected for now; it
  can be removed later by migrating owners to another role.
- Mapping DEVELOPER to VULNERABILITY_MANAGER: a vulnerability manager needs to see every finding,
  so the owner scope would be wrong for it.

## Consequences
- The specification's "MFA for all roles" is not yet met: ANALYST, EXECUTIVE and DEVELOPER may sign
  in without MFA. The authenticated DAST scanner signs in as an EXECUTIVE without MFA. Revisit in
  Phase 6.
- The executive can still open raw security events; restricting it to dashboards is Phase 4 work.
