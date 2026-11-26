# ADR-0004: Routes declare permissions; one table maps roles to permissions

- **Status:** Accepted
- **Date:** 2026-11-26
- **Phase:** 1, Slice 3

## Context
Slice 2 guarded routes with role lists (`require_roles(ADMINISTRATOR, AUDITOR)`). That works for a
handful of endpoints. It does not scale to the Phase 1-3 surface: assets, scans, findings, risk
exceptions, alerts, cases, response actions, reports. With role lists, "who may approve a risk
exception?" has no single answer; it is spread across routers. A reviewer, an auditor or a
customer's security team cannot check it without reading every route. Adding a role means editing
every route, and one missed edit is a privilege bug.

## Decision
- **Routes name a permission, never a role.** `Depends(require_permission(Permission.USERS_MANAGE))`.
  Permissions are `<domain>:<action>` (`exceptions:approve`). Actions named `read`, `verify` or
  `export` change nothing; every other action changes state.
- **One table maps the six roles to permissions:** `ROLE_PERMISSIONS` in
  `backend/app/security/permissions.py`. It covers the whole planned surface now, including domains
  whose endpoints arrive later, so the matrix can be reviewed as a design rather than discovered.
  It is published as [`docs/security/permission-matrix.md`](../security/permission-matrix.md),
  generated from the code (`make permissions-matrix`). A test fails if the two disagree.
- **Object-level checks ask the principal** (`principal.can(Permission.USERS_READ)`) and
  answer 404, not 403, for objects outside the caller's reach (OWASP API1).
- **The role is read from the database on every request**, as in Slice 2. Permissions are never
  put in the token, so a role change applies at once (and also ends the user's sessions).
- **`/auth/me` lists the caller's permissions** so the interface can hide what the user cannot do.
  This is display only: the server checks every request.
- **Rules the matrix must keep are tests**, not conventions:
  - read-only roles (Auditor, Executive) hold no state-changing permission;
  - no role both requests and approves a risk exception;
  - account management (`users:manage`) belongs to the Administrator alone, and is the
    Administrator's only state-changing permission;
  - endpoint response actions belong to the Security Engineer alone;
  - holding any permission in a domain implies holding its `read`;
  - every permission is held by someone; an unknown role holds nothing.
- **The route sweep** calls every permission-guarded route as each of the six roles. Exactly the
  roles without the permission get 403 (each refusal is audited). The others get past
  authorization. A reviewed snapshot pins every route's declared access, so re-permissioning an
  endpoint is a visible diff.
- **Semgrep rule `palisade-authorization-by-role`** fails the pipeline if code compares the
  caller's role (`principal.user.role == ...`) or reintroduces `require_roles`.
- **The last-administrator guard is defined by permission:** at least one active account holding
  `users:manage` must remain.

## Consequences
- Answering "who can do X?" means reading one row of one table. That is what an access review,
  a SOC 2 control test or a customer questionnaire asks for.
- Adding a seventh role, or splitting one, is a change to one table, and the invariants and the
  sweep check it automatically.
- Separation of duties is a property the build checks, not a promise.
- Roles stay fixed in code for now. Per-tenant custom roles (an enterprise feature) would turn the
  table into data. The permission names, the `require_permission` boundary and the sweep stay as
  they are; only the source of the mapping changes. That is deferred until a tenant needs it.
- The Auditor can now list accounts (`users:read`), which an access review needs. Changing them
  still requires `users:manage`.
