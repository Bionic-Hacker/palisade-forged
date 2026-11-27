# ADR-0005: Rate limits in PostgreSQL, and four-eyes approvals for high-risk actions

- **Status:** Accepted
- **Date:** 2026-11-27
- **Phase:** 1, Slice 4

## Context
Slice 2 locks an account after 5 failed sign-ins. That stops guessing one password. It does not
stop one address trying a common password against every account (password spraying). It does
not stop someone working through MFA challenges or hammering the refresh endpoint. And nothing
limits what a stolen access token can pull before it expires.

Some actions are dangerous enough that one person should not be able to take them alone, however
trusted. The two in the platform today:
- granting account management (the keys to every other account);
- removing the MFA of an account manager (the classic help-desk takeover: talk support into
  clearing MFA, then reset the password).

Phase 2 adds more of these: endpoint response actions and risk acceptance.

## Decision: rate limits
- **Fixed windows counted in PostgreSQL**, one atomic `INSERT ... ON CONFLICT DO UPDATE ...
  RETURNING` per count, on its own short transaction. Every API replica shares the count and the
  lab runs no extra service ($0). Window boundaries come from the database clock, so replicas
  agree. At enterprise scale the `RateLimiter` interface moves to Redis or a gateway without
  touching the callers.
- **Sign-in counts failures, not attempts.** An office behind one NAT address signing in all day
  is never throttled; spraying from it is. A used-up limit refuses *before* the password or code is
  checked, so a throttled attacker costs no Argon2 or TOTP work, and the right password does not
  help.

| Rule | Counts | Limit (default) | Window |
|---|---|---|---|
| `login.ip` | failed sign-ins from one address | 50 | 5 min |
| `login.account` | failed sign-ins to one email (existing or not) | 10 | 5 min |
| `mfa.ip` | failed MFA codes from one address | 30 | 5 min |
| `refresh.ip` | failed refreshes from one address | 30 | 5 min |
| `api.user` | authenticated requests per account | 600 | 1 min |

- Limits are settings with lower bounds: they can be tuned, never switched off.
- **429 with `Retry-After`**, in the standard error envelope. A throttled refresh keeps the
  refresh cookie: being throttled is not being signed out.
- **No personal data at rest:** a bucket is the rule plus an HMAC-SHA256 of the subject, keyed
  with a secret derived from the signing key. The table cannot be read back into addresses or
  emails, and buckets mean nothing in another deployment. The table is the one tenant-less table
  besides `tenants`, because sign-in is limited before the tenant is known. It is not readable
  through the API.
- **Refusals are audited once per window**, when the limit is first reached. An attacker
  hammering a limit cannot flood the audit log, which would be a second denial of service.
  Sign-in refusals go to the platform tenant's chain; API refusals to the user's own tenant.
- Stale windows are pruned whenever a bucket starts a new window: no scheduler needed.

## Decision: four-eyes approvals
- **Asking is not doing.** A gated action returns `202 Accepted` with an approval request.
  A *different* person holding the policy's approving permission approves it (which performs the
  action) or rejects it with a note. The request expires after 24 hours by default.
- **Policies are data** (`POLICIES` in `app/services/approvals.py`). Each names the action, the
  permission needed to request it and the permission needed to approve it. Each has an
  executor. Phase 2 domains add a policy and an executor; the workflow, API and tests stay.
- **The rules:**
  - nobody decides their own request;
  - nobody decides a request about their own account (no approving your own promotion, or your
    own MFA removal);
  - one open request per action and target;
  - requests are visible only to the requester and to people who could decide them (404
    otherwise, so IDs cannot be probed);
  - approval re-checks everything at the moment of execution. The requester must still be
    active and still hold the requesting permission, and the target must still be in the state
    the request was made against. Otherwise the request closes as `FAILED` and nothing changes.
    The action, its audit record and the closed request commit together or not at all.
- **The database holds the line too:**
  - a CHECK constraint refuses any decision recorded by the requester;
  - a trigger freezes a decided request and refuses any edit to what was asked for;
  - the app role can insert requests and update only the five decision columns, never delete
    one;
  - row-level security confines requests to their tenant.
- **Bootstrapping:** a new account cannot start as an administrator through the API (409 with
  guidance), and promotion needs a second administrator. So the first administrators come from
  the CLI (`make create-admin`). The CLI is the audited break-glass path, and it requires shell
  access to the host.

## Consequences
- A lab with a single administrator cannot promote anyone or reset that administrator's MFA
  through the API. That is intended: the lab creates a second administrator with the CLI, the
  same way an enterprise keeps two named owners.
- Every authenticated request now costs one extra short database transaction (the counter). That
  is acceptable at lab and mid scale; at high scale it moves to Redis or the gateway (see above).
- Approval requests are permanent records, alongside the audit log.
