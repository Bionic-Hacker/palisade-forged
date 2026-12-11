# ADR-0007: The interface: in-memory session, server-decided access, honest modules

- **Status:** Accepted
- **Date:** 2026-11-27
- **Phase:** 1, Slice 6

## Context
Slices 2 to 5 built identity, tenancy, permissions, approvals and the integration registry as an
API. Slice 6 is the interface over them, in the flat, compartmented design approved in Phase 0.

A security platform's interface is part of its attack surface: where tokens live, what script
can reach, and whether the screen can mislead.

## Decision: the session in the browser
- **The access token lives in memory only,** in the session module's state, never in
  `localStorage`, `sessionStorage` or a readable cookie (lint and Semgrep ban web storage
  outright). An injected script finds nothing to steal at rest.
  - *One exception, added 2026-12-10 with the light and dark themes:* `src/lib/theme.ts` (and
    `public/theme.js`, which runs before the page draws) keep one key, `palisade-theme`, holding
    `light`, `dark` or `system`. It is not secret and says nothing about the user, and a script
    that read it would learn only a colour choice. The bans stay in force everywhere else: Semgrep
    lines in that file carry a `nosemgrep` with the reason, ESLint allows it in that file alone,
    and ESLint now also bans `window.localStorage` and `globalThis.localStorage`, which it did not
    catch before.
- **Reloads restore the session through the refresh cookie** (`__Host-`, HttpOnly, Secure,
  SameSite=Strict), which script cannot read. Refresh tokens rotate, so the interface runs at
  most one refresh at a time: reusing a spent token revokes the whole session (Slice 2).
- **A fresh access token is fetched a minute before expiry.** An authenticated call that gets a 401
  refreshes once and retries once. A second 401 means the session is over (revoked, expired, or
  the role changed) and the user signs in again with a notice saying so.
- **The MFA challenge's lifetime is tracked in the browser.** The API answers an expired challenge
  exactly like a wrong code (it reveals nothing), so the interface itself sends the user back to
  the password when the challenge has lapsed.
- **Every state-changing request carries the CSRF header**, in addition to the SameSite cookie.
- **A refresh without a cookie never counts against the refresh rate limit.** A signed-out
  browser tries a refresh on every page load; that must never throttle an office behind one
  address. A rejected cookie still counts, because guessing tokens means presenting one.

## Decision: access is the server's
- **The sidebar shows the modules the role may use** (from `/auth/me` permissions). A page the
  role cannot use redirects home. This is courtesy, not control: the API refuses every request
  the role cannot make, whatever the interface shows (Slice 3's route sweep proves it).
- **Until first-time setup is complete** (new password, MFA, recovery codes kept), the interface
  offers nothing else, matching the API, which refuses everything else.

## Decision: the screen never misleads
- **Modules not yet built say so** ("Planned", and a page explaining that nothing is shown rather
  than sample data). Nothing on screen can be mistaken for real security data.
- **Provenance is visible:** every integration shows what its data is labelled as, and whether it
  counts towards posture.
- **Loading the shell writes nothing to the audit log.** The sidebar's integrity panel shows the
  newest record and head hash (a read); full verification re-hashes the chain and is itself
  audited, so it runs only when someone asks for it.

## Decision: the build stays inside the strict CSP
- `script-src 'self'; style-src 'self'`, with no inline script, no inline HTML
  (`dangerouslySetInnerHTML` is banned) and no `data:` fonts.
- The MFA QR code is drawn as SVG rectangles from a small dependency-free library
  (`qrcode-generator`, MIT). No image URL, no third-party service; the secret never leaves the
  page.
- Verified in headless Chrome against the production build and headers: no CSP violations, and
  nothing in web storage.

## Consequences
- Phase 2 modules replace their "Planned" page with the real one; the navigation, session and
  design system stay.
- A forced sign-out (role change, MFA reset, revoked session) shows at the next request, not
  instantly. Pushing it instantly would need a server push channel, deferred until there is a
  second use for one.
