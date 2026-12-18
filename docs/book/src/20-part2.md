<div class="part" markdown="1">
<p class="part-num">Part II</p>
# Phase 1 · The secure foundation {#part-2}
<p class="part-lede">Six slices that build identity, tenancy, permissions, evidence, abuse resistance, data provenance and the interface before any security data arrives. Tagged v0.1.0.</p>
</div>

# 4 · Slice 1: the repository foundation {#ch-4}

<p class="lede">Configuration, the hardened edge and containers, least-privilege database roles, structured logging and the CI gates (PR #2).</p>

## Three database identities

If the API connected to PostgreSQL as the schema owner, any SQL injection or code-execution bug would inherit the power to drop tables, rewrite the audit log or switch off row-level security. Slice 1 therefore creates three identities, each with one job (ADR-0002).

| Identity | Can | Cannot | Used by |
|---|---|---|---|
| Admin (`POSTGRES_USER`) | Create roles and the schema | — | `db/bootstrap-roles.sh`, once |
| `palisade_migrator` | Own and change the `palisade` schema | Create roles or databases; bypass row-level security | The one-shot `migrate` container |
| `palisade_app` | Exactly the per-table privileges migrations grant it | DDL; bypass row-level security; create in `public` | The API and the worker |
{: .caption="Table 4.1 · Database roles"}

The same bootstrap script runs locally, in CI and in the test wrapper, and will run in AWS. Grants are explicit per table. A privilege-matrix test compares the app role's real grants with a hand-written expected table, so any migration that adds a table must add its grants to the test in the same change. The app role also carries `statement_timeout = 15s` and `idle_in_transaction_session_timeout = 30s`.

## The hardened edge and containers

- **nginx** serves the SPA and proxies `/api/*` with a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`, no inline script or style), HSTS, a Host allow-list, and cross-origin isolation (COOP `same-origin`, COEP `require-corp`). It does not advertise its version.
- **Containers** run as non-root users with read-only root filesystems, no Linux capabilities and `no-new-privileges`. The database sits on an internal network with no route out and no published port. The web and API ports bind to `127.0.0.1` only.
- **Every route declares who may call it**: a route with no access declaration fails the build.

`scripts/verify-hardening.sh` checks all of this against the running stack and is run by the owner and by CI.

## Found in the owner's check

Two problems reached the owner's machine that no automated gate saw: the default host ports clashed with SentinelEdge (both use 8080 and 8000), and a failed first start could leave a container half-configured. The fixes: `PALISADE_WEB_PORT` and `PALISADE_API_PORT` settings, and a start-up diagnosis that says why `make dev` failed (Runbook R9).

# 5 · Slice 2: identity, tenancy and the audit chain {#ch-5}

<p class="lede">Argon2id and mandatory TOTP, rotating refresh tokens, multi-tenancy enforced by PostgreSQL, and a per-tenant hash-chained audit log (PR #16).</p>

## Identity

- **Passwords** are hashed with Argon2id; an account locks after 5 failed sign-ins.
- **MFA (TOTP) is required for every role.** A new account signs in with a one-time password, must choose its own password and enrol an authenticator before anything else is reachable, and is shown its recovery codes once.
- **Sessions**: short-lived JWT access tokens (10 minutes) with a two-slot signing key for rotation, and opaque refresh tokens that rotate on every use. Presenting a refresh token that has already been spent revokes the whole session: the classic sign of a stolen token.

## Tenancy with row-level security

Tenancy affects every table and every query, so it is cheap only if it exists from the first table. A tenant filter written into every query works until one query forgets it; the isolation has to hold even when application code is wrong (ADR-0003).

- One database and shared schema, with `tenant_id` on every tenant-scoped table and one policy per table:
  `USING (tenant_id = palisade.current_tenant()) WITH CHECK (tenant_id = palisade.current_tenant())`.
- The bound tenant is a **transaction-local setting**, re-applied at the start of every transaction, so a pooled connection never carries one request's tenant into the next.
- **Fail closed**: with no tenant bound, every policy is false; reads return nothing and writes are refused.
- The runtime role cannot bypass it (`NOBYPASSRLS`, not the owner).
- Sign-in, the one lookup that precedes knowing the tenant, goes through `palisade.login_lookup(email)`, a `SECURITY DEFINER` function with a pinned `search_path` that returns only the user and tenant IDs.
- Tenants are provisioned by the schema owner (`make create-tenant`); the app role may only read the `tenants` table.

A test fails the build if any table with a `tenant_id` lacks the policy. Others prove fail-closed reads and writes, refused cross-tenant reads and writes, a forged `tid` claim refused, and an edited refresh-token prefix refused.

## The audit chain

Every security-relevant event is recorded in the tenant's own audit log. Each record stores the hash of its predecessor; a record's hash covers its canonical content and that previous hash, starting from a genesis of 64 zeros. The table is append-only by grant and by trigger. `make verify-audit` re-hashes every tenant's chain and names the first record that no longer verifies. Each tenant has its own chain and its own advisory lock, so tenants never wait on each other; events before any tenant is known (a sign-in for an unknown email) go to a reserved **platform** tenant.

## Found in the owner's check

Upgrading from a Slice 1 `.env` left a stale database volume behind. The fix: `make dev` now runs `make env-check`, which refuses to start with a `.env` from an older slice (one missing secrets the new slice requires) and says what to add.

# 6 · Slice 3: permissions, not roles {#ch-6}

<p class="lede">Six roles mapped to 23 permissions in one reviewed table, and every route tested as every role (PR #17).</p>

Role lists on routes do not scale: "who may approve a risk exception?" ends up spread across routers, and adding a role means editing every route (ADR-0004). From Slice 3:

- **Routes name a permission, never a role** (`require_permission(Permission.USERS_MANAGE)`), in `<domain>:<action>` form.
- **One table maps the six roles to permissions** (`ROLE_PERMISSIONS`). It covers the whole planned surface, including domains whose endpoints arrive later, so it can be reviewed as a design. It is published as the permission matrix (Appendix C), generated from the code; a test fails if the two disagree.
- Objects outside the caller's reach answer **404, not 403**, so IDs cannot be probed (OWASP API1).
- The role is read from the database on every request and never put in the token, so a role change applies at once and ends the user's sessions.
- **Rules the matrix must keep are tests**: Auditor and Executive hold no state-changing permission; no role both requests and approves a risk exception; account management belongs to the Administrator alone and is its only write; endpoint response belongs to the Security Engineer alone; every permission is held by someone.
- **The route sweep** calls every guarded route as each of the six roles: exactly the roles without the permission get 403, and each refusal is audited.
- A Semgrep rule (`palisade-authorization-by-role`) fails the pipeline if code compares a caller's role.

# 7 · Slice 4: rate limits and four-eyes approvals {#ch-7}

<p class="lede">Failure-based limits against spraying and guessing, and a second person for the actions an intruder wants most (PR #18).</p>

## Rate limits

Account lockout stops guessing one password; it does not stop one address trying a common password against every account. Limits are **fixed windows counted in PostgreSQL** with one atomic upsert per count, so every replica shares the count and the lab needs no extra service (ADR-0005). Sign-in counts **failures, not attempts**: an office behind one NAT address is never throttled for signing in, only for failing. A used-up limit refuses before the password is checked, so a throttled attacker costs no Argon2 work.

| Rule | Counts | Default limit | Window |
|---|---|---|---|
| `login.ip` | Failed sign-ins from one address | 50 | 5 min |
| `login.account` | Failed sign-ins to one email | 10 | 5 min |
| `mfa.ip` | Failed MFA codes from one address | 30 | 5 min |
| `refresh.ip` | Failed refreshes from one address | 30 | 5 min |
| `api.user` | Authenticated requests per account | 600 | 1 min |
{: .caption="Table 7.1 · Rate limits"}

Buckets are stored as an HMAC of the subject, never the address or email. Refusals are audited once per window, so hammering a limit cannot flood the audit log.

## Four-eyes approvals

Asking is not doing. A gated action returns `202 Accepted` with an approval request; a *different* person holding the approving permission approves it (which performs the action) or rejects it. The rules: nobody decides their own request or a request about their own account; one open request per action and target; requests are visible only to those who could decide them; and approval re-checks everything at the moment of execution. The database holds the line too: a CHECK refuses a decision recorded by the requester, a trigger freezes decided requests, and the app role can update only the five decision columns.

The first gated actions are **granting account management** and **removing an account manager's MFA** (the classic help-desk takeover). Because promotion needs a second administrator, the first administrators come from the CLI (`make create-admin`): the audited break-glass path.

## Found in CI

The first push failed Bandit (B608) and Semgrep: the rate-limit SQL was assembled with f-strings. The values were bound parameters, so nothing was injectable, but the statements were rewritten as literals so the scanners and a reviewer can see that at a glance. The local gate had piped Bandit's output through `tail`, hiding its exit code; that invocation was fixed.

# 8 · Slice 5: provenance and the integration registry {#ch-8}

<p class="lede">Every record says where it came from, and connecting a tool cannot leak its credential or turn the server into a port scanner (PR #19).</p>

## Provenance labels

| Label | Meaning | Names an integration | Counts towards posture |
|---|---|---|---|
| `LIVE` | From a connected tool | Always | Yes |
| `IMPORTED` | From a tool's export file | Always | Yes |
| `MANUAL` | Entered by a person | Never | No |
| `SIMULATED` | From a simulator or simulated connector | Never | No |
| `DEMO` | Seed data | Never | No |
{: .caption="Table 8.1 · Provenance labels (ADR-0006)"}

The rule is enforced three times: in code, by a CHECK constraint on every labelled table, and by a test that scans the metadata. The source integration is a composite `(tenant_id, id)` foreign key, because PostgreSQL checks foreign keys without row-level security: a plain key would let a row point at another tenant's integration.

## The registry

A reviewed **connector catalog** in code lists the free tools, how their data arrives (pull, push or file import) and how their health is known. A tenant connects **integrations**, instances of a connector, each with its own address, credential, mode and health.

- **Credentials are write-only**: sealed with Fernet under a key derived by HKDF from the deployment key, bound by HMAC to the integration and tenant (a ciphertext copied to another row does not open), never returned or logged (only a keyed fingerprint), and destroyed on disconnect. **Changing the address destroys the credential.**
- **The health probe is built against SSRF**: https only (http only in the local lab), no user path; every resolved address vetted, with link-local and cloud metadata ranges always refused; the connection pinned to the vetted IP; no redirects; capped time and size; no credential sent; its own budget of 30 probes per user per 5 minutes.
- **Blinding the monitoring needs two engineers**: pausing or disconnecting a `LIVE` integration goes through approval.
- **Integrations are never deleted**; `DISCONNECTED` is final, so data keeps a valid provenance reference.
- A `SIMULATED` integration makes no network call, which makes the lab demonstrable without any tool installed.

## Found in CI

A Semgrep registry rule flagged the plain-HTTP connection pool used for the lab-only http probe path. The path stayed (lab tools often lack TLS) with a documented suppression and a test that proves production refuses it.

# 9 · Slice 6: the interface {#ch-9}

<p class="lede">Sign-in with MFA and first-time setup, the compartmented shell filtered by role, and the first working pages, inside the strict CSP (PR #20).</p>

- **The access token lives in memory only**, never in web storage or a readable cookie; lint and Semgrep ban web storage outright. (One exception came later, with the light and dark themes: a single key holding the colour choice, in one file; ADR-0007 records why.) Reloads restore the session through the `__Host-` refresh cookie (HttpOnly, Secure, SameSite=Strict). The interface runs at most one refresh at a time, because reusing a spent token revokes the session.
- **Access is the server's**: the sidebar shows what the role may use, but the API refuses every request the role cannot make, whatever the screen shows.
- **The screen never misleads**: modules not yet built say "Planned" and show no sample data; every integration shows what its data is labelled as.
- **The build stays inside the CSP**: no inline script or HTML (`dangerouslySetInnerHTML` is banned); the MFA QR code is drawn as SVG from a small dependency-free library, so the secret never leaves the page.

A headless-browser walk-through against the production build and headers confirmed no CSP violations and nothing in web storage.

## The look, revised

In December 2026 the owner replaced the original graphite-and-brass design with colours chosen to say strength, fortification, luxury, wisdom, security and legacy, laid out like the RMM and endpoint consoles an MSP's engineers already use every day. Surfaces are obsidian teal in dark mode and a soft off-white in light mode; the sidebar is midnight verdigris in both; gold and polished bronze mark the logo, the selected page and the one primary action; brushed nickel draws the outlines. Content sits on cards with rounded corners and no shadows, and text runs two steps larger than the first design (16px body text; every fixed size up 2px), at the owner's request, for reading at a desk all day. The sidebar's sections fold away, and the page's key figures sit on cards of their own.

Risk keeps its own colours, chosen by the owner and always shown with their word: critical and high are red (critical as a solid chip, high as an outlined one, so the two still read apart), medium is yellow, low is light gray, and anything good (on time, nothing overdue, an agent checking in) is green. A finding scored by CVSS but given no severity by its tool takes the band its score falls in (FIRST's bands: 9.0 and up critical, 7.0 high, 4.0 medium, 0.1 low). Deadlines read red once overdue, yellow in their last three days and green while on track.

Gold is too light to read as text on white, so in light mode it stays a fill or an outline, and gold-coloured text uses a deep bronze. `src/theme.test.ts` checks every text colour against every surface in both themes, the sidebar's colours against the sidebar, and the text on gold buttons and on solid red chips, all at WCAG AA (4.5:1). The change removed the one exception the old palette carried (red on the selected-row colour). A folded sidebar section uses the HTML `hidden` attribute rather than a CSS class, so screen readers skip its links too; a test checks it.

Command Overview became a dashboard in the same pass: headline figures (open findings, overdue, in CISA KEV, due within seven days, hosts active, on-time rate), a gauge of deadlines met on time against a 90% target, rings of open findings by severity and of hosts by agent status, findings opened and fixed week by week (as lines or as bars, the viewer's choice), open findings by deadline, the hosts with the most open findings, and alerts in the last 24 hours. The report charts follow a period chosen on the page (this month, last month, the last 90 days). Every chart reads endpoints the other pages already use, and each one loads only for a role that may read its data: an executive's dashboard asks for the report and nothing else, and a test proves it.

The charts are drawn as SVG from the theme's tokens rather than with a chart library: nothing new in the supply chain, nothing inline for the strict CSP to refuse, and every colour follows the two themes. Each chart also says what it shows in words, through an accessible name, a legend with the numbers, or a table for screen readers, so shape and colour are never the only way to read it. Chart marks that carry no words use a true yellow for medium and a light gray for low; text keeps the darker shades it needs to be read on white.

The list pages followed: Vulnerabilities (both views), Assets and Detections each gained a toolbar and paging. Paging uses the API's own `limit` and `offset`, so a list of thousands loads a page at a time instead of the first 200 alone; the remediation groups gained an `offset` to match. A page of 25, 50, 100 or 200 rows starts again at page one whenever a search or filter changes, so a narrower list never opens on a page that no longer exists. A Columns menu hides optional columns (the ones that identify a row, such as the CVE, the host or the alert, always show), and an export downloads the rows on screen, with the columns on screen, as CSV.

The export treats every cell as data from a monitored system, because it is. A host, package or alert title beginning with `=`, `+`, `-`, `@`, a tab or a carriage return would run as a formula when the file is opened in Excel or Sheets (CSV injection, in OWASP's terms), so such a cell is written with a leading apostrophe; a test exports a host named `=cmd|' /C calc'!A0` and checks it arrives as text. Page size and column choices last for the visit: nothing goes into browser storage (ADR-0007). Each column checkbox is named "Show the … column", so a screen reader never hears two controls called "Severity" or "Source" on one page; the tests caught that clash.

The book followed the interface a week later. Its cover is the dark canvas with a verdigris band, the part pages are the sidebar's verdigris with gold kickers, the shield is gold, and the printed pages take the light theme's values: verdigris headings, a bronze rule under each chapter title and the contents, deep bronze for links, page numbers and third-level headings, nickel running heads, and verdigris-tinted tables, code and callouts. The two architecture diagrams were recoloured to match. The same rule applies as on screen: gold is never text on white. Every text colour in the book was checked against its background and passes WCAG AA, the lowest being nickel running heads at 5.7:1 (`docs/book/book.css` lists the palette and where each value comes from).

# 10 · The Phase 1 exit review {#ch-10}

<p class="lede">Every gate re-run on <code>main</code> for the review, not carried over from the slices (2026-11-27).</p>

| Gate | Result on `main` |
|---|---|
| Backend tests (real PostgreSQL) | 464 passed, 98.1% coverage (gate 90%); 265 security-marked |
| Frontend tests | 31 passed |
| Ruff, mypy strict, ESLint, TypeScript strict | Clean |
| Bandit, Semgrep (13 project rules, each tested) | No findings |
| pip-audit, npm audit | None found |
| Gitleaks (full history) | Clean |
| Platform smoke · identity smoke · hardening | 18 · 75 · 19 checks pass |
| Browser (headless Chrome, production build) | 22 checks pass; no CSP violations; nothing in web storage |
{: .caption="Table 10.1 · Phase 1 evidence"}

**The tests are known to catch failures.** Protections were broken on purpose: permission enforcement turned off, a route re-permissioned, a write permission given to the Executive role, each rate limit disabled, self-approval allowed, an administrator's MFA reset allowed to skip approval, the metadata address unblocked, a credential kept after an address change. Every break was caught. One (following redirects) was missed at first because the mutation was too narrow; with both redirect settings flipped, the test caught it.

The review listed the gaps carried forward. The first three became Phase 2, Slice 1; the fourth became Slice 4.

| Gap | Answer |
|---|---|
| The MFA encryption key could not be rotated | Two-slot keys and `rotate-keys` (Chapter 11) |
| No image scanning, SBOM or signing | Trivy and CycloneDX in CI (Chapter 11); signing with the AWS deployment |
| No backup and restore | Encrypted, verified, restore-tested backups (Chapter 11) |
| Palisade's own audit log not forwarded | Audit trail into Wazuh (Chapter 14) |
| Health checks reachability only | Authenticated checks with each connector (Chapter 12) |
| Push connectors cannot send yet | Ingest tokens with ingestion (planned) |
{: .caption="Table 10.2 · Phase 1 gaps and where they were closed"}
