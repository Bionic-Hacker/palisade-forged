# ADR-0023: Scans under approval

- Status: Accepted
- Date: 2026-12-18
- Slice: Phase 3, Slice 3

## Context
Until now Palisade only read Greenbone's finished reports, as a read-only Observer (ADR-0017). A
scan ran only when someone started it in Greenbone, so a fix could not be proven until the next
scan somebody remembered to run. The roadmap's next slice is Palisade starting and scheduling
scans itself.

Starting a scan is an action on the network: it sends traffic to every host in its target, can
upset fragile devices, and, aimed at the wrong range, scans machines the organisation does not
own. It also breaks one of Palisade's core security properties (TB4): every tool account
Palisade holds is read-only, so a stolen Palisade can read findings but change nothing.

## Decision: a scan runs only inside an approved scope
A **scan scope** names the networks Palisade may scan for one Greenbone integration, the
addresses to leave out, the hours scans may run (days of the week, a start and end time, a time
zone), and optionally how often to scan the whole scope on its own.

- **Four eyes on every scope.** A Security Engineer proposes a scope, or a change to one; a
  second person holding `scans:configure` approves it, through the approvals of ADR-0005
  (action `scan.scope`). The approver sees the whole scope, and approval re-checks it. Nobody
  approves their own.
- **The database holds the line too.** A scope row can only exist with an approval request that
  was approved by someone else for exactly that scope: a deferred constraint trigger checks it
  at commit, so even the app role cannot insert a scope nobody approved. A scope is never edited:
  a change is a new scope that replaces the old one. A change can be proposed only while no scan
  in the scope is queued or running, and approval checks that again, so approving a change never
  stops or cancels a scan someone started. A scan's targets must lie inside its scope's
  networks; a trigger checks that with PostgreSQL's own `<<=`.
- **Retiring is immediate.** Reducing what Palisade may scan never needs a second person: an
  engineer whose scan is hurting a network must be able to stop it now. Retiring a scope cancels
  its queued scans and stops a running one.
- **Limits.** At most 65,536 addresses in a scope; never loopback, link-local (cloud metadata),
  multicast or reserved addresses; public addresses only when `PALISADE_SCAN_ALLOW_PUBLIC` is
  set, because scanning hosts you do not own can be unlawful. One scan runs per integration at a
  time; the others wait their turn.

## Decision: scans are started by the worker, with a second, scan-only account
- A person with `scans:run` (Security Engineer, Vulnerability Manager) asks for a scan of a
  scope, or of part of it. The request is queued. The **worker** starts it when the scope's hours
  allow, polls it, and stops it when the hours end or someone cancels it. The API never talks to
  Greenbone to scan.
- The worker signs in to Greenbone as a **second account**, `palisade-scanner`, whose Greenbone
  role allows only what starting a scan needs: create a target and a task, start, stop and read
  its own tasks, and name the Observer on them (`modify_task`); it can read the built-in scan
  configuration, scanner and port list. It cannot delete anything, manage users, change scanners
  or read other people's tasks. `make greenbone` creates the role and the account and checks
  them by signing in.
- **The API cannot read that login.** It is sealed under a key only the worker holds
  (`PALISADE_SCAN_CREDENTIAL_KEY`, from `make scan-key`), and it is set from the command line in
  the worker's container (`make scan-login`), never through the web interface. A stolen API can
  queue a scan inside an approved scope, which is what `scans:run` already allows, but it cannot
  sign in to Greenbone as the scanner. The reading account stays an Observer, exactly as before.
- Each scan creates its own target and task in Greenbone, named `Palisade <scope>: <run>`, with
  the scope's exclusions as the target's excluded hosts, Greenbone's "Full and fast" configuration
  and "All IANA assigned TCP" port list (settings can name others). The Observer is named on the
  task afterwards (gvmd ignores observers inside `create_task`), so the next sync reads the
  report exactly as it reads any other. Nothing about how findings open or resolve changes.

## Decision: simulated integrations scan too
A simulated Greenbone integration accepts scopes and scans: a scan starts at once and finishes on
the next pass, and touches no network. Demos and the interface work without a lab.

## Consequences
- TB4 changes from "every tool account is read-only" to "every tool account the API can use is
  read-only; the worker holds one scan-only account, for scans inside an approved scope".
- An owner sets up the scan account once: `make greenbone` (creates it), `make scan-key`, then
  `make scan-login`. Without the key or the login, scans stay queued and say why.
- Greenbone keeps every task Palisade created, so its history stays in Greenbone too. Cleaning
  them up would need delete rights, which the scan account deliberately lacks.
- Rotating the scan key means setting the scan login again (there is no previous-key fallback).
- Rescan to verify (one host, after a fix) builds on this: a scan of a single address in its
  scope.
