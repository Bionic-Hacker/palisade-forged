<div class="part" markdown="1">
<p class="part-num">Part VI</p>
# Looking forward {#part-5}
<p class="part-lede">What comes next, and the limits this volume leaves open.</p>
</div>

# 21 · Next slices and open gaps {#ch-21}

## Phase 3, after Slice 1

Phase 2 ended with findings that carry deadlines, an accountable way to carry risk, and a monthly report; the evidence for each control is in `docs/phase-2-exit-review.md`. Phase 3's first slice (Chapter 20) adds Greenbone's scans as a second source of vulnerability findings, read-only, CVE by CVE. The slices after it:

- **Results without a CVE.** Weak ciphers, default logins and exposed management pages, which Greenbone finds and Slice 1 only counts, with a deadline policy of their own.
- **Scans under approval.** An approved scan scope (which networks, which hours), and Palisade starting and scheduling scans within it, with four eyes on any change to the scope.
- **Rescan to verify.** After a fix, a rescan of just that host, so a finding can be closed on proof the same day rather than at the next scheduled scan.

In a cloud deployment the platform runs in AWS, but a network scanner has to sit where it can reach the hosts it scans, so the design keeps Greenbone's scanner separable from its manager: a sensor in each network, connecting back over a pinned link, as commercial scanners do. The connector does not change.

Phase 0's priority and SLA model (P1 to P5, 7 to 180 days) was replaced in Slice 6 by CISA BOD 26-04's deadlines (Chapter 16).

## Dependency upkeep before Phase 3

Before Phase 3 began, the Dependabot backlog, some of it from Phase 1, was cleared in one change, re-resolved against current releases rather than replayed from stale pull requests: 26 runtime and 25 development Python packages (FastAPI 0.165, cryptography 51, SQLAlchemy 2.1.9), React 19.3.1 and the frontend build and test tooling, and two GitHub Actions. ESLint 10 and TypeScript 7 stay held back, as Dependabot's configuration records, until the lint plugins support them. Dependabot now leaves PostgreSQL's major version alone, because that version follows Amazon RDS and moves with `make upgrade-db` (Chapter 19).

The update broke one test, and the break was worth more than the fix. The tenant-isolation test that edits a refresh token's tenant prefix began to get 200 instead of 401. Tried directly, the server refused the edited token and accepted the genuine one: Palisade was right. The new test client files a sign-in's cookie under its own domain, so the test's `cookies.set()` added the edited token beside the genuine one rather than replacing it, and the server read the genuine one. The test now clears the cookie jar, sets the one token, and asserts that only one refresh cookie is present, so a future change in the test client cannot quietly turn this check into one that passes for the wrong reason.

## A test that expired

On 16 December the frontend suite failed on a change that touched only the book. One test checks that a finding with accepted risk shows "Risk accepted" and that nothing in the table reads "overdue". The shared test finding carried a fixed deadline of 13 December, written when that date was two weeks away; once it passed, a second finding in the same table read "overdue by 4 days", and the test failed on every branch. Nothing in the product was wrong.

The fix pins the clock rather than moving the date. Every frontend test now runs at a fixed moment, 1 December 2026 (`frontend/src/test/clock.ts`), with only `Date` faked so user events and timers behave as before. Code that runs while a test file is loaded, outside a test, still sees the real clock, so the Manager Report tests pass that fixed moment to `periodFor` themselves. A fixture date can no longer go stale, because "now" no longer moves.

## Open gaps

| Gap | Why it matters | Planned answer |
|---|---|---|
| Images are scanned but not signed | A registry could serve a substituted image | cosign signing and verification with the AWS deployment |
| Push connectors cannot send data | Suricata, Zeek and Nuclei need ingest tokens issued by Palisade | Ingest tokens with ingestion |
| Fixed-window rate limits | A burst at a window boundary can reach twice the limit | Acceptable in the lab; a sliding window or the gateway's limiter at scale |
| Account management in the interface is partial | Role changes, deactivation and MFA resets are API-only | Add to Administration; the API, approvals and tests exist |
| The lab runs over plain HTTP on localhost | HSTS is sent but has no effect without TLS | TLS at the edge in AWS; deployed settings already refuse insecure configuration |
| Wazuh's indexer admin password is the published lab default | Usable by anything on the machine that reaches the dashboard | The dashboard listens only on this machine and the indexer is unpublished; changing it is part of the cloud deployment |
| Detections are read-only | Triage needs acknowledge, assign and close | Recorded beside a detection with Incidents (Phase 4), never by editing it |
| The report is computed from every finding on each request | Slow at tens of thousands of hosts | Aggregate in SQL or a nightly summary when it matters |
| Greenbone's lab images are pulled by tag | An upstream image could change under the same tag | The compose file is pinned by commit and SHA-256; pin the images by digest once Greenbone's registry can be resolved in CI |
| Greenbone results without a CVE are counted, not imported | A weak cipher or default login has no deadline yet | Phase 3: their own deadline policy |
| Palisade does not start scans | A scan runs only when someone starts it in Greenbone | Phase 3: scans within an approved scope |
| Restore re-sends exported audit records | Wazuh may see records twice after a restore | Accepted: the chain check is unaffected and nothing is lost |
{: .caption="Table 21.1 · Gaps carried into the next volume"}

## How this book grows

Each merged slice adds its chapter to the part for its phase (II, III or IV), and any procedure it changes is updated in Part V in the same pass. Appendices A to E are regenerated from the repository at each update. The colophon records which slices a printing covers.
