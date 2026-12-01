<div class="part" markdown="1">
<p class="part-num">Part V</p>
# Looking forward {#part-5}
<p class="part-lede">What comes next, and the limits this volume leaves open.</p>
</div>

# 19 · Next slices and open gaps {#ch-19}

## Phase 2 closes; Phase 3 is OpenVAS

Phase 2 ends here: findings have deadlines, an accountable way to carry risk, and a monthly report, and the evidence for every control is in `docs/phase-2-exit-review.md`. At the phase gate the owner gave network scanning a phase of its own. Phase 3 brings OpenVAS (Greenbone Community Edition) scanning the lab's hosts from the network, which sees what an agent cannot, for example a service listening that no package explains. Its first slice imports scan results read-only: findings carrying a CVE join the same table with the same deadlines, and the report counts them without change. Results with no CVE, scan scope and scheduling under approval, and rescan verification follow in later slices.

Greenbone runs as its own lab beside Wazuh, and `make greenbone` checks the machine's free memory before starting. In a cloud deployment the platform runs in AWS, but a network scanner has to sit where it can reach the hosts it scans, so the design keeps Greenbone's scanner separable from its manager: a sensor in each network, connecting back over a pinned link, as commercial scanners do.

Phase 0's priority and SLA model (P1 to P5, 7 to 180 days) was replaced in Slice 6 by CISA BOD 26-04's deadlines (Chapter 16).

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
| Restore re-sends exported audit records | Wazuh may see records twice after a restore | Accepted: the chain check is unaffected and nothing is lost |
{: .caption="Table 19.1 · Gaps carried into the next volume"}

## How this book grows

Each merged slice adds its chapter to Part II or III, and any procedure it changes is updated in Part IV in the same pass. Appendices A to E are regenerated from the repository at each update. The colophon records which slices a printing covers.
