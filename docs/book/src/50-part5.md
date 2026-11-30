<div class="part" markdown="1">
<p class="part-num">Part V</p>
# Looking forward {#part-5}
<p class="part-lede">What comes next, and the limits this volume leaves open.</p>
</div>

# 17 · Next slices and open gaps {#ch-17}

## Phase 2, Slice 7: risk exceptions

Findings now have deadlines; the next slice lets the organisation decide, accountably, not to meet one. A risk exception is requested for a finding by one role, approved by the Vulnerability Manager under four eyes (ADR-0005), carries a reason and an expiry, and pauses the deadline only while it is in force. It is a record beside the finding, never a change to its deadline or status, so the evidence of what was due and when stays intact. Reports of deadlines met and missed follow, then OpenVAS scanning of the lab hosts.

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
| Detections are read-only | Triage needs acknowledge, assign and close | Recorded beside a detection with Incidents (Phase 3), never by editing it |
| Restore re-sends exported audit records | Wazuh may see records twice after a restore | Accepted: the chain check is unaffected and nothing is lost |
{: .caption="Table 17.1 · Gaps carried into the next volume"}

## How this book grows

Each merged slice adds its chapter to Part II or III, and any procedure it changes is updated in Part IV in the same pass. Appendices A to E are regenerated from the repository at each update. The colophon records which slices a printing covers.
