<div class="part" markdown="1">
<p class="part-num">Part V</p>
# Looking forward {#part-5}
<p class="part-lede">What comes next, and the limits this volume leaves open.</p>
</div>

# 15 · Next slices and open gaps {#ch-15}

## Phase 2, Slice 5: vulnerabilities

Detections tell a team what is happening; vulnerabilities tell it what could. Slice 5 brings vulnerabilities into Palisade, first from Wazuh's own vulnerability detection (its agents already report installed packages), then from OpenVAS scans of the lab hosts. It is the first step towards the Phase 3 lifecycle in which a finding is owned, prioritised by CISA KEV, EPSS and asset criticality, held to an SLA, and closed only when a rescan proves the fix.

| Priority | Starting rule (configurable per tenant) | Remediation SLA |
|---|---|---|
| P1 | On CISA KEV, or critical and internet-facing | 7 days |
| P2 | Critical, or high on a critical asset | 15 days |
| P3 | High | 30 days |
| P4 | Medium | 90 days |
| P5 | Low | 180 days |
{: .caption="Table 15.1 · Phase 0's priority and SLA model, which Phase 3 builds"}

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
{: .caption="Table 15.2 · Gaps carried into the next volume"}

## How this book grows

Each merged slice adds its chapter to Part II or III, and any procedure it changes is updated in Part IV in the same pass. Appendices A to E are regenerated from the repository at each update. The colophon records which slices a printing covers.
