# Runbook: risk exceptions

A risk exception records that the organisation accepts one finding's risk for a fixed time,
because its deadline cannot be met (ADR-0014). It never changes the finding's deadline; it keeps
the finding from counting as overdue until it ends.

## Ask for one (Security Engineer or Analyst)

1. On **Vulnerabilities**, choose **By host** and open the finding (click its CVE).
2. Under the details, fill in **Why, and what protects it meanwhile** (at least 20 characters):
   the reason the fix cannot land in time, and the compensating controls, for example
   "Vendor appliance; the certified build ships 15 March. Management interface firewalled to the
   admin VLAN; Wazuh alerts on any login."
3. Set **Days**: at most 90, or 14 when the CVE is in CISA KEV. Ask for what you need, not the
   maximum.
4. **Ask to accept the risk.** *Expected:* "Sent for approval." Nothing changes yet.

The form is not shown for a finding needing forensic triage: that CVE is patched and the host
checked, never excepted.

## Decide (Vulnerability Manager)

1. **Approvals** lists the request as *Finding: CVE on host*, with its length and reason.
2. Approve only if the reason is real, the controls are in place, and the length is the shortest
   that works. Otherwise reject with a note saying what would change your mind.
3. **Approve and run** starts the exception now. *Expected:* the finding shows **Risk accepted
   until …** and the Exceptions page lists it **In force**. Wazuh raises rule 100215 within a
   minute or two, and it appears on **Detections**.

If approval says "Approved, but it could not be carried out", the finding changed since the
request (fixed, entered KEV so the length is now too long, or moved to forensic triage). Nothing
was granted; the requester can ask again.

## Keep watch

- **Exceptions** shows how many are in force and ending within 7 days. When one ends its deadline
  applies again; if the date has passed, the finding is overdue at once.
- No exception renews. To carry the risk longer, the requester asks again and the manager decides
  again with current facts.
- To end one early (the fix arrived, the controls lapsed): **Exceptions → Revoke**, with a reason.
  It takes effect at once and cannot be undone.

## Troubleshooting

- **"At most 14 days for a CVE in CISA KEV":** the CVE is listed as exploited. Ask for 14 or
  fewer, and plan the fix inside that.
- **"This finding needs forensic triage":** never excepted. Patch it and check the host (see
  remediation-deadlines.md).
- **"A request for this is already waiting for approval":** one request per finding. Withdraw it
  on Approvals to change it.
- **"This finding already has an exception in force":** wait for it to end, or have it revoked.
- **The request disappeared from Approvals:** approval requests expire if nobody decides them
  (`PALISADE_APPROVAL_TTL_SECONDS`, 24 hours by default). Ask again.
