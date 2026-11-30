<section class="preface" markdown="1">

# Preface {#preface}

This book follows Palisade Forged as it is built. It is written alongside the code, not reconstructed afterwards: each slice adds a chapter when it merges, and the runbook part changes whenever an operating procedure changes. Volume 1 covers Phase 0 (the architecture), all of Phase 1 (the secure foundation) and Phase 2 up to Slice 4 (the platform's own audit trail flowing into Wazuh).

It has two jobs.

**It is a technical record.** Parts I to III explain what was built, why it was built that way, and how each control is proven. Every claim in them comes from the repository: an architecture decision record (ADR), a test, a CI run, or the owner's localhost check. Where something was found broken and fixed, the book says so and says how.

**It is a runbook.** Part IV is the operating manual. Anyone with a Linux or WSL machine, Docker and the repository can follow it to build the platform from nothing, connect the Wazuh lab, take and restore backups, rotate keys, and diagnose the failures met so far. Its procedures carry only commands that have been run and have worked.

## Who it is for

- **A security engineer or architect** reviewing the design: start with Chapter 2, then read any chapter in Parts II and III; each stands alone.
- **An operator** running the platform: go straight to Part IV. Appendix A lists every command.
- **A hiring manager or security team lead**: Chapter 1 (what it is and why), Chapter 10 (the Phase 1 evidence) and Chapter 14 (the latest slice, including what CI and the owner's check caught).

## Conventions

<div class="callout" markdown="1">

**Commands** are shown in shaded blocks and run from the repository root unless a step says otherwise. Lines starting with `#` are comments. Output, when shown, follows in a second block marked *Expected output*.

**Placeholders** appear in angle brackets: `<time>`, `<you@example.com>`. Replace them, brackets included.

**Names**: *Palisade* means Palisade Forged. *The lab* is the local Docker stack plus the optional Wazuh deployment. *The owner* is Derrick L. Mack, who runs every slice on his own machine before it merges.

</div>

Procedures in Part IV use a fixed layout: **When** to run it, **Before you start**, numbered **Steps**, the **Expected result**, and **If it fails**. Warnings that can cost data are marked as such.

## What this volume does not claim

Palisade Forged maps controls to frameworks for gap analysis only. It does not claim FedRAMP, FISMA, CMMC or ISO certification, and nothing here should be read as such a claim. The lab runs on one machine; where the book describes the enterprise design, it says that the design is planned, not deployed.

</section>
