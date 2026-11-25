"""Feature provenance: the mandatory REAL vs SIMULATED classification (spec §43, ADR-0009).

Every capability — and, from Phase 2, every telemetry row — carries one of these values. The UI
renders it as a badge so simulated or demo data can never be mistaken for a real AWS control.
"""

from __future__ import annotations

from enum import StrEnum


class Provenance(StrEnum):
    REAL_AWS = "REAL_AWS"  # backed by a live AWS API / resource managed by Terraform
    REAL_AZURE = "REAL_AZURE"  # backed by a live Azure or Entra ID API (ADR-0032)
    REAL_EXTERNAL = "REAL_EXTERNAL"  # a live third-party API: Splunk, GitHub, model providers
    LOCAL = "LOCAL"  # real functionality running inside Palisade Forged itself
    IMPORTED = "IMPORTED"  # real data imported from a file (scanner reports, CSV, JSON)
    MANUAL = "MANUAL"  # entered by a person, not observed by the platform
    SIMULATED = "SIMULATED"  # safe simulation of a security control or attack
    DEMO = "DEMO"  # synthetic seed data for demonstration


# Provenances that claim a live connection to a real external system. Nothing may carry one of
# these unless an authenticated connection test has passed (ADR-0032).
REAL_PROVENANCES = frozenset({Provenance.REAL_AWS, Provenance.REAL_AZURE, Provenance.REAL_EXTERNAL})


class Status(StrEnum):
    IMPLEMENTED = "implemented"
    PLANNED = "planned"
