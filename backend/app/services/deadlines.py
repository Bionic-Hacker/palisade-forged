"""Working out each open finding's BOD 26-04 deadline (app.core.remediation, ADR-0013).

Run inside one tenant's row-level security scope, whenever an input changes: after a sync opens
or reopens findings, after the intelligence feeds are refreshed, and after a person sets an
asset's exposure. Only open findings are worked out; a resolved finding keeps the deadline it had
when it was fixed, which is how "fixed on time" is measured later.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.remediation import Exposure, Facts, decide
from app.models.asset import Asset
from app.models.finding import (
    VULNERABILITY_KINDS,
    Finding,
    FindingStatus,
    FindingVulnerability,
)
from app.models.intel import CveIntel


def facts_for(exposure: str | None, intel: CveIntel | None) -> Facts:
    impact = intel.ssvc_technical_impact if intel is not None else None
    return Facts(
        exposure=Exposure(exposure) if exposure else Exposure.UNKNOWN,
        in_kev=bool(intel is not None and intel.kev),
        kev_added=(
            intel.kev_date_added.isoformat()
            if intel is not None and intel.kev and intel.kev_date_added
            else None
        ),
        automatable=intel.ssvc_automatable if intel is not None else None,
        total_control=None if impact is None else impact == "total",
    )


def recompute(
    db: Session,
    *,
    asset_id: uuid.UUID | None = None,
    cves: set[str] | None = None,
) -> int:
    """Bring every matching open finding's deadline up to date; returns how many changed."""
    query: Any = (
        select(Finding, Asset.exposure, CveIntel)
        .join(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
        .outerjoin(Asset, Asset.id == Finding.asset_id)
        .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
        .where(
            Finding.kind.in_(VULNERABILITY_KINDS),  # package and network alike (ADR-0017)
            Finding.status == FindingStatus.OPEN,
        )
    )
    if asset_id is not None:
        query = query.where(Finding.asset_id == asset_id)
    if cves is not None:
        query = query.where(FindingVulnerability.cve.in_(sorted(cves)))
    changed = 0
    for finding, exposure, intel in db.execute(query):
        deadline = decide(facts_for(exposure, intel), finding.opened_at)
        values = {
            "remediation_tier": deadline.tier.value,
            "due_at": deadline.due_at,
            "forensic_triage": deadline.tier.forensic_triage,
            "remediation_basis": deadline.basis,
        }
        if any(getattr(finding, k) != v for k, v in values.items()):
            for key, value in values.items():
                setattr(finding, key, value)
            changed += 1
    db.flush()
    return changed
