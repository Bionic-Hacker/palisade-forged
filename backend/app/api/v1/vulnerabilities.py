"""The vulnerabilities API (ADR-0012): a read-only view on package vulnerability findings, which
arrive through an integration's sync."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.provenance import Provenance
from app.core.remediation import Tier
from app.db.session import get_db
from app.models.detection import Severity
from app.schemas.vulnerabilities import (
    IntelFeedOut,
    IntelStatus,
    PackageGroupList,
    VulnerabilityDetail,
    VulnerabilityList,
)
from app.security.permissions import Permission
from app.services.findings import Filters, VulnerabilityService
from app.services.intel import feed_status

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])
can_read = require_permission(Permission.VULNERABILITIES_READ)


def filters(
    q: str | None = Query(default=None, max_length=100),
    severity: list[Severity] | None = Query(default=None),  # noqa: B008
    status: Literal["open", "resolved", "reopened", "all"] = "open",
    asset_id: uuid.UUID | None = None,
    provenance: Provenance | None = None,
    opened_within_hours: int | None = Query(default=None, ge=1, le=24 * 365),
    cve: str | None = Query(default=None, max_length=32, pattern=r"^[A-Za-z0-9._-]+$"),
    package: str | None = Query(default=None, max_length=255),
    tier: list[Tier] | None = Query(default=None),  # noqa: B008
    overdue: bool = False,
    kev: bool | None = None,
) -> Filters:
    return Filters(
        q=q,
        severity=severity,
        status=status,
        asset_id=asset_id,
        provenance=provenance,
        opened_within_hours=opened_within_hours,
        cve=cve,
        package=package,
        tier=tier,
        overdue=overdue,
        kev=kev,
    )


@router.get("", response_model=VulnerabilityList)
def list_vulnerabilities(
    f: Filters = Depends(filters),  # noqa: B008
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100_000),
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> VulnerabilityList:
    return VulnerabilityService(db).list(f, limit=limit, offset=offset)


@router.get("/by-package", response_model=PackageGroupList)
def vulnerabilities_by_package(
    f: Filters = Depends(filters),  # noqa: B008
    limit: int = Query(default=200, ge=1, le=500),
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> PackageGroupList:
    return VulnerabilityService(db).by_package(f, limit=limit)


@router.get("/intelligence", response_model=IntelStatus)
def intelligence_status(
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> IntelStatus:
    """How fresh the public CVE intelligence behind the deadlines is (ADR-0013)."""
    return IntelStatus(
        feeds=[
            IntelFeedOut(
                feed=f.feed,
                last_attempt_at=f.last_attempt_at,
                last_success_at=f.last_success_at,
                version=f.version,
                records=f.records,
                detail=f.detail,
            )
            for f in feed_status(db)
        ]
    )


@router.get("/{vulnerability_id}", response_model=VulnerabilityDetail)
def get_vulnerability(
    vulnerability_id: uuid.UUID,
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> VulnerabilityDetail:
    return VulnerabilityService(db).get(vulnerability_id)
