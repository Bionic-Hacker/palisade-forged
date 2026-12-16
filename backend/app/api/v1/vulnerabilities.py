"""The vulnerabilities API (ADR-0012): a read-only view on package vulnerability findings, which
arrive through an integration's sync."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.config import Settings
from app.core.deps import app_settings
from app.core.provenance import Provenance
from app.core.remediation import Tier
from app.core.request_context import request_context
from app.db.session import get_db
from app.models.detection import Severity
from app.models.finding import FindingKind
from app.schemas.approvals import ApprovalOut
from app.schemas.exceptions import ExceptionRequest
from app.schemas.vulnerabilities import (
    IntelFeedOut,
    IntelStatus,
    PackageGroupList,
    VulnerabilityDetail,
    VulnerabilityList,
)
from app.security.permissions import Permission
from app.services.exceptions import ExceptionService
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
    kind: FindingKind | None = None,
    nvt: str | None = Query(default=None, max_length=64, pattern=r"^[0-9]+(\.[0-9]+){3,40}$"),
    tier: list[Tier] | None = Query(default=None),  # noqa: B008
    overdue: bool = False,
    kev: bool | None = None,
    excepted: bool | None = None,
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
        kind=kind,
        nvt=nvt,
        tier=tier,
        overdue=overdue,
        kev=kev,
        excepted=excepted,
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
    offset: int = Query(default=0, ge=0, le=100_000),
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> PackageGroupList:
    return VulnerabilityService(db).by_package(f, limit=limit, offset=offset)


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


@router.post("/{vulnerability_id}/exceptions", response_model=ApprovalOut, status_code=202)
def request_exception(
    vulnerability_id: uuid.UUID,
    body: ExceptionRequest,
    request: Request,
    principal: Principal = Depends(require_permission(Permission.EXCEPTIONS_REQUEST)),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ApprovalOut:
    """Ask to carry this finding's risk for a fixed time (ADR-0014). Nothing changes until a
    different person holding exceptions:approve approves it on Approvals."""
    service = ExceptionService(db=db, settings=settings, ctx=request_context(request))
    return service.request(principal, vulnerability_id, body)
