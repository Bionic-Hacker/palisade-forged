"""Reports (ADR-0015). Reading a report needs reports:read; its evidence, one row per finding,
needs reports:export and is audited. So does the POA&M in NIST OSCAL (ADR-0021)."""

from __future__ import annotations

import json
from datetime import date

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.clock import utcnow
from app.core.errors import ApiError
from app.core.request_context import request_context
from app.db.session import get_db
from app.models.audit import AuditResult
from app.models.tenant import Tenant
from app.schemas.reports import VulnerabilityReport
from app.security.permissions import Permission
from app.services import audit
from app.services.audit import AuditAction
from app.services.poam import (
    CLOSED_DAYS_DEFAULT,
    CLOSED_DAYS_MAX,
    NothingToExportError,
    PoamService,
)
from app.services.reports import ReportService, check_period, default_period

router = APIRouter(prefix="/reports", tags=["reports"])
can_read = require_permission(Permission.REPORTS_READ)
can_export = require_permission(Permission.REPORTS_EXPORT)


def _period(period_from: date | None, period_to: date | None) -> tuple[date, date]:
    start, end = default_period(utcnow().date())
    return period_from or start, period_to or end


@router.get("/vulnerabilities", response_model=VulnerabilityReport)
def vulnerability_report(
    period_from: date | None = Query(default=None, alias="from"),  # noqa: B008
    period_to: date | None = Query(default=None, alias="to"),  # noqa: B008
    principal: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> VulnerabilityReport:
    """Deadlines met, missed and excepted in a period [from, to), with remediation times, the
    backlog now and exceptions. Hosts are named only for a role that may read assets."""
    start, end = _period(period_from, period_to)
    return ReportService(db).build(start, end, with_hosts=principal.can(Permission.ASSETS_READ))


@router.get("/vulnerabilities/export")
def vulnerability_report_csv(
    request: Request,
    period_from: date | None = Query(default=None, alias="from"),  # noqa: B008
    period_to: date | None = Query(default=None, alias="to"),  # noqa: B008
    principal: Principal = Depends(can_export),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    """The evidence behind the report: one row per finding whose deadline fell in the period."""
    start, end = _period(period_from, period_to)
    check_period(start, end)
    body, rows = ReportService(db).csv(start, end)
    audit.record(
        db,
        action=AuditAction.REPORT_EXPORTED,
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=request_context(request),
        resource_type="report",
        resource_id="vulnerabilities",
        details={"from": start.isoformat(), "to": end.isoformat(), "rows": rows},
    )
    db.commit()
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="vulnerability-report-{start}-to-{end}.csv"'
            )
        },
    )


@router.get("/poam")
def poam_export(
    request: Request,
    include_simulated: bool = Query(default=False),
    closed_days: int = Query(default=CLOSED_DAYS_DEFAULT, ge=0, le=CLOSED_DAYS_MAX),
    principal: Principal = Depends(can_export),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    """A Plan of Action and Milestones in NIST OSCAL 1.2.3 JSON: every open vulnerability
    finding, and those closed in the last closed_days days. SIMULATED findings only when asked,
    and then the document's title says so. Not a FedRAMP POA&M (ADR-0021)."""
    user = principal.user
    tenant = db.get(Tenant, user.tenant_id)
    try:
        document = PoamService(db).build(
            tenant_id=user.tenant_id,
            tenant_name=tenant.name if tenant is not None else str(user.tenant_id),
            include_simulated=include_simulated,
            closed_days=closed_days,
        )
    except NothingToExportError:
        hint = "" if include_simulated else " SIMULATED findings are left out unless asked for."
        raise ApiError(
            409,
            "nothing_to_export",
            "No findings are in scope, and an OSCAL POA&M needs at least one item." + hint,
        ) from None
    poam = document["plan-of-action-and-milestones"]
    audit.record(
        db,
        action=AuditAction.REPORT_EXPORTED,
        result=AuditResult.SUCCESS,
        actor=user,
        ctx=request_context(request),
        resource_type="report",
        resource_id="poam",
        details={
            "format": "oscal-poam-1.2.3",
            "items": len(poam["poam-items"]),
            "include_simulated": include_simulated,
            "closed_days": closed_days,
            "document_uuid": poam["uuid"],
        },
    )
    db.commit()
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    return Response(
        content=json.dumps(document, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="poam-{stamp}.json"'},
    )
