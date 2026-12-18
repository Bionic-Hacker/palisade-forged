"""FedRAMP: evaluations per finding, the tenant's settings, and the VER reports (ADR-0022).

- Evaluating a finding needs vulnerabilities:triage (Security Engineer, Vulnerability Manager);
  reading its evaluations, vulnerabilities:read.
- Reading the settings needs reports:read; changing them, reports:configure (Vulnerability
  Manager).
- A report needs reports:export (Vulnerability Manager, Auditor). Each is audited.
"""

from __future__ import annotations

import json
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import AwareDatetime
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.clock import utcnow
from app.core.errors import ApiError
from app.core.request_context import request_context
from app.db.session import get_db
from app.models.asset import Asset
from app.models.audit import AuditResult
from app.models.fedramp import CertificationClass, FindingEvaluation, Mitigation
from app.models.finding import LISTED_KINDS, Finding, FindingVulnerability
from app.models.intel import CveIntel
from app.schemas.fedramp import (
    EvaluationHistory,
    EvaluationIn,
    EvaluationOut,
    SettingsIn,
    SettingsOut,
    Suggestion,
)
from app.security.permissions import Permission
from app.services import audit
from app.services.audit import AuditAction
from app.services.fedramp import EvaluationInput, FedrampService

router = APIRouter(tags=["fedramp"])
can_read = require_permission(Permission.VULNERABILITIES_READ)
can_evaluate = require_permission(Permission.VULNERABILITIES_TRIAGE)
can_read_reports = require_permission(Permission.REPORTS_READ)
can_configure = require_permission(Permission.REPORTS_CONFIGURE)
can_export = require_permission(Permission.REPORTS_EXPORT)


def _out(e: FindingEvaluation) -> EvaluationOut:
    return EvaluationOut(
        id=e.id,
        evaluated_at=e.evaluated_at,
        evaluated_by=e.evaluated_by_label,
        internet_reachable=e.internet_reachable,
        likely_exploitable=e.likely_exploitable,
        pain=e.pain,
        false_positive=e.false_positive,
        mitigation=Mitigation(e.mitigation),
        potential_agency_impact=e.potential_agency_impact,
        notes=e.notes,
        next_reduction_at=e.next_reduction_at,
        next_reduction_target=e.next_reduction_target,
    )


def _suggestion(db: Session, finding_id: uuid.UUID) -> Suggestion:
    row = db.execute(
        select(Finding, Asset.exposure, CveIntel.kev)
        .outerjoin(Asset, Asset.id == Finding.asset_id)
        .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
        .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
        .where(Finding.id == finding_id, Finding.kind.in_(LISTED_KINDS))
    ).first()
    if row is None:
        raise ApiError(404, "finding_not_found", "No such finding.")
    _, exposure, kev = row
    irv = {
        "exposed": (True, "The host is marked publicly exposed on Assets."),
        "internal": (False, "The host is marked internal on Assets."),
    }.get(
        exposure or "",
        (False, "The host's exposure is not set on Assets: decide from what you know."),
    )
    lev = (
        (True, "The CVE is in CISA's Known Exploited Vulnerabilities catalog.")
        if kev
        else (
            False,
            "Not known to be exploited. FedRAMP expects most scanner findings to be not "
            "likely exploitable; decide in context.",
        )
    )
    return Suggestion(
        internet_reachable=irv[0],
        internet_reachable_why=irv[1],
        likely_exploitable=lev[0],
        likely_exploitable_why=lev[1],
    )


@router.get("/vulnerabilities/{finding_id}/evaluations", response_model=EvaluationHistory)
def evaluations(
    finding_id: uuid.UUID,
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> EvaluationHistory:
    suggestion = _suggestion(db, finding_id)
    items = FedrampService(db).history([finding_id]).get(finding_id, [])
    return EvaluationHistory(items=[_out(e) for e in items], suggestion=suggestion)


@router.post(
    "/vulnerabilities/{finding_id}/evaluations", response_model=EvaluationOut, status_code=201
)
def evaluate(
    finding_id: uuid.UUID,
    body: EvaluationIn,
    request: Request,
    principal: Principal = Depends(can_evaluate),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> EvaluationOut:
    """Record FedRAMP's evaluation of a finding (VER-EVA). A new record every time: the
    report needs the history."""
    evaluation = FedrampService(db).evaluate(
        finding_id,
        EvaluationInput(**body.model_dump()),
        principal.user,
    )
    audit.record(
        db,
        action=AuditAction.FINDING_EVALUATED,
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=request_context(request),
        resource_type="finding",
        resource_id=str(finding_id),
        details={
            "pain": evaluation.pain,
            "likely_exploitable": evaluation.likely_exploitable,
            "internet_reachable": evaluation.internet_reachable,
            "false_positive": evaluation.false_positive,
            "mitigation": evaluation.mitigation,
        },
    )
    db.commit()
    return _out(evaluation)


def _settings_out(service: FedrampService, tenant_id: uuid.UUID) -> SettingsOut:
    row = service.settings(tenant_id)
    return SettingsOut(
        configured=bool(row and row.package_uri),
        certification_class=CertificationClass(row.certification_class)
        if row
        else CertificationClass.C,
        package_uri=row.package_uri if row else None,
        vdt_reported_to=row.vdt_reported_to if row else None,
        avi_reported_to=row.avi_reported_to if row else None,
        updated_at=row.updated_at if row else None,
        updated_by=row.updated_by_label if row else None,
        unevaluated=service.unevaluated(),
    )


@router.get("/fedramp/settings", response_model=SettingsOut)
def get_settings(
    principal: Principal = Depends(can_read_reports),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> SettingsOut:
    return _settings_out(FedrampService(db), principal.user.tenant_id)


@router.put("/fedramp/settings", response_model=SettingsOut)
def put_settings(
    body: SettingsIn,
    request: Request,
    principal: Principal = Depends(can_configure),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> SettingsOut:
    service = FedrampService(db)
    service.save_settings(
        principal.user.tenant_id,
        certification_class=body.certification_class,
        package_uri=body.package_uri,
        by=principal.user,
    )
    audit.record(
        db,
        action=AuditAction.FEDRAMP_SETTINGS_CHANGED,
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=request_context(request),
        resource_type="fedramp_settings",
        resource_id=str(principal.user.tenant_id),
        details={
            "certification_class": body.certification_class.value,
            "package_uri": body.package_uri,
        },
    )
    db.commit()
    return _settings_out(service, principal.user.tenant_id)


@router.get("/fedramp/reports/{kind}")
def report(
    kind: Literal["vdt", "avi"],
    request: Request,
    start: AwareDatetime | None = Query(default=None, alias="from"),  # noqa: B008
    end: AwareDatetime | None = Query(default=None, alias="to"),  # noqa: B008
    include_simulated: bool = Query(default=False),
    principal: Principal = Depends(can_export),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    """FedRAMP's Vulnerability Detail Report (vdt) or Accepted Vulnerability Info (avi), in
    FedRAMP's JSON Schema of 2026-06-24. Without from, the report continues from where the last
    one of its kind ended, and exporting it moves that point on (VER-RPT-PER). Simulated data
    only when asked (a demo); every simulated entry is marked, and such a report never moves
    the point the next real one starts from."""
    tenant_id = principal.user.tenant_id
    service = FedrampService(db)
    start, end, default = service.period(tenant_id, kind, start, end)
    document = service.report(tenant_id, kind, start, end, include_simulated=include_simulated)
    if default and not include_simulated:
        service.mark_reported(tenant_id, kind, end)
    items = document.get("vulnerabilities", document.get("acceptedVulnerabilities", []))
    audit.record(
        db,
        action=AuditAction.REPORT_EXPORTED,
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=request_context(request),
        resource_type="report",
        resource_id=f"fedramp-{kind}",
        details={
            "format": f"fedramp-{kind}-2026-06-24",
            "items": len(items),
            "from": start.isoformat(),
            "to": end.isoformat(),
            "continues_previous": default and not include_simulated,
            "include_simulated": include_simulated,
        },
    )
    db.commit()
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    return Response(
        content=json.dumps(document, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="fedramp-{kind}-{stamp}.json"'},
    )
