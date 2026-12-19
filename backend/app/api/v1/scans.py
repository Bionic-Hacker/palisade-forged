"""Scans under approval (ADR-0023).

Scopes are proposed here and take effect only through Approvals, when a second person with
scans:configure approves them. Retiring a scope is immediate. Scans are queued here and run by
the worker: the API never talks to Greenbone to scan.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.config import Settings
from app.core.deps import app_settings
from app.core.request_context import request_context
from app.db.session import get_db
from app.schemas.approvals import ApprovalOut
from app.schemas.scans import RetireIn, RunIn, RunOut, ScanOverview, ScopeIn, ScopeOut
from app.security.permissions import Permission
from app.services.scans import ScanService

router = APIRouter(prefix="/scans", tags=["scans"])
can_read = require_permission(Permission.SCANS_READ)
can_run = require_permission(Permission.SCANS_RUN)
can_configure = require_permission(Permission.SCANS_CONFIGURE)


def _service(request: Request, db: Session, settings: Settings) -> ScanService:
    return ScanService(db=db, settings=settings, ctx=request_context(request))


@router.get("", response_model=ScanOverview)
def overview(
    request: Request,
    include_retired: bool = False,
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ScanOverview:
    return _service(request, db, settings).overview(include_retired=include_retired)


@router.post("/scopes", response_model=ApprovalOut, status_code=status.HTTP_202_ACCEPTED)
def propose_scope(
    body: ScopeIn,
    request: Request,
    principal: Principal = Depends(can_configure),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ApprovalOut:
    return _service(request, db, settings).propose(principal, body)


@router.post("/scopes/{scope_id}/retire", response_model=ScopeOut)
def retire_scope(
    scope_id: uuid.UUID,
    body: RetireIn,
    request: Request,
    principal: Principal = Depends(can_configure),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ScopeOut:
    return _service(request, db, settings).retire(principal, scope_id, body.reason)


@router.post("/runs", response_model=RunOut, status_code=status.HTTP_201_CREATED)
def request_scan(
    body: RunIn,
    request: Request,
    principal: Principal = Depends(can_run),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> RunOut:
    return _service(request, db, settings).request_run(principal, body)


@router.post("/runs/{run_id}/cancel", response_model=RunOut)
def cancel_scan(
    run_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(can_run),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> RunOut:
    return _service(request, db, settings).cancel(principal, run_id)
