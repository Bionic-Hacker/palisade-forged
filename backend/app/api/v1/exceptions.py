"""Risk exceptions (ADR-0014). Asked for on a finding (/vulnerabilities/{id}/exceptions) and
granted through Approvals; read and revoked here."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.config import Settings
from app.core.deps import app_settings
from app.core.request_context import request_context
from app.db.session import get_db
from app.models.risk_exception import ExceptionStatus
from app.schemas.exceptions import ExceptionList, ExceptionOut, ExceptionRevoke
from app.security.permissions import Permission
from app.services.exceptions import ExceptionService

router = APIRouter(prefix="/exceptions", tags=["exceptions"])
can_read = require_permission(Permission.EXCEPTIONS_READ)
can_approve = require_permission(Permission.EXCEPTIONS_APPROVE)


def _service(request: Request, db: Session, settings: Settings) -> ExceptionService:
    return ExceptionService(db=db, settings=settings, ctx=request_context(request))


@router.get("", response_model=ExceptionList)
def list_exceptions(
    request: Request,
    status: Literal["active", "expired", "revoked", "all"] = "active",
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ExceptionList:
    return _service(request, db, settings).list(
        None if status == "all" else ExceptionStatus(status)
    )


@router.get("/{exception_id}", response_model=ExceptionOut)
def get_exception(
    exception_id: uuid.UUID,
    request: Request,
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ExceptionOut:
    return _service(request, db, settings).get(exception_id)


@router.post("/{exception_id}/revoke", response_model=ExceptionOut)
def revoke_exception(
    exception_id: uuid.UUID,
    body: ExceptionRevoke,
    request: Request,
    principal: Principal = Depends(can_approve),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> ExceptionOut:
    """End an exception early: its finding's deadline applies again at once."""
    return _service(request, db, settings).revoke(principal, exception_id, body.reason)
