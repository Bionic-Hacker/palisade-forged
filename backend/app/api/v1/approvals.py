"""Four-eyes approval requests (ADR-0005).

Every route is open to any signed-in account; the service decides per request. A request is
visible to its requester and to whoever could decide it, and nobody else (404, not 403, so IDs
cannot be probed). Deciding needs the policy's approving permission, and never your own request
or a request about your own account.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.authz import Principal, signed_in
from app.core.config import Settings
from app.core.deps import app_settings, password_hasher, secret_box
from app.core.request_context import request_context
from app.db.session import get_db
from app.models.approval import ApprovalStatus
from app.schemas.approvals import ApprovalList, ApprovalOut, ApproveRequest, RejectRequest
from app.security.passwords import PasswordHasher
from app.security.secrets import SecretBox
from app.services.approvals import ApprovalService
from app.services.exceptions import ExceptionService
from app.services.integrations import IntegrationService
from app.services.scans import ScanService
from app.services.users import UserService

router = APIRouter(prefix="/approvals", tags=["approvals"])


def get_approval_service(
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
    hasher: PasswordHasher = Depends(password_hasher),  # noqa: B008
    box: SecretBox = Depends(secret_box),  # noqa: B008
) -> ApprovalService:
    ctx = request_context(request)
    users = UserService(db=db, settings=settings, hasher=hasher, ctx=ctx)
    integrations = IntegrationService(db=db, settings=settings, ctx=ctx, box=box)
    return ApprovalService(
        db=db,
        settings=settings,
        ctx=ctx,
        executors={
            **users.approval_executors(),
            **integrations.approval_executors(),
            **ExceptionService(db=db, settings=settings, ctx=ctx).approval_executors(),
            **ScanService(db=db, settings=settings, ctx=ctx).approval_executors(),
        },
    )


@router.get("", response_model=ApprovalList)
def list_approvals(
    status: ApprovalStatus | None = Query(default=None),  # noqa: B008
    principal: Principal = Depends(signed_in),  # noqa: B008  (visibility checked in the service)
    service: ApprovalService = Depends(get_approval_service),  # noqa: B008
) -> ApprovalList:
    return ApprovalList(items=service.list(principal, status))


@router.get("/{request_id}", response_model=ApprovalOut)
def get_approval(
    request_id: uuid.UUID,
    principal: Principal = Depends(signed_in),  # noqa: B008
    service: ApprovalService = Depends(get_approval_service),  # noqa: B008
) -> ApprovalOut:
    return service.get(principal, request_id)


@router.post("/{request_id}/approve", response_model=ApprovalOut)
def approve(
    request_id: uuid.UUID,
    body: ApproveRequest | None = None,
    principal: Principal = Depends(signed_in),  # noqa: B008
    service: ApprovalService = Depends(get_approval_service),  # noqa: B008
) -> ApprovalOut:
    return service.approve(principal, request_id, body.note if body else None)


@router.post("/{request_id}/reject", response_model=ApprovalOut)
def reject(
    request_id: uuid.UUID,
    body: RejectRequest,
    principal: Principal = Depends(signed_in),  # noqa: B008
    service: ApprovalService = Depends(get_approval_service),  # noqa: B008
) -> ApprovalOut:
    return service.reject(principal, request_id, body.note)


@router.post("/{request_id}/cancel", response_model=ApprovalOut)
def cancel(
    request_id: uuid.UUID,
    principal: Principal = Depends(signed_in),  # noqa: B008
    service: ApprovalService = Depends(get_approval_service),  # noqa: B008
) -> ApprovalOut:
    return service.cancel(principal, request_id)
