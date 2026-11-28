"""The integration registry API (ADR-0006).

Reading needs integrations:read (Administrator, Engineer, Auditor); every change, and every call
out to a tool (a health check, reading or pinning its certificate, a sync), needs
integrations:manage (Security Engineer) and spends the per-user outbound budget. Pausing or
disconnecting a live tool returns 202 with an approval request for a second engineer.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.config import Settings
from app.core.deps import app_settings, secret_box
from app.core.request_context import request_context
from app.core.throttling import audit_refusal, rate_limiter
from app.db.session import get_db
from app.schemas.approvals import ApprovalOut
from app.schemas.integrations import (
    CertificateOut,
    ConnectorList,
    CredentialSet,
    DisconnectRequest,
    HealthCheckList,
    HealthCheckOut,
    IntegrationCreate,
    IntegrationList,
    IntegrationOut,
    IntegrationUpdate,
    PinRequest,
    SyncOut,
)
from app.security.permissions import Permission
from app.security.rate_limit import PROBES_PER_USER, RateLimiter, rate_limited
from app.security.secrets import SecretBox
from app.services.integrations import IntegrationService

router = APIRouter(prefix="/integrations", tags=["integrations"])
can_read = require_permission(Permission.INTEGRATIONS_READ)
can_manage = require_permission(Permission.INTEGRATIONS_MANAGE)


def get_integration_service(
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
    box: SecretBox = Depends(secret_box),  # noqa: B008
) -> IntegrationService:
    return IntegrationService(db=db, settings=settings, ctx=request_context(request), box=box)


def _accepted_if_pending(result: IntegrationOut | ApprovalOut, response: Response) -> None:
    if isinstance(result, ApprovalOut):
        response.status_code = status.HTTP_202_ACCEPTED


@router.get("/connectors", response_model=ConnectorList)
def list_connectors(_: Principal = Depends(can_read)) -> ConnectorList:  # noqa: B008
    return ConnectorList(items=IntegrationService.catalog())


@router.get("", response_model=IntegrationList)
def list_integrations(
    _: Principal = Depends(can_read),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationList:
    return IntegrationList(items=service.list_all())


@router.post("", response_model=IntegrationOut, status_code=status.HTTP_201_CREATED)
def create_integration(
    body: IntegrationCreate,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut:
    return service.create(principal, body)


@router.get("/{integration_id}", response_model=IntegrationOut)
def get_integration(
    integration_id: uuid.UUID,
    _: Principal = Depends(can_read),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut:
    return service.get(integration_id)


@router.patch("/{integration_id}", response_model=IntegrationOut | ApprovalOut)
def update_integration(
    integration_id: uuid.UUID,
    body: IntegrationUpdate,
    response: Response,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut | ApprovalOut:
    result = service.update(principal, integration_id, body)
    _accepted_if_pending(result, response)
    return result


@router.put("/{integration_id}/credential", response_model=IntegrationOut)
def set_credential(
    integration_id: uuid.UUID,
    body: CredentialSet,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut:
    return service.set_credential(principal, integration_id, body.credential)


@router.post("/{integration_id}/disconnect", response_model=IntegrationOut | ApprovalOut)
def disconnect_integration(
    integration_id: uuid.UUID,
    response: Response,
    body: DisconnectRequest | None = None,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut | ApprovalOut:
    result = service.disconnect(principal, integration_id, body.reason if body else None)
    _accepted_if_pending(result, response)
    return result


def spend_outbound_budget(
    request: Request,
    principal: Principal = Depends(can_manage),  # noqa: B008
    limiter: RateLimiter = Depends(rate_limiter),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> None:
    """Each call out to a tool is an outbound connection: a budget per user keeps the server
    from becoming a port scanner (ADR-0006)."""
    count = limiter.consume(PROBES_PER_USER, str(principal.user.id))
    if count.exceeded:
        if count.first_refusal(counts_failures=False):
            audit_refusal(
                db, request_context(request), PROBES_PER_USER, count, actor=principal.user
            )
        raise rate_limited(count.retry_after)


@router.post("/{integration_id}/health-check", response_model=HealthCheckOut)
def check_health(
    integration_id: uuid.UUID,
    principal: Principal = Depends(can_manage),  # noqa: B008
    _: None = Depends(spend_outbound_budget),
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> HealthCheckOut:
    return service.check_health(principal, integration_id)


@router.post("/{integration_id}/tls/inspect", response_model=CertificateOut)
def inspect_certificate(
    integration_id: uuid.UUID,
    principal: Principal = Depends(can_manage),  # noqa: B008
    _: None = Depends(spend_outbound_budget),
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> CertificateOut:
    """The certificate the server presents now, read without trusting it, to compare and pin."""
    return service.inspect_certificate(principal, integration_id)


@router.put("/{integration_id}/tls/pin", response_model=IntegrationOut)
def pin_certificate(
    integration_id: uuid.UUID,
    body: PinRequest,
    principal: Principal = Depends(can_manage),  # noqa: B008
    _: None = Depends(spend_outbound_budget),
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut:
    return service.pin_certificate(principal, integration_id, body.sha256)


@router.delete("/{integration_id}/tls/pin", response_model=IntegrationOut)
def unpin_certificate(
    integration_id: uuid.UUID,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> IntegrationOut:
    return service.unpin_certificate(principal, integration_id)


@router.post("/{integration_id}/sync", response_model=SyncOut)
def sync_assets(
    integration_id: uuid.UUID,
    principal: Principal = Depends(can_manage),  # noqa: B008
    _: None = Depends(spend_outbound_budget),
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> SyncOut:
    """Pull the tool's hosts into Assets: new ones added, changes recorded, missing ones marked
    removed (never deleted)."""
    return service.sync_assets(principal, integration_id)


@router.get("/{integration_id}/health-checks", response_model=HealthCheckList)
def health_history(
    integration_id: uuid.UUID,
    _: Principal = Depends(can_read),  # noqa: B008
    service: IntegrationService = Depends(get_integration_service),  # noqa: B008
) -> HealthCheckList:
    return HealthCheckList(items=service.health_history(integration_id))
