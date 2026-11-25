"""Integration registry API (ADR-0032).

Every signed-in role can see which integrations exist, their status and what they need. Only
leads run connection tests, because a test uses stored credentials against a real provider.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.authz import Principal, any_role, require_roles
from app.core.config import Settings
from app.core.deps import app_settings
from app.core.request_context import request_context
from app.db.session import get_db
from app.models.user import Role
from app.schemas.integrations import IntegrationDetail, IntegrationList
from app.services import integrations

router = APIRouter(prefix="/integrations", tags=["integrations"])
operators = require_roles(Role.ADMIN, Role.SECURITY_ENGINEER)


@router.get("", response_model=IntegrationList)
def list_integrations(
    _: Principal = Depends(any_role),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> IntegrationList:
    return IntegrationList(items=integrations.list_integrations(db, settings))


@router.get("/{integration_key}", response_model=IntegrationDetail)
def get_integration(
    integration_key: str,
    _: Principal = Depends(any_role),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> IntegrationDetail:
    return integrations.get_integration(db, integration_key, settings)


@router.post("/{integration_key}/test", response_model=IntegrationDetail)
def run_connection_test(
    integration_key: str,
    request: Request,
    principal: Principal = Depends(operators),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> IntegrationDetail:
    return integrations.run_connection_test(
        db, integration_key, actor=principal.user, ctx=request_context(request), settings=settings
    )
