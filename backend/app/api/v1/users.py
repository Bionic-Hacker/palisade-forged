"""User management (spec §28). Reading needs users:read (or it is your own record); every
change needs users:manage."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission, signed_in
from app.core.config import Settings
from app.core.deps import app_settings, password_hasher
from app.core.request_context import request_context
from app.db.session import get_db
from app.schemas.approvals import ApprovalOut, ApprovalReason
from app.schemas.users import (
    TemporaryPasswordIssued,
    UserCreate,
    UserList,
    UserOut,
    UserUpdate,
)
from app.security.passwords import PasswordHasher
from app.security.permissions import Permission
from app.services.users import UserService

router = APIRouter(prefix="/users", tags=["users"])
can_read = require_permission(Permission.USERS_READ)
can_manage = require_permission(Permission.USERS_MANAGE)


def get_user_service(
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
    hasher: PasswordHasher = Depends(password_hasher),  # noqa: B008
) -> UserService:
    return UserService(db=db, settings=settings, hasher=hasher, ctx=request_context(request))


@router.get("", response_model=UserList)
def list_users(
    _: Principal = Depends(can_read),  # noqa: B008
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> UserList:
    return UserList(items=service.list_users())


@router.post("", response_model=TemporaryPasswordIssued, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> TemporaryPasswordIssued:
    return service.create_user(principal, body)


@router.get("/{user_id}", response_model=UserOut)
def get_user(
    user_id: uuid.UUID,
    principal: Principal = Depends(signed_in),  # noqa: B008  (object-level check in the service)
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> UserOut:
    return service.get_user(principal, user_id)


def _accepted_if_pending(result: UserOut | ApprovalOut, response: Response) -> None:
    """A change that needs a second approver is not done yet: 202 Accepted, with the request."""
    if isinstance(result, ApprovalOut):
        response.status_code = status.HTTP_202_ACCEPTED


@router.patch("/{user_id}", response_model=UserOut | ApprovalOut)
def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    response: Response,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> UserOut | ApprovalOut:
    result = service.update_user(principal, user_id, body)
    _accepted_if_pending(result, response)
    return result


@router.post("/{user_id}/mfa/reset", response_model=UserOut | ApprovalOut)
def reset_user_mfa(
    user_id: uuid.UUID,
    response: Response,
    body: ApprovalReason | None = None,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> UserOut | ApprovalOut:
    result = service.reset_mfa(principal, user_id, body.reason if body else None)
    _accepted_if_pending(result, response)
    return result


@router.post("/{user_id}/password/reset", response_model=TemporaryPasswordIssued)
def reset_user_password(
    user_id: uuid.UUID,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> TemporaryPasswordIssued:
    return service.reset_password(principal, user_id)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: uuid.UUID,
    principal: Principal = Depends(can_manage),  # noqa: B008
    service: UserService = Depends(get_user_service),  # noqa: B008
) -> None:
    service.delete_user(principal, user_id)
