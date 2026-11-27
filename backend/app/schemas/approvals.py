"""Approval request models (ADR-0005)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.models.approval import ApprovalStatus
from app.schemas.auth import StrictModel


class Party(BaseModel):
    id: uuid.UUID
    label: str


class ApprovalOut(BaseModel):
    id: uuid.UUID
    action: str
    description: str
    target_type: str
    target_id: uuid.UUID
    target_label: str
    payload: dict[str, Any]
    reason: str | None
    status: ApprovalStatus
    requested_by: Party
    requested_at: datetime
    expires_at: datetime
    decided_by: Party | None
    decided_at: datetime | None
    decision_note: str | None
    # For the interface: whether this caller may act on it now. The server checks regardless.
    can_decide: bool
    can_cancel: bool


class ApprovalList(BaseModel):
    items: list[ApprovalOut]


class ApprovalReason(StrictModel):
    """Why the requester wants it: shown to the approver and kept in the audit log."""

    reason: str | None = Field(default=None, max_length=500)


class ApproveRequest(StrictModel):
    note: str | None = Field(default=None, max_length=500)


class RejectRequest(StrictModel):
    note: str = Field(min_length=1, max_length=500)
