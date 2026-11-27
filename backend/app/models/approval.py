"""Approval requests: the four-eyes rule for high-risk actions (spec §28, ADR-0005).

A high-risk action is not performed when it is asked for. It becomes a request that a second,
different person with the right permission approves or rejects before it expires; approval runs
the action. The rule is enforced three times: by the service, by a CHECK constraint (the decider
can never be the requester) and by a trigger that freezes a request once it is decided.

Requester and decider are stored as id plus label rather than foreign keys, like the audit log:
deleting an account must not delete the record of what it asked for or approved.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, Index, String, Text, Uuid, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models._types import StrEnumType, created_at, timestamp, uuid_pk
from app.models.tenant import tenant_fk


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"  # approved and the action ran
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"  # withdrawn by the requester
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"  # approved, but the action could no longer run (the target changed)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING','APPROVED','REJECTED','CANCELLED','EXPIRED','FAILED')",
            name="status_known",
        ),
        # Four eyes, enforced by the database: nobody decides their own request.
        CheckConstraint(
            "decided_by_id IS NULL OR decided_by_id <> requested_by_id", name="four_eyes"
        ),
        CheckConstraint(
            "(status = 'PENDING') = (decided_at IS NULL)", name="decided_iff_not_pending"
        ),
        CheckConstraint("expires_at > requested_at", name="expires_after_request"),
        # At most one open request per action and target.
        Index(
            "uq_approval_requests_one_pending",
            "tenant_id",
            "action",
            "target_id",
            unique=True,
            postgresql_where=text("status = 'PENDING'"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    target_label: Mapped[str] = mapped_column(String(254), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    reason: Mapped[str | None] = mapped_column(Text)
    status: Mapped[ApprovalStatus] = mapped_column(
        StrEnumType(ApprovalStatus, 16), nullable=False, default=ApprovalStatus.PENDING
    )
    requested_by_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    requested_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    requested_at: Mapped[datetime] = created_at()
    expires_at: Mapped[datetime] = timestamp(nullable=False)
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    decided_by_label: Mapped[str | None] = mapped_column(String(254))
    decided_at: Mapped[datetime | None] = timestamp()
    decision_note: Mapped[str | None] = mapped_column(Text)
