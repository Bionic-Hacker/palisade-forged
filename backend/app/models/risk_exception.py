"""Risk exceptions: an approved, expiring decision not to meet one finding's deadline (ADR-0014).

An exception is never a change to the finding. Its deadline, status and history stay exactly as
they were; the exception is a separate record beside it, so the evidence of what was due and when
survives every decision. While an exception is in force, the finding is not counted as overdue.
When it expires (or is revoked), the deadline applies again: a finding whose date has passed is
overdue at once.

How it comes to exist:

* someone holding ``exceptions:request`` asks, with a reason and a length, through the four-eyes
  approval workflow (ADR-0005);
* a *different* person holding ``exceptions:approve`` approves it, which runs the grant: the
  rules are checked again at that moment, and the exception starts then;
* anyone holding ``exceptions:approve`` may revoke one early (tightening needs no second person).

Enforced by the database as well as the service: the approver is never the requester (CHECK),
an exception lasts at most 180 days whatever the settings say (CHECK), and once granted nothing
about it changes except a single, one-way revocation (trigger). There is no renewal: a new
exception after expiry is a new request and a new approval.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import SCHEMA, Base
from app.models._types import timestamp, uuid_pk
from app.models.tenant import tenant_fk

HARD_MAX_DAYS = 180  # the database's ceiling; settings may only be stricter


class ExceptionStatus(StrEnum):
    """Worked out from the record and the clock, never stored."""

    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class RiskException(Base):
    __tablename__ = "risk_exceptions"
    __table_args__ = (
        UniqueConstraint("approval_id", name="one_per_approval"),
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            [f"{SCHEMA}.findings.tenant_id", f"{SCHEMA}.findings.id"],
            name="fk_risk_exceptions_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint("approved_by_id <> requested_by_id", name="four_eyes"),
        CheckConstraint("days BETWEEN 1 AND 180", name="days_range"),
        CheckConstraint("expires_at = granted_at + make_interval(days => days)", name="expiry"),
        CheckConstraint(
            "(revoked_at IS NULL) = (revoked_by_id IS NULL) "
            "AND (revoked_at IS NULL) = (revoked_by_label IS NULL) "
            "AND (revoked_at IS NULL) = (revoke_reason IS NULL)",
            name="revocation_complete",
        ),
        CheckConstraint("char_length(reason) >= 20", name="reason_given"),
        Index("ix_risk_exceptions_tenant_finding", "tenant_id", "finding_id", "expires_at"),
        Index("ix_risk_exceptions_tenant_id", "tenant_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    approval_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    days: Mapped[int] = mapped_column(Integer, nullable=False)
    granted_at: Mapped[datetime] = timestamp(nullable=False)
    expires_at: Mapped[datetime] = timestamp(nullable=False)
    # As in approvals and the audit log: id and label, not a foreign key, so removing an account
    # never removes the record of what it asked for or approved.
    requested_by_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    requested_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    approved_by_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    approved_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    revoked_at: Mapped[datetime | None] = timestamp()
    revoked_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    revoked_by_label: Mapped[str | None] = mapped_column(String(254))
    revoke_reason: Mapped[str | None] = mapped_column(Text)

    def status_at(self, now: datetime) -> ExceptionStatus:
        if self.revoked_at is not None:
            return ExceptionStatus.REVOKED
        return ExceptionStatus.ACTIVE if now < self.expires_at else ExceptionStatus.EXPIRED
