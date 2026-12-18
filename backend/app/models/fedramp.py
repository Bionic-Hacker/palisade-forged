"""FedRAMP's vulnerability evaluation, per finding, and a tenant's FedRAMP report settings
(ADR-0022).

FedRAMP's Consolidated Rules for 2026 (VER-EVA) make three judgments the provider's, per
vulnerability: is it likely exploitable (LEV), is it internet-reachable (IRV), and what is its
Potential Agency Impact N-rating (PAIN, 0 to 5). They cannot be computed from a CVSS score, so
an engineer records them. Each evaluation is a new row, never an edit: the report must show the
history of the rating and every reduction in it (VER-RPT-VDT).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    SmallInteger,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import SCHEMA, Base
from app.models._types import timestamp, uuid_pk
from app.models.tenant import tenant_fk


class Mitigation(StrEnum):
    """How far the risk has been brought down while the vulnerability is still detected."""

    NONE = "none"
    PARTIAL = "partial"  # FedRAMP: partially mitigated (FRD-PMV)
    FULL = "full"  # FedRAMP: fully mitigated (FRD-FMV): negligible risk, still detected


class CertificationClass(StrEnum):
    """Which class's response timeframes decide "overdue" in the report (VDR-TFR-PVR)."""

    B = "B"
    C = "C"
    D = "D"


class FindingEvaluation(Base):
    __tablename__ = "finding_evaluations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            [f"{SCHEMA}.findings.tenant_id", f"{SCHEMA}.findings.id"],
            name="fk_finding_evaluations_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint("pain BETWEEN 0 AND 5", name="pain_range"),
        # A rating, unless it is not a vulnerability at all: FedRAMP asks providers not to
        # invent one for a false positive.
        CheckConstraint("false_positive OR pain IS NOT NULL", name="rated_unless_false_positive"),
        CheckConstraint("mitigation IN ('none', 'partial', 'full')", name="mitigation_known"),
        CheckConstraint(
            "(next_reduction_at IS NULL) = (next_reduction_target IS NULL)",
            name="next_reduction_complete",
        ),
        CheckConstraint(
            "next_reduction_target IS NULL OR "
            "(next_reduction_target BETWEEN 0 AND 4 AND next_reduction_target < pain)",
            name="next_reduction_lowers",
        ),
        CheckConstraint("char_length(evaluated_by_label) > 0", name="evaluator_named"),
        Index("ix_finding_evaluations_tenant_finding", "tenant_id", "finding_id", "evaluated_at"),
        Index("ix_finding_evaluations_tenant_id", "tenant_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    evaluated_at: Mapped[datetime] = timestamp(nullable=False)
    evaluated_by_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    evaluated_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    internet_reachable: Mapped[bool] = mapped_column(Boolean, nullable=False)
    likely_exploitable: Mapped[bool] = mapped_column(Boolean, nullable=False)
    pain: Mapped[int | None] = mapped_column(SmallInteger)
    false_positive: Mapped[bool] = mapped_column(Boolean, nullable=False)
    mitigation: Mapped[str] = mapped_column(String(8), nullable=False)
    potential_agency_impact: Mapped[str | None] = mapped_column(Text)
    notes: Mapped[str | None] = mapped_column(Text)
    next_reduction_at: Mapped[datetime | None] = timestamp()
    next_reduction_target: Mapped[int | None] = mapped_column(SmallInteger)


class FedrampSettings(Base):
    """One row per tenant: the certification class, the package link the reports name, and
    where the last report of each kind ended, so the next one starts there (VER-RPT-PER)."""

    __tablename__ = "fedramp_settings"
    __table_args__ = (
        CheckConstraint("certification_class IN ('B', 'C', 'D')", name="class_known"),
        CheckConstraint(
            "package_uri IS NULL OR package_uri ~ '^https://'", name="package_uri_https"
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey(f"{SCHEMA}.tenants.id", ondelete="RESTRICT"), primary_key=True
    )
    certification_class: Mapped[str] = mapped_column(String(1), nullable=False)
    package_uri: Mapped[str | None] = mapped_column(String(2048))
    vdt_reported_to: Mapped[datetime | None] = timestamp()
    avi_reported_to: Mapped[datetime | None] = timestamp()
    updated_at: Mapped[datetime] = timestamp(nullable=False)
    updated_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
