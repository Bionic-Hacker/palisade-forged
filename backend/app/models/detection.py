"""Detections: alerts raised by a tenant's tools, kept as evidence (ADR-0010).

A detection is one alert exactly as one tool raised it: a Wazuh alert today, a Suricata or
Velociraptor finding later. Rows are append-only: the app role may SELECT and INSERT, never
UPDATE or DELETE (migration 0006). What people do about a detection (acknowledge, assign, close)
will be recorded beside it, never by editing it.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from app.core.provenance import ProvenanceMixin, provenance_constraints
from app.db.base import SCHEMA, Base
from app.models._types import StrEnumType, uuid_pk
from app.models.tenant import tenant_fk


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


def severity_for_wazuh_level(level: int) -> Severity:
    """The bands Wazuh's own dashboard uses: 15+ critical, 12-14 high, 7-11 medium, 0-6 low."""
    if level >= 15:
        return Severity.CRITICAL
    if level >= 12:
        return Severity.HIGH
    if level >= 7:
        return Severity.MEDIUM
    return Severity.LOW


class Detection(ProvenanceMixin, Base):
    __tablename__ = "detections"
    __table_args__ = (
        *provenance_constraints("detections"),
        ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            [f"{SCHEMA}.integrations.tenant_id", f"{SCHEMA}.integrations.id"],
            name="fk_detections_integration",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            [f"{SCHEMA}.assets.tenant_id", f"{SCHEMA}.assets.id"],
            name="fk_detections_asset",
            ondelete="RESTRICT",
        ),
        # The tool's own alert identifier: a re-read alert is recognised, never stored twice.
        UniqueConstraint("tenant_id", "integration_id", "source_ref", name="uq_detections_source"),
        CheckConstraint("source_ref IS NOT NULL", name="source_ref_required"),
        CheckConstraint("rule_level BETWEEN 0 AND 16", name="rule_level_range"),
        CheckConstraint("severity IN ('critical', 'high', 'medium', 'low')", name="severity_known"),
        Index("ix_detections_tenant_detected", "tenant_id", "detected_at"),
        Index("ix_detections_tenant_severity", "tenant_id", "severity"),
        Index("ix_detections_asset", "tenant_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    integration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    severity: Mapped[Severity] = mapped_column(StrEnumType(Severity, 16), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(16), nullable=False)
    rule_level: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    rule_groups: Mapped[list[str]] = mapped_column(ARRAY(String(64)), nullable=False, default=list)
    mitre_techniques: Mapped[list[str]] = mapped_column(
        ARRAY(String(16)), nullable=False, default=list
    )
    mitre_tactics: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), nullable=False, default=list
    )
    agent_id: Mapped[str | None] = mapped_column(String(16))
    host_name: Mapped[str | None] = mapped_column(String(255))
    host_ip: Mapped[str | None] = mapped_column(String(64))
    # The asset this alert is about, when the tool's agent is in the inventory.
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    location: Mapped[str | None] = mapped_column(String(255))
    full_log: Mapped[str | None] = mapped_column(String(2000))
