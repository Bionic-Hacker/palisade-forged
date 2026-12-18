"""Scans under approval (ADR-0023): the scopes Palisade may scan, and each scan it started.

A scope exists only with a second person's approval (a deferred trigger checks the approval at
commit) and is never edited: a change is a new scope that replaces it. A scan's targets lie
inside its scope's networks (a trigger checks that with PostgreSQL's ``<<=``). Neither table is
ever deleted from: they are the record of what Palisade scanned, when, and who asked.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKeyConstraint,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import SCHEMA, Base
from app.models._types import StrEnumType, created_at, timestamp, uuid_pk
from app.models.tenant import tenant_fk

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeStatus(StrEnum):
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"  # final: a scope is replaced or retired, never revived


class RunStatus(StrEnum):
    QUEUED = "QUEUED"  # waiting for the scope's hours, or for another scan to finish
    RUNNING = "RUNNING"
    DONE = "DONE"
    STOPPED = "STOPPED"  # stopped: cancelled, its scope retired, or its hours ended
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"  # cancelled before it started

    @property
    def final(self) -> bool:
        return self not in (RunStatus.QUEUED, RunStatus.RUNNING)


class ScanScope(Base):
    __tablename__ = "scan_scopes"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_scan_scopes_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            [f"{SCHEMA}.integrations.tenant_id", f"{SCHEMA}.integrations.id"],
            name="fk_scan_scopes_integration",
            ondelete="RESTRICT",
        ),
        CheckConstraint("status IN ('ACTIVE','RETIRED')", name="status_known"),
        CheckConstraint("(status = 'RETIRED') = (retired_at IS NOT NULL)", name="retired_has_time"),
        CheckConstraint("cardinality(networks) BETWEEN 1 AND 64", name="networks_count"),
        CheckConstraint("cardinality(excluded) <= 64", name="excluded_count"),
        CheckConstraint("days BETWEEN 1 AND 127", name="days_range"),
        CheckConstraint(
            "start_minute BETWEEN 0 AND 1439 AND end_minute BETWEEN 1 AND 1440 "
            "AND start_minute <> end_minute",
            name="hours_range",
        ),
        CheckConstraint("cadence_days IS NULL OR cadence_days BETWEEN 1 AND 90", name="cadence"),
        CheckConstraint("char_length(name) BETWEEN 1 AND 100", name="name_length"),
        Index(
            "uq_scan_scopes_one_active_name",
            "tenant_id",
            "integration_id",
            "name",
            unique=True,
            postgresql_where=text("status = 'ACTIVE'"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    integration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    networks: Mapped[list[Network]] = mapped_column(ARRAY(CIDR), nullable=False)
    excluded: Mapped[list[Network]] = mapped_column(ARRAY(CIDR), nullable=False)
    # When scans may run: days of the week as a bitmask (Monday = 1 ... Sunday = 64), and minutes
    # after local midnight. An end before the start runs overnight.
    days: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    start_minute: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    end_minute: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False)
    cadence_days: Mapped[int | None] = mapped_column(SmallInteger)
    next_run_at: Mapped[datetime | None] = timestamp()
    status: Mapped[ScopeStatus] = mapped_column(
        StrEnumType(ScopeStatus, 8), nullable=False, default=ScopeStatus.ACTIVE
    )
    approval_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    replaces_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    proposed_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    approved_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    created_at: Mapped[datetime] = created_at()
    retired_at: Mapped[datetime | None] = timestamp()
    retired_by_label: Mapped[str | None] = mapped_column(String(254))


class ScanRun(Base):
    __tablename__ = "scan_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "scope_id"],
            [f"{SCHEMA}.scan_scopes.tenant_id", f"{SCHEMA}.scan_scopes.id"],
            name="fk_scan_runs_scope",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('QUEUED','RUNNING','DONE','STOPPED','FAILED','CANCELLED')",
            name="status_known",
        ),
        CheckConstraint("cardinality(targets) BETWEEN 1 AND 64", name="targets_count"),
        CheckConstraint("progress IS NULL OR progress BETWEEN 0 AND 100", name="progress_range"),
        CheckConstraint(
            "status NOT IN ('RUNNING','DONE','STOPPED') OR started_at IS NOT NULL",
            name="started_has_time",
        ),
        CheckConstraint(
            "(status IN ('DONE','STOPPED','FAILED','CANCELLED')) = (finished_at IS NOT NULL)",
            name="finished_has_time",
        ),
        Index("ix_scan_runs_tenant_requested", "tenant_id", "requested_at"),
        # One scan at a time per Greenbone: the others wait their turn.
        Index(
            "uq_scan_runs_one_running",
            "tenant_id",
            "integration_id",
            unique=True,
            postgresql_where=text("status = 'RUNNING'"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    scope_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    integration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    targets: Mapped[list[Network]] = mapped_column(ARRAY(CIDR), nullable=False)
    status: Mapped[RunStatus] = mapped_column(
        StrEnumType(RunStatus, 10), nullable=False, default=RunStatus.QUEUED
    )
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # None: the scope's cadence
    requested_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    requested_at: Mapped[datetime] = created_at()
    started_at: Mapped[datetime | None] = timestamp()
    finished_at: Mapped[datetime | None] = timestamp()
    progress: Mapped[int | None] = mapped_column(SmallInteger)
    stop_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    stopped_by_label: Mapped[str | None] = mapped_column(String(254))
    gmp_target_id: Mapped[str | None] = mapped_column(String(36))
    gmp_task_id: Mapped[str | None] = mapped_column(String(36))
    gmp_report_id: Mapped[str | None] = mapped_column(String(36))
    detail: Mapped[str | None] = mapped_column(String(300))
