"""Assets: the hosts a tenant's tools know about, one inventory (ADR-0009).

An asset row is one host *as one integration reports it*: a Wazuh agent today, a Fleet host or a
MeshCentral device later. Reconciling the same machine across tools is a later slice; keeping each
tool's view separate first means every row has exactly one, honest provenance label.

Rows are written by an integration's sync and never deleted: a host the tool stops reporting is
marked removed (``removed_at``), and comes back if it reappears. The provenance label, the owning
integration and the tool's identifier are fixed at insert; the app role may update only the
observed fields (the column grants in migration 0005).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.provenance import ProvenanceMixin, provenance_constraints
from app.db.base import SCHEMA, Base
from app.models._types import timestamp, uuid_pk
from app.models.tenant import tenant_fk

# Columns a sync may change. Everything else is fixed when the row is created.
OBSERVED_COLUMNS = (
    "hostname",
    "ip_address",
    "os_name",
    "os_version",
    "os_platform",
    "agent_status",
    "agent_version",
    "groups",
    "registered_at",
    "last_seen_at",
    "observed_at",
    "last_synced_at",
    "removed_at",
)


class Asset(ProvenanceMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        *provenance_constraints("assets"),
        ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            [f"{SCHEMA}.integrations.tenant_id", f"{SCHEMA}.integrations.id"],
            name="fk_assets_integration",
            ondelete="RESTRICT",
        ),
        # One row per host per integration: the tool's identifier is the key.
        UniqueConstraint("tenant_id", "integration_id", "source_ref", name="uq_assets_source"),
        # Target of tenant-composite foreign keys (detections.asset_id): a row can only point at
        # an asset of its own tenant.
        UniqueConstraint("tenant_id", "id", name="uq_assets_tenant_id"),
        CheckConstraint("source_ref IS NOT NULL", name="source_ref_required"),
        CheckConstraint(
            "removed_at IS NULL OR removed_at >= first_synced_at", name="removed_after_seen"
        ),
        Index("ix_assets_tenant_hostname", "tenant_id", "hostname"),
        CheckConstraint("exposure IN ('unknown', 'exposed', 'internal')", name="exposure_known"),
        CheckConstraint(
            "(exposure = 'unknown') = (exposure_set_at IS NULL)", name="exposure_set_when_set"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    # The integration whose sync owns this row (LIVE or SIMULATED); the provenance columns say
    # what kind of data it is.
    integration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    os_name: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(64))
    os_platform: Mapped[str | None] = mapped_column(String(64))
    agent_status: Mapped[str] = mapped_column(String(32), nullable=False)
    agent_version: Mapped[str | None] = mapped_column(String(64))
    groups: Mapped[list[str]] = mapped_column(ARRAY(String(64)), nullable=False, default=list)
    registered_at: Mapped[datetime | None] = timestamp()
    last_seen_at: Mapped[datetime | None] = timestamp()
    first_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    removed_at: Mapped[datetime | None] = timestamp()
    # Is the host reachable from the internet (BOD 26-04's first question, ADR-0013)? A person
    # decides, never a sync; until then it is unknown, which the deadline engine counts as
    # exposed. Every change is audited.
    exposure: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    exposure_set_by_label: Mapped[str | None] = mapped_column(String(254))
    exposure_set_at: Mapped[datetime | None] = timestamp()
