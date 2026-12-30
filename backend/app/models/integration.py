"""Integrations: a tenant's connections to its security tools (ADR-0006).

An integration is an instance of a catalog connector (app/integrations/catalog.py) with its own
address, credential and health. Its lifecycle is ACTIVE -> PAUSED -> ACTIVE, or -> DISCONNECTED,
which is final. Integrations are never deleted: the data they produced keeps pointing at them
through its provenance label, so history stays explainable. Disconnecting wipes the credential.

An integration's mode decides the provenance of everything it produces: a LIVE integration's data
is labelled LIVE (or IMPORTED, for file-import connectors), a SIMULATED integration's data is
labelled SIMULATED and never counts towards posture.

Health checks are an append-only history, and the first table to carry provenance labels.
Assets (app/models/asset.py) are the first data an integration's sync produces.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.provenance import ProvenanceMixin, provenance_constraints
from app.db.base import SCHEMA, Base
from app.models._types import StrEnumType, timestamp, uuid_pk
from app.models._types import created_at as now_column
from app.models.tenant import tenant_fk


class IntegrationStatus(StrEnum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    DISCONNECTED = "DISCONNECTED"


class IntegrationMode(StrEnum):
    LIVE = "LIVE"  # a real tool
    SIMULATED = "SIMULATED"  # a built-in stand-in for demos and training: touches no network


class Health(StrEnum):
    UNKNOWN = "UNKNOWN"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    DOWN = "DOWN"


class Integration(Base):
    __tablename__ = "integrations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_integrations_tenant_name"),
        # The target of tenant-scoped (tenant_id, integration_id) foreign keys: see
        # app.core.provenance.provenance_constraints for why they are composite.
        UniqueConstraint("tenant_id", "id", name="uq_integrations_tenant_id"),
        CheckConstraint("status IN ('ACTIVE','PAUSED','DISCONNECTED')", name="status_known"),
        CheckConstraint("mode IN ('LIVE','SIMULATED')", name="mode_known"),
        CheckConstraint("health IN ('UNKNOWN','HEALTHY','DEGRADED','DOWN')", name="health_known"),
        # A disconnected integration holds no credential, and says when it was disconnected.
        CheckConstraint(
            "(status = 'DISCONNECTED') = (disconnected_at IS NOT NULL) AND "
            "(status <> 'DISCONNECTED' OR credential_sealed IS NULL)",
            name="disconnected_has_no_credential",
        ),
        CheckConstraint(
            "(credential_sealed IS NULL) = (credential_fingerprint IS NULL)",
            name="credential_fingerprint_matches",
        ),
        # Greenbone's scan-only login (ADR-0023): sealed under the worker's key, wiped with the
        # other credential when the integration is disconnected.
        CheckConstraint(
            "(scan_credential_sealed IS NULL) = (scan_credential_fingerprint IS NULL) AND "
            "(status <> 'DISCONNECTED' OR scan_credential_sealed IS NULL)",
            name="scan_credential_consistent",
        ),
        CheckConstraint(
            "tls_pin_sha256 IS NULL OR tls_pin_sha256 ~ '^[0-9a-f]{64}$'", name="tls_pin_format"
        ),
        CheckConstraint(
            "(tls_pin_sha256 IS NULL) = (tls_pinned_at IS NULL)", name="tls_pin_has_time"
        ),
        # The same rule as app.integrations.wazuh_indexer.VULN_INDEX_PATTERN, with plain groups:
        # SQLAlchemy would take the ":wazuh" of a non-capturing "(?:wazuh" for a bind parameter.
        CheckConstraint(
            "vulnerability_index IS NULL OR vulnerability_index ~ "
            "'^(wazuh-states-vulnerabilities-|palisade-fixture-)"
            "(\\*|[a-z0-9][a-z0-9._-]{0,79}\\*?)$'",
            name="vulnerability_index_allowed",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    connector: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    base_url: Mapped[str | None] = mapped_column(String(512))
    mode: Mapped[IntegrationMode] = mapped_column(StrEnumType(IntegrationMode, 16), nullable=False)
    status: Mapped[IntegrationStatus] = mapped_column(
        StrEnumType(IntegrationStatus, 16), nullable=False, default=IntegrationStatus.ACTIVE
    )
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Sealed by app.security.secrets.SecretBox, bound to this row; never returned by the API.
    credential_sealed: Mapped[bytes | None] = mapped_column(LargeBinary)
    credential_fingerprint: Mapped[str | None] = mapped_column(String(32))
    credential_set_at: Mapped[datetime | None] = timestamp()
    # Greenbone's scan-only login (ADR-0023). Sealed by app.security.secrets.ScanBox under a key
    # only the worker holds: the API stores the bytes with the row but cannot open them.
    scan_credential_sealed: Mapped[bytes | None] = mapped_column(LargeBinary)
    scan_credential_fingerprint: Mapped[str | None] = mapped_column(String(32))
    scan_credential_set_at: Mapped[datetime | None] = timestamp()
    # The SHA-256 of the one certificate this server may present (ADR-0009). When set, it
    # replaces the CA check: a self-signed lab tool is trusted exactly, never "verify off".
    tls_pin_sha256: Mapped[str | None] = mapped_column(String(64))
    tls_pinned_at: Mapped[datetime | None] = timestamp()
    last_synced_at: Mapped[datetime | None] = timestamp()
    sync_detail: Mapped[str | None] = mapped_column(String(500))
    # Where the next alert read starts (app.integrations.wazuh_indexer.Cursor), for connectors
    # that sync alerts.
    alert_cursor: Mapped[str | None] = mapped_column(String(200))
    # The index vulnerabilities are read from, for connectors that sync them; NULL is Wazuh's own
    # (wazuh-states-vulnerabilities-*). Set when the integration is registered and never changed:
    # pointing a running integration at another index would resolve every finding it had opened.
    vulnerability_index: Mapped[str | None] = mapped_column(String(100))
    health: Mapped[Health] = mapped_column(
        StrEnumType(Health, 16), nullable=False, default=Health.UNKNOWN
    )
    health_detail: Mapped[str | None] = mapped_column(String(200))
    last_checked_at: Mapped[datetime | None] = timestamp()
    created_by_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    created_by_label: Mapped[str] = mapped_column(String(254), nullable=False)
    created_at: Mapped[datetime] = now_column()
    updated_at: Mapped[datetime] = now_column()
    disconnected_at: Mapped[datetime | None] = timestamp()


class IntegrationHealthCheck(ProvenanceMixin, Base):
    __tablename__ = "integration_health_checks"
    __table_args__ = (
        *provenance_constraints("integration_health_checks"),
        CheckConstraint("outcome IN ('HEALTHY','DEGRADED','DOWN')", name="outcome_known"),
        ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            [f"{SCHEMA}.integrations.tenant_id", f"{SCHEMA}.integrations.id"],
            name="fk_integration_health_checks_integration",
            ondelete="RESTRICT",
        ),
        Index("ix_integration_health_checks_integration_checked", "integration_id", "checked_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    integration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    outcome: Mapped[Health] = mapped_column(StrEnumType(Health, 16), nullable=False)
    detail: Mapped[str] = mapped_column(String(200), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    checked_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
