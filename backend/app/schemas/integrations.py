"""Integration registry models (ADR-0006). Credentials are write-only: no response carries one."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.core.provenance import Provenance
from app.integrations.catalog import Category, CredentialKind, DataKind, HealthCheck, Ingestion
from app.models.integration import Health, IntegrationMode, IntegrationStatus
from app.schemas.auth import StrictModel


class ConnectorOut(BaseModel):
    key: str
    name: str
    category: Category
    open_source: bool
    ingestion: Ingestion
    health_check: HealthCheck
    credential: CredentialKind
    produces: list[DataKind]
    summary: str
    default_port: int | None
    # Has a client that signs in for its health check (not just a reachability probe).
    authenticated_health: bool
    # Can pull its assets into the inventory with "Sync assets".
    syncs_assets: bool
    # Can pull its alerts into Detections with "Sync alerts".
    syncs_alerts: bool
    syncs_vulnerabilities: bool
    # Reads its scans' finished reports into network findings with "Sync scan results".
    syncs_scan_results: bool


class ConnectorList(BaseModel):
    items: list[ConnectorOut]


class IntegrationOut(BaseModel):
    id: uuid.UUID
    connector: str
    connector_name: str
    name: str
    base_url: str | None
    mode: IntegrationMode
    # What everything this integration produces is labelled as.
    data_provenance: Provenance
    status: IntegrationStatus
    verify_tls: bool
    # The SHA-256 of the one certificate the server may present, as openssl prints it.
    tls_pin: str | None
    tls_pinned_at: datetime | None
    # Whether a stored login may be sent: the certificate is verified by a CA, or pinned.
    tls_trusted: bool
    credential_set: bool
    credential_fingerprint: str | None
    credential_set_at: datetime | None
    # Greenbone's scan-only login (ADR-0023): set or not, never readable by the API.
    scan_login_set: bool = False
    scan_login_set_at: datetime | None = None
    health: Health
    health_detail: str | None
    last_checked_at: datetime | None
    last_synced_at: datetime | None
    sync_detail: str | None
    # Where vulnerabilities are read from, for connectors that sync them (None otherwise).
    vulnerability_index: str | None
    created_by: str
    created_at: datetime
    updated_at: datetime
    disconnected_at: datetime | None


class IntegrationList(BaseModel):
    items: list[IntegrationOut]


class IntegrationCreate(StrictModel):
    connector: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=100)
    base_url: str | None = Field(default=None, max_length=512)
    mode: IntegrationMode = IntegrationMode.LIVE
    verify_tls: bool = True
    credential: str | None = Field(default=None, min_length=1, max_length=16_384)
    # Connectors that sync vulnerabilities only. Omitted: Wazuh's own state indices. Fixed at
    # registration: there is no way to change it afterwards (see Integration.vulnerability_index).
    vulnerability_index: str | None = Field(default=None, min_length=1, max_length=100)


class IntegrationUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    # Changing the address wipes the stored credential (it was issued for the old address).
    base_url: str | None = Field(default=None, max_length=512)
    verify_tls: bool | None = None
    # PAUSED needs a second engineer for a LIVE integration; ACTIVE (resume) does not.
    status: IntegrationStatus | None = None
    reason: str | None = Field(default=None, max_length=500)


class CredentialSet(StrictModel):
    credential: str = Field(min_length=1, max_length=16_384)


class DisconnectRequest(StrictModel):
    reason: str | None = Field(default=None, max_length=500)


class HealthCheckOut(BaseModel):
    id: uuid.UUID
    outcome: Health
    detail: str
    status_code: int | None
    latency_ms: int | None
    checked_at: datetime
    provenance: Provenance
    source_integration_id: uuid.UUID | None


class HealthCheckList(BaseModel):
    items: list[HealthCheckOut]


class CertificateOut(BaseModel):
    """The certificate a server presents right now, read without trusting it."""

    sha256: str  # colon-separated upper-case hex, the form openssl prints
    subject: str
    issuer: str
    self_signed: bool
    not_before: datetime
    not_after: datetime
    dns_names: list[str]
    key: str
    matches_pin: bool | None  # None when nothing is pinned


class PinRequest(StrictModel):
    # Accepts AB:CD:... (openssl's form) or plain hex.
    sha256: str = Field(min_length=64, max_length=100)


class VulnerabilitySyncOut(BaseModel):
    total: int
    opened: int
    reopened: int
    resolved: int
    open_now: int
    # False when the read was incomplete: nothing was resolved (ADR-0012).
    complete: bool
    detail: str


class SyncOut(BaseModel):
    kind: Literal["assets", "alerts", "scan"]
    provenance: Provenance
    total: int
    created: int
    updated: int
    unchanged: int
    removed: int
    restored: int
    synced_at: datetime
    detail: str
    vulnerabilities: VulnerabilitySyncOut | None = None
