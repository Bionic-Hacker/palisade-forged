"""The asset inventory (ADR-0009)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.core.provenance import Provenance
from app.schemas.vulnerabilities import AssetVulnerabilityCounts


class AssetOut(BaseModel):
    id: uuid.UUID
    hostname: str
    ip_address: str | None
    os_name: str | None
    os_version: str | None
    os_platform: str | None
    agent_status: str
    agent_version: str | None
    groups: list[str]
    registered_at: datetime | None
    last_seen_at: datetime | None
    first_synced_at: datetime
    last_synced_at: datetime
    removed_at: datetime | None
    # Where it came from: the label, the integration, and the tool's own identifier.
    provenance: Provenance
    integration_id: uuid.UUID
    integration_name: str
    connector: str
    source_ref: str
    observed_at: datetime
    # Open vulnerabilities on this host; None for a role that may not read vulnerabilities.
    open_vulnerabilities: AssetVulnerabilityCounts | None = None


class AssetCounts(BaseModel):
    total: int
    active: int
    disconnected: int
    never_connected: int
    other: int
    removed: int


class AssetList(BaseModel):
    items: list[AssetOut]
    total: int  # matching the filters, before the limit
    counts: AssetCounts  # across the whole inventory, removed hosts counted apart
