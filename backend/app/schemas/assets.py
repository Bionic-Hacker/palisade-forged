"""The asset inventory (ADR-0009)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.core.provenance import Provenance
from app.core.remediation import Exposure
from app.schemas.auth import StrictModel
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
    # Is it reachable from the internet (BOD 26-04, ADR-0013)? unknown counts as exposed.
    exposure: Exposure
    exposure_set_by: str | None
    exposure_set_at: datetime | None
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


class ExposureUpdate(StrictModel):
    """A person's decision about whether the host is reachable from the internet."""

    exposure: Literal["exposed", "internal"]
    reason: str | None = Field(default=None, max_length=500)
