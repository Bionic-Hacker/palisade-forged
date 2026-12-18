"""Risk exception API shapes (ADR-0014)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.core.remediation import Tier
from app.models.finding import FindingStatus
from app.models.risk_exception import ExceptionStatus
from app.schemas.auth import StrictModel


class ExceptionRequest(StrictModel):
    """Why the risk should be carried, and for how long. Approval starts the clock."""

    reason: str = Field(min_length=20, max_length=2000)
    days: int = Field(ge=1, le=180)


class ExceptionRevoke(StrictModel):
    reason: str = Field(min_length=5, max_length=500)


class ExceptionSummary(BaseModel):
    id: uuid.UUID
    status: ExceptionStatus
    granted_at: datetime
    expires_at: datetime
    days: int
    reason: str
    requested_by: str
    approved_by: str
    revoked_at: datetime | None
    revoked_by: str | None
    revoke_reason: str | None


class ExceptionOut(ExceptionSummary):
    finding_id: uuid.UUID
    cve: str | None  # None for a network result without a CVE (ADR-0020)
    title: str | None = None  # the finding's title: what names a result without a CVE
    package_name: str | None  # a package vulnerability's
    port: str | None = None  # a network vulnerability's, e.g. 443/tcp (ADR-0017)
    host_name: str | None
    finding_status: FindingStatus
    remediation_tier: Tier | None
    due_at: datetime | None


class ExceptionCounts(BaseModel):
    active: int
    expiring_within_7_days: int
    expired: int
    revoked: int


class ExceptionList(BaseModel):
    items: list[ExceptionOut]
    counts: ExceptionCounts
