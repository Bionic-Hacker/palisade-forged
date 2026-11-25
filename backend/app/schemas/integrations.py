"""Integration registry API shapes (ADR-0032). No credential or setting value is ever returned."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

from app.core.provenance import Provenance
from app.integrations.base import AdapterMode, Category, IntegrationStatus, PrerequisiteKind


class PrerequisiteOut(BaseModel):
    kind: PrerequisiteKind
    text: str


class ConnectionTestOut(BaseModel):
    tested_at: datetime
    actor_label: str
    ok: bool
    status: IntegrationStatus
    provenance: Provenance
    detail: str
    missing: list[str]


class IntegrationOut(BaseModel):
    key: str
    name: str
    provider: str
    category: Category
    auth_method: str
    mode: AdapterMode
    status: IntegrationStatus
    provenance: Provenance  # what its data is labelled today
    real_provenance: Provenance  # what its data will be labelled once connected
    permissions_requested: list[str]
    permissions_granted: list[str]
    prerequisites: list[PrerequisiteOut]
    settings_required: list[str]  # PALISADE_* variable names, never their values
    data_sources: list[str]
    actions: list[str]
    phase: int
    notes: str
    detail: str
    last_tested_at: datetime | None
    last_success_at: datetime | None
    last_error: str | None
    last_error_at: datetime | None


class IntegrationList(BaseModel):
    items: list[IntegrationOut]


class IntegrationDetail(IntegrationOut):
    recent_tests: list[ConnectionTestOut]
