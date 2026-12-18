"""FedRAMP evaluation and report settings API shapes (ADR-0022)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, Field, field_validator

from app.models.fedramp import CertificationClass, Mitigation
from app.schemas.auth import StrictModel


def _blank_to_none(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


class EvaluationIn(StrictModel):
    """One evaluation of one finding: FedRAMP's VER-EVA judgments."""

    internet_reachable: bool
    likely_exploitable: bool
    pain: int | None = Field(default=None, ge=0, le=5)
    false_positive: bool = False
    mitigation: Mitigation = Mitigation.NONE
    potential_agency_impact: str | None = Field(default=None, max_length=2000)
    notes: str | None = Field(default=None, max_length=4000)
    next_reduction_at: AwareDatetime | None = None
    next_reduction_target: int | None = Field(default=None, ge=0, le=4)

    @field_validator("potential_agency_impact", "notes")
    @classmethod
    def _text(cls, value: str | None) -> str | None:
        return _blank_to_none(value)


class EvaluationOut(BaseModel):
    id: uuid.UUID
    evaluated_at: datetime
    evaluated_by: str
    internet_reachable: bool
    likely_exploitable: bool
    pain: int | None
    false_positive: bool
    mitigation: Mitigation
    potential_agency_impact: str | None
    notes: str | None
    next_reduction_at: datetime | None
    next_reduction_target: int | None


class Suggestion(BaseModel):
    """What Palisade already knows, offered as a starting point. The engineer decides."""

    internet_reachable: bool
    internet_reachable_why: str
    likely_exploitable: bool
    likely_exploitable_why: str


class EvaluationHistory(BaseModel):
    items: list[EvaluationOut]  # oldest first; the last is the current evaluation
    suggestion: Suggestion


class SettingsIn(StrictModel):
    certification_class: CertificationClass
    package_uri: str | None = Field(default=None, max_length=2048)

    @field_validator("package_uri")
    @classmethod
    def _https(cls, value: str | None) -> str | None:
        value = _blank_to_none(value)
        if value is not None and (
            not value.startswith("https://") or any(c.isspace() for c in value)
        ):
            raise ValueError("must be an https:// link")
        return value


class SettingsOut(BaseModel):
    configured: bool  # a package link is set, so reports can be produced
    certification_class: CertificationClass
    package_uri: str | None
    vdt_reported_to: datetime | None
    avi_reported_to: datetime | None
    updated_at: datetime | None
    updated_by: str | None
    unevaluated: int  # open findings from live tools nobody has evaluated
