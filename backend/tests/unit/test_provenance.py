"""Provenance labels (ADR-0006): every table of security data says where its rows came from."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import CheckConstraint, ForeignKeyConstraint

from app.core.provenance import (
    COUNTS_TOWARDS_POSTURE,
    LABEL_CHECK_SQL,
    Provenance,
    ProvenanceError,
    check_label,
)
from app.db.models import Base

COLUMNS = {"provenance", "source_integration_id", "source_ref", "observed_at"}


def _labelled_tables():  # type: ignore[no-untyped-def]
    return [t for t in Base.metadata.sorted_tables if "provenance" in t.c]


def test_there_is_at_least_one_labelled_table() -> None:
    assert sorted(t.name for t in _labelled_tables()) == [
        "assets",
        "detections",
        "findings",
        "integration_health_checks",
    ]


@pytest.mark.parametrize("table", _labelled_tables(), ids=lambda t: t.name)
def test_every_labelled_table_carries_the_whole_label(table) -> None:  # type: ignore[no-untyped-def]
    assert set(table.c.keys()) >= COLUMNS
    assert table.c.provenance.nullable is False
    assert table.c.observed_at.nullable is False
    checks = [c for c in table.constraints if isinstance(c, CheckConstraint)]
    assert any(str(c.sqltext) == LABEL_CHECK_SQL for c in checks), "label rule CHECK missing"


@pytest.mark.parametrize("table", _labelled_tables(), ids=lambda t: t.name)
def test_the_source_integration_is_in_the_same_tenant(table) -> None:  # type: ignore[no-untyped-def]
    fks = [
        c
        for c in table.constraints
        if isinstance(c, ForeignKeyConstraint) and "source_integration_id" in c.column_keys
    ]
    assert len(fks) == 1
    assert fks[0].column_keys == ["tenant_id", "source_integration_id"]


@pytest.mark.parametrize("provenance", [Provenance.LIVE, Provenance.IMPORTED])
def test_tool_data_must_name_its_integration(provenance: Provenance) -> None:
    check_label(provenance, uuid.uuid4())
    with pytest.raises(ProvenanceError, match="must name"):
        check_label(provenance, None)


@pytest.mark.parametrize("provenance", [Provenance.MANUAL, Provenance.SIMULATED, Provenance.DEMO])
def test_other_data_cannot_claim_an_integration(provenance: Provenance) -> None:
    check_label(provenance, None)
    with pytest.raises(ProvenanceError, match="cannot claim"):
        check_label(provenance, uuid.uuid4())


def test_only_tool_data_counts_towards_posture() -> None:
    assert {Provenance.LIVE, Provenance.IMPORTED} == COUNTS_TOWARDS_POSTURE
    assert Provenance.SIMULATED not in COUNTS_TOWARDS_POSTURE
    assert Provenance.DEMO not in COUNTS_TOWARDS_POSTURE
