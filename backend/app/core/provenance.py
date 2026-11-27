"""Provenance labels: where every piece of security data came from (ADR-0006).

Security decisions are only as good as the data behind them, so every record of security data
(health checks now; alerts, assets, vulnerabilities and endpoint telemetry in Phase 2) carries a
provenance label. It says whether the record came live from a connected tool, was imported from
a file, was entered by a person, was produced by a simulation, or is demo seed data. With it come
the integration it came from, the tool's own identifier for it, and when the tool observed it.

The rules (enforced by ``check_label``, by CHECK constraints on every table that carries a label,
and by tests that scan the metadata):

* LIVE and IMPORTED data names its integration; MANUAL, SIMULATED and DEMO data never does, so a
  simulation can never pose as a real tool;
* only LIVE and IMPORTED data counts towards posture, SLAs and executive metrics
  (``COUNTS_TOWARDS_POSTURE``). Simulated and demo data is shown, labelled, and kept out;
* the label is set when the record is written and never changes.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import SCHEMA
from app.models._types import StrEnumType


class Provenance(StrEnum):
    LIVE = "LIVE"  # pulled from, or pushed by, a connected tool
    IMPORTED = "IMPORTED"  # loaded from a tool's export file (a .nessus report, say)
    MANUAL = "MANUAL"  # entered by a person in Palisade Forged
    SIMULATED = "SIMULATED"  # produced by a simulator or a simulated connector
    DEMO = "DEMO"  # synthetic seed data for demonstration

    @property
    def needs_integration(self) -> bool:
        return self in NAMES_AN_INTEGRATION


NAMES_AN_INTEGRATION = frozenset({Provenance.LIVE, Provenance.IMPORTED})
COUNTS_TOWARDS_POSTURE = frozenset({Provenance.LIVE, Provenance.IMPORTED})


class ProvenanceError(ValueError):
    pass


def check_label(provenance: Provenance, source_integration_id: uuid.UUID | None) -> None:
    """Refuse a label that misstates where data came from."""
    if provenance.needs_integration and source_integration_id is None:
        raise ProvenanceError(f"{provenance} data must name the integration it came from")
    if not provenance.needs_integration and source_integration_id is not None:
        raise ProvenanceError(f"{provenance} data cannot claim to come from an integration")


def _sql_list(values: frozenset[Provenance]) -> str:
    return ", ".join(f"'{v.value}'" for v in sorted(values))


# The same rule as check_label, for the database. Literal values from the enum only.
LABEL_CHECK_SQL = (
    f"provenance IN ({_sql_list(frozenset(Provenance))}) AND "
    f"((provenance IN ({_sql_list(NAMES_AN_INTEGRATION)})) = (source_integration_id IS NOT NULL))"
)


class ProvenanceMixin:
    """The four provenance columns, for every table of security data.

    A table using this must also add ``*provenance_constraints(<table name>)`` to its
    ``__table_args__``: the label rule as a CHECK, and a foreign key to the source integration
    *within the same tenant*. tests/security/test_provenance.py fails for any table with a
    ``provenance`` column that lacks either.
    """

    provenance: Mapped[Provenance] = mapped_column(StrEnumType(Provenance, 16), nullable=False)
    # The tool's own identifier for the record (a Wazuh alert id, a scanner finding id).
    source_ref: Mapped[str | None] = mapped_column(String(256))
    # When the tool observed it, as opposed to when Palisade Forged stored it.
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    source_integration_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)


def provenance_constraints(table: str) -> tuple[CheckConstraint, ForeignKeyConstraint, Index]:
    """The label rule, and the source integration as a composite (tenant_id, id) foreign key.

    Composite on purpose: PostgreSQL checks foreign keys without row-level security, so a plain
    key on the integration ID alone would let a row point at another tenant's integration.
    """
    return (
        CheckConstraint(LABEL_CHECK_SQL, name="provenance_label"),
        ForeignKeyConstraint(
            ["tenant_id", "source_integration_id"],
            [f"{SCHEMA}.integrations.tenant_id", f"{SCHEMA}.integrations.id"],
            name=f"fk_{table}_source_integration",
            ondelete="RESTRICT",
        ),
        Index(f"ix_{table}_source_integration_id", "source_integration_id"),
    )
