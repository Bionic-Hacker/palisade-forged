"""Integration registry state and connection tests; wider provenance labels (ADR-0032).

Grants: integration_states SELECT, INSERT, UPDATE (the latest observed status);
integration_connection_tests SELECT, INSERT (every test is kept, never edited).

Provenance gains REAL_AZURE, REAL_EXTERNAL, IMPORTED and MANUAL, so the check constraints on
security_events, incidents and ai_analyses are widened to match.

Revision ID: 0019
Revises: 0018
Create Date: 2026-11-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.migration_helpers import grant_to_app

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
OLD_PROVENANCE = ("REAL_AWS", "LOCAL", "SIMULATED", "DEMO")
PROVENANCE = (
    "REAL_AWS",
    "REAL_AZURE",
    "REAL_EXTERNAL",
    "LOCAL",
    "IMPORTED",
    "MANUAL",
    "SIMULATED",
    "DEMO",
)
STATUS = ("not_configured", "not_verified", "connected", "error", "simulated")
TABLES_WITH_PROVENANCE = ("security_events", "incidents", "ai_analyses")


def _in(column: str, values: Sequence[str]) -> sa.CheckConstraint:
    return sa.CheckConstraint(
        f"{column} IN ({', '.join(repr(v) for v in values)})", name=f"{column}_valid"
    )


def _set_provenance(values: Sequence[str]) -> None:
    for table in TABLES_WITH_PROVENANCE:
        op.drop_constraint("provenance_valid", table, type_="check", schema=S)
        op.create_check_constraint(
            "provenance_valid",
            table,
            f"provenance IN ({', '.join(repr(v) for v in values)})",
            schema=S,
        )


def upgrade() -> None:
    op.create_table(
        "integration_states",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("provenance", sa.String(16), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("granted_permissions", postgresql.JSONB(), nullable=False),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.Text()),
        sa.Column("last_error_at", sa.DateTime(timezone=True)),
        _in("status", STATUS),
        _in("provenance", PROVENANCE),
        schema=S,
    )
    op.create_table(
        "integration_connection_tests",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("integration_key", sa.String(64), nullable=False),
        sa.Column("tested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "actor_id",
            sa.Uuid(),
            sa.ForeignKey(f"{S}.users.id", ondelete="SET NULL"),
        ),
        sa.Column("actor_label", sa.String(254), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("provenance", sa.String(16), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("missing", postgresql.JSONB(), nullable=False),
        _in("status", STATUS),
        _in("provenance", PROVENANCE),
        schema=S,
    )
    op.create_index(
        op.f("ix_integration_connection_tests_integration_key"),
        "integration_connection_tests",
        ["integration_key"],
        schema=S,
    )
    grant_to_app("integration_states", "SELECT", "INSERT", "UPDATE")
    grant_to_app("integration_connection_tests", "SELECT", "INSERT")
    _set_provenance(PROVENANCE)


def downgrade() -> None:
    _set_provenance(OLD_PROVENANCE)
    op.drop_table("integration_connection_tests", schema=S)
    op.drop_table("integration_states", schema=S)
