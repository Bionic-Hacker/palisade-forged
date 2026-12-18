"""FedRAMP's vulnerability evaluation per finding, and each tenant's FedRAMP report settings
(ADR-0022).

- finding_evaluations: append-only. Each row is one evaluation of one finding: internet-
  reachable, likely exploitable, Potential Agency Impact N-rating (or false positive),
  mitigation, and the next planned reduction. The report needs the history, so nothing is
  edited or deleted; a trigger refuses both, beyond the app role's grants (SELECT, INSERT).
- fedramp_settings: one row per tenant: certification class (B, C or D), the Certification
  Package Overview link the reports name, and where the last report of each kind ended.

Both are tenant tables with row-level security, like every other.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-18 12:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_to_app

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"


def _rls(table: str) -> None:
    op.execute(f"ALTER TABLE {S}.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.{table} "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )


def upgrade() -> None:
    op.create_table(
        "finding_evaluations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evaluated_by_id", sa.Uuid(), nullable=False),
        sa.Column("evaluated_by_label", sa.String(254), nullable=False),
        sa.Column("internet_reachable", sa.Boolean(), nullable=False),
        sa.Column("likely_exploitable", sa.Boolean(), nullable=False),
        sa.Column("pain", sa.SmallInteger()),
        sa.Column("false_positive", sa.Boolean(), nullable=False),
        sa.Column("mitigation", sa.String(8), nullable=False),
        sa.Column("potential_agency_impact", sa.Text()),
        sa.Column("notes", sa.Text()),
        sa.Column("next_reduction_at", sa.DateTime(timezone=True)),
        sa.Column("next_reduction_target", sa.SmallInteger()),
        sa.CheckConstraint("pain BETWEEN 0 AND 5", name=op.f("ck_finding_evaluations_pain_range")),
        sa.CheckConstraint(
            "false_positive OR pain IS NOT NULL",
            name=op.f("ck_finding_evaluations_rated_unless_false_positive"),
        ),
        sa.CheckConstraint(
            "mitigation IN ('none', 'partial', 'full')",
            name=op.f("ck_finding_evaluations_mitigation_known"),
        ),
        sa.CheckConstraint(
            "(next_reduction_at IS NULL) = (next_reduction_target IS NULL)",
            name=op.f("ck_finding_evaluations_next_reduction_complete"),
        ),
        sa.CheckConstraint(
            "next_reduction_target IS NULL OR "
            "(next_reduction_target BETWEEN 0 AND 4 AND next_reduction_target < pain)",
            name=op.f("ck_finding_evaluations_next_reduction_lowers"),
        ),
        sa.CheckConstraint(
            "char_length(evaluated_by_label) > 0",
            name=op.f("ck_finding_evaluations_evaluator_named"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["palisade.findings.tenant_id", "palisade.findings.id"],
            name="fk_finding_evaluations_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_finding_evaluations_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding_evaluations")),
        schema=S,
    )
    op.create_index(
        "ix_finding_evaluations_tenant_finding",
        "finding_evaluations",
        ["tenant_id", "finding_id", "evaluated_at"],
        schema=S,
    )
    op.create_index(
        op.f("ix_finding_evaluations_tenant_id"), "finding_evaluations", ["tenant_id"], schema=S
    )
    _rls("finding_evaluations")
    op.execute(
        f"""
        CREATE FUNCTION {S}.finding_evaluations_permanent() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          RAISE EXCEPTION 'evaluations are permanent records: add a new one instead'
            USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER finding_evaluations_permanent BEFORE UPDATE OR DELETE "
        f"ON {S}.finding_evaluations FOR EACH ROW "
        f"EXECUTE FUNCTION {S}.finding_evaluations_permanent()"
    )
    grant_to_app("finding_evaluations", "SELECT", "INSERT")

    op.create_table(
        "fedramp_settings",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("certification_class", sa.String(1), nullable=False),
        sa.Column("package_uri", sa.String(2048)),
        sa.Column("vdt_reported_to", sa.DateTime(timezone=True)),
        sa.Column("avi_reported_to", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by_label", sa.String(254), nullable=False),
        sa.CheckConstraint(
            "certification_class IN ('B', 'C', 'D')",
            name=op.f("ck_fedramp_settings_class_known"),
        ),
        sa.CheckConstraint(
            "package_uri IS NULL OR package_uri ~ '^https://'",
            name=op.f("ck_fedramp_settings_package_uri_https"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_fedramp_settings_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("tenant_id", name=op.f("pk_fedramp_settings")),
        schema=S,
    )
    _rls("fedramp_settings")
    grant_to_app("fedramp_settings", "SELECT", "INSERT", "UPDATE")


def downgrade() -> None:
    op.drop_table("fedramp_settings", schema=S)
    op.execute(f"DROP TRIGGER finding_evaluations_permanent ON {S}.finding_evaluations")
    op.drop_table("finding_evaluations", schema=S)
    op.execute(f"DROP FUNCTION {S}.finding_evaluations_permanent()")
