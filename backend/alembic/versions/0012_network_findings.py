"""Network vulnerability findings from Greenbone (ADR-0017).

- findings.kind: also network_vulnerability, a CVE a network scan found on a host and port
- finding_vulnerability.package_name: optional. It still carries every vulnerability finding's
  CVE, so deadlines, exceptions and reports read it in one place; the package is required for a
  package vulnerability and absent for a network one, which a trigger enforces at insert (the
  app role cannot update either column afterwards)
- finding_network: where the scan found it, 1:1 with the finding. The host, port, protocol and
  Greenbone test are fixed at insert; the app role may update only what the scanner observes.
  Tenant-scoped under row-level security, and a trigger allows it only for a network finding

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-02 12:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
NETWORK_OBSERVED = ("nvt_name", "qod", "solution_type", "solution", "task_id", "report_id")


def upgrade() -> None:
    op.drop_constraint(op.f("ck_findings_kind_known"), "findings", schema=S)
    op.create_check_constraint(
        op.f("ck_findings_kind_known"),
        "findings",
        "kind IN ('package_vulnerability', 'network_vulnerability')",
        schema=S,
    )
    op.alter_column(
        "finding_vulnerability",
        "package_name",
        existing_type=sa.String(255),
        nullable=True,
        schema=S,
    )
    op.create_table(
        "finding_network",
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("host_ip", sa.String(length=45), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=8), nullable=True),
        sa.Column("port_label", sa.String(length=32), nullable=False),
        sa.Column("nvt_oid", sa.String(length=64), nullable=False),
        sa.Column("nvt_name", sa.String(length=500), nullable=False),
        sa.Column("qod", sa.SmallInteger(), nullable=True),
        sa.Column("solution_type", sa.String(length=32), nullable=True),
        sa.Column("solution", sa.String(length=2000), nullable=True),
        sa.Column("task_id", sa.String(length=36), nullable=True),
        sa.Column("report_id", sa.String(length=36), nullable=True),
        sa.CheckConstraint(
            "port IS NULL OR (port >= 1 AND port <= 65535)",
            name=op.f("ck_finding_network_port_range"),
        ),
        sa.CheckConstraint(
            "(port IS NULL) = (protocol IS NULL) AND "
            "(protocol IS NULL OR protocol IN ('tcp', 'udp'))",
            name=op.f("ck_finding_network_port_with_protocol"),
        ),
        sa.CheckConstraint(
            "qod IS NULL OR (qod >= 0 AND qod <= 100)", name=op.f("ck_finding_network_qod_range")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["palisade.findings.tenant_id", "palisade.findings.id"],
            name="fk_finding_network_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_finding_network_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("finding_id", name=op.f("pk_finding_network")),
        schema=S,
    )
    op.create_index(
        "ix_finding_network_host", "finding_network", ["tenant_id", "host_ip"], schema=S
    )
    op.create_index("ix_finding_network_nvt", "finding_network", ["tenant_id", "nvt_oid"], schema=S)
    op.create_index(
        op.f("ix_finding_network_tenant_id"), "finding_network", ["tenant_id"], schema=S
    )
    op.execute(f"ALTER TABLE {S}.finding_network ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.finding_network "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )
    grant_to_app("finding_network", "SELECT", "INSERT")
    grant_columns_to_app("finding_network", "UPDATE", *NETWORK_OBSERVED)

    # The details must match the finding's kind. Checked at insert: the app role cannot update
    # the package, the host or the port afterwards. The lookup runs as the inserting role, under
    # row-level security, so it sees only the tenant's own finding.
    op.execute(
        f"""
        CREATE FUNCTION {S}.finding_details_match_kind() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            finding_kind text;
        BEGIN
            SELECT kind INTO finding_kind FROM {S}.findings
             WHERE tenant_id = NEW.tenant_id AND id = NEW.finding_id;
            IF TG_TABLE_NAME = 'finding_vulnerability' THEN
                IF finding_kind = 'package_vulnerability' AND NEW.package_name IS NULL THEN
                    RAISE EXCEPTION 'a package vulnerability names its package'
                        USING ERRCODE = 'check_violation';
                END IF;
                IF finding_kind = 'network_vulnerability' AND NEW.package_name IS NOT NULL THEN
                    RAISE EXCEPTION 'a network vulnerability has no package'
                        USING ERRCODE = 'check_violation';
                END IF;
            ELSIF finding_kind IS DISTINCT FROM 'network_vulnerability' THEN
                RAISE EXCEPTION 'network details belong to a network vulnerability'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """  # noqa: S608 - S is this module's constant; nothing from outside reaches the DDL
    )
    for table in ("finding_vulnerability", "finding_network"):
        op.execute(
            f"CREATE TRIGGER {table}_matches_kind BEFORE INSERT ON {S}.{table} "
            f"FOR EACH ROW EXECUTE FUNCTION {S}.finding_details_match_kind()"
        )


def downgrade() -> None:
    for table in ("finding_vulnerability", "finding_network"):
        op.execute(f"DROP TRIGGER {table}_matches_kind ON {S}.{table}")
    op.execute(f"DROP FUNCTION {S}.finding_details_match_kind()")
    op.drop_index(op.f("ix_finding_network_tenant_id"), table_name="finding_network", schema=S)
    op.drop_index("ix_finding_network_nvt", table_name="finding_network", schema=S)
    op.drop_index("ix_finding_network_host", table_name="finding_network", schema=S)
    op.drop_table("finding_network", schema=S)
    # Network findings cannot survive the old schema: no package, an unknown kind. A downgrade
    # is a lab operation (make restore covers real data); it refuses rather than delete them.
    op.execute(
        f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {S}.findings WHERE kind = 'network_vulnerability') THEN
                RAISE EXCEPTION 'network findings exist: restore a backup instead of downgrading';
            END IF;
        END $$
        """  # noqa: S608 - S is this module's constant; nothing from outside reaches the DDL
    )
    op.alter_column(
        "finding_vulnerability",
        "package_name",
        existing_type=sa.String(255),
        nullable=False,
        schema=S,
    )
    op.drop_constraint(op.f("ck_findings_kind_known"), "findings", schema=S)
    op.create_check_constraint(
        op.f("ck_findings_kind_known"), "findings", "kind IN ('package_vulnerability')", schema=S
    )
