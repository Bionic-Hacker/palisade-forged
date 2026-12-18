"""Greenbone results without a CVE, and the policy stamped beside each deadline (ADR-0020).

- findings.kind: also network_weakness, a scan result that names no CVE (a weak cipher, a
  default login, an exposed management page). It keeps where it was found in finding_network,
  like a network vulnerability, and has no finding_vulnerability row: it has no CVE to carry
- findings.remediation_tier: also 30d and 90d, which only ADR-0020's policy gives
- findings.remediation_policy: which rule set the deadline, bod-26-04 or adr-0020, set with
  every tier and checked against it. Existing deadlines all came from BOD 26-04 and are stamped
  so here
- the details-match-kind trigger: network details belong to either network kind, and a result
  without a CVE has no vulnerability details

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-17 16:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
BOD_TIERS = "('3d_triage', '3d', '14d', '60d', 'upgrade')"
NON_CVE_TIERS = "('14d', '30d', '60d', '90d', 'upgrade')"


def _trigger(network_kinds: str, weakness: bool) -> str:
    no_details = (
        """
                IF finding_kind = 'network_weakness' THEN
                    RAISE EXCEPTION 'a result without a CVE has no vulnerability details'
                        USING ERRCODE = 'check_violation';
                END IF;"""
        if weakness
        else ""
    )
    return f"""
        CREATE OR REPLACE FUNCTION {S}.finding_details_match_kind() RETURNS trigger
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
                END IF;{no_details}
            ELSIF finding_kind IS NULL OR finding_kind NOT IN {network_kinds} THEN
                RAISE EXCEPTION 'network details belong to a network finding'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """  # noqa: S608 - S is this module's constant; nothing from outside reaches the DDL


def upgrade() -> None:
    op.drop_constraint(op.f("ck_findings_kind_known"), "findings", schema=S)
    op.create_check_constraint(
        op.f("ck_findings_kind_known"),
        "findings",
        "kind IN ('package_vulnerability', 'network_vulnerability', 'network_weakness')",
        schema=S,
    )
    op.drop_constraint(op.f("ck_findings_remediation_tier_known"), "findings", schema=S)
    op.create_check_constraint(
        op.f("ck_findings_remediation_tier_known"),
        "findings",
        "remediation_tier IS NULL OR remediation_tier IN "
        "('3d_triage', '3d', '14d', '30d', '60d', '90d', 'upgrade')",
        schema=S,
    )
    op.add_column("findings", sa.Column("remediation_policy", sa.String(16)), schema=S)
    # Every deadline worked out so far came from the BOD 26-04 table.
    op.execute(
        f"UPDATE {S}.findings SET remediation_policy = 'bod-26-04' "  # noqa: S608 - S is a constant
        "WHERE remediation_tier IS NOT NULL"
    )
    op.create_check_constraint(
        op.f("ck_findings_remediation_policy_known"),
        "findings",
        "remediation_policy IS NULL OR remediation_policy IN ('bod-26-04', 'adr-0020')",
        schema=S,
    )
    op.create_check_constraint(
        op.f("ck_findings_policy_with_every_tier"),
        "findings",
        "(remediation_policy IS NULL) = (remediation_tier IS NULL)",
        schema=S,
    )
    op.create_check_constraint(
        op.f("ck_findings_tier_fits_policy"),
        "findings",
        "remediation_tier IS NULL OR CASE remediation_policy "
        f"WHEN 'bod-26-04' THEN remediation_tier IN {BOD_TIERS} "
        f"WHEN 'adr-0020' THEN remediation_tier IN {NON_CVE_TIERS} "
        "END",
        schema=S,
    )
    grant_columns_to_app("findings", "UPDATE", "remediation_policy")
    op.execute(_trigger("('network_vulnerability', 'network_weakness')", weakness=True))


def downgrade() -> None:
    # Results without a CVE cannot survive the old schema: an unknown kind, tiers it does not
    # know. A downgrade is a lab operation (make restore covers real data); it refuses rather
    # than delete them.
    op.execute(
        f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {S}.findings WHERE kind = 'network_weakness') THEN
                RAISE EXCEPTION 'results without a CVE exist: restore a backup instead';
            END IF;
        END $$
        """  # noqa: S608 - S is this module's constant; nothing from outside reaches the DDL
    )
    op.execute(_trigger("('network_vulnerability')", weakness=False))
    for name in (
        "ck_findings_tier_fits_policy",
        "ck_findings_policy_with_every_tier",
        "ck_findings_remediation_policy_known",
    ):
        op.drop_constraint(op.f(name), "findings", type_="check", schema=S)
    op.drop_column("findings", "remediation_policy", schema=S)
    op.drop_constraint(op.f("ck_findings_remediation_tier_known"), "findings", schema=S)
    op.create_check_constraint(
        op.f("ck_findings_remediation_tier_known"),
        "findings",
        "remediation_tier IS NULL OR remediation_tier IN "
        "('3d_triage', '3d', '14d', '60d', 'upgrade')",
        schema=S,
    )
    op.drop_constraint(op.f("ck_findings_kind_known"), "findings", schema=S)
    op.create_check_constraint(
        op.f("ck_findings_kind_known"),
        "findings",
        "kind IN ('package_vulnerability', 'network_vulnerability')",
        schema=S,
    )
