"""Palisade Forged roles (ADR-0031).

SentinelEdge's five roles become Palisade Forged's seven: VIEWER is renamed EXECUTIVE (Read-only
Executive), and VULNERABILITY_MANAGER and AUDITOR are added. Existing VIEWER accounts keep the
same read-only access under the new name.

Revision ID: 0018
Revises: 0017
Create Date: 2026-11-25
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
OLD = ("ADMIN", "SECURITY_ENGINEER", "DEVELOPER", "ANALYST", "VIEWER")
NEW = (
    "ADMIN",
    "SECURITY_ENGINEER",
    "ANALYST",
    "VULNERABILITY_MANAGER",
    "AUDITOR",
    "EXECUTIVE",
    "DEVELOPER",
)


def _check(roles: tuple[str, ...]) -> str:
    return "role IN (" + ", ".join(f"'{r}'" for r in roles) + ")"


def _rename(old: str, new: str) -> str:
    # Constants only: both values are role names from this module.
    return f"UPDATE {S}.users SET role = '{new}' WHERE role = '{old}'"  # noqa: S608  # nosec B608


def upgrade() -> None:
    op.drop_constraint("role_valid", "users", type_="check", schema=S)
    op.execute(_rename("VIEWER", "EXECUTIVE"))
    op.create_check_constraint("role_valid", "users", _check(NEW), schema=S)


def downgrade() -> None:
    # Refuses (constraint violation) while any account holds a role SentinelEdge did not have.
    op.drop_constraint("role_valid", "users", type_="check", schema=S)
    op.execute(_rename("EXECUTIVE", "VIEWER"))
    op.create_check_constraint("role_valid", "users", _check(OLD), schema=S)
