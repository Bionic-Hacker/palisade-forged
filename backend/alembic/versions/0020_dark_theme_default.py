"""Dark theme by default for new accounts (Palisade Forged design system).

Existing accounts keep the theme they chose.

Revision ID: 0020
Revises: 0019
Create Date: 2026-11-25
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"


def upgrade() -> None:
    op.alter_column("users", "theme", server_default="dark", schema=S)


def downgrade() -> None:
    op.alter_column("users", "theme", server_default="light", schema=S)
