"""ip_enrichment.is_tor nullable

``is_tor`` was always false because nothing filled it. It is now set from the
Tor Project's exit list when ``TOR_EXIT_LIST`` is on; null means "not
checked". Existing rows were never checked, so they become null.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("ip_enrichment", "is_tor", existing_type=sa.Boolean(), nullable=True)
    op.execute("UPDATE ip_enrichment SET is_tor = NULL")


def downgrade() -> None:
    op.execute("UPDATE ip_enrichment SET is_tor = false WHERE is_tor IS NULL")
    op.alter_column("ip_enrichment", "is_tor", existing_type=sa.Boolean(), nullable=False)
