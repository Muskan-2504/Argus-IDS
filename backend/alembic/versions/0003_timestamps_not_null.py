"""timestamps not null

Migration 0001 created the audit timestamps as nullable, while the models
declare them NOT NULL (non-Optional ``Mapped[datetime]`` with a ``now()``
server default). ``alembic check`` flags the drift; this aligns the schema
with the models. Any NULLs, which the server default makes very unlikely,
are backfilled with ``now()`` first so the ALTER can't fail on old data.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-16
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

# (table, column) pairs that must never be NULL.
_COLUMNS = (
    ("alerts", "created_at"),
    ("alerts", "updated_at"),
    ("detection_rules", "created_at"),
    ("events", "created_at"),
    ("ip_enrichment", "updated_at"),
    ("log_sources", "created_at"),
    ("users", "created_at"),
)


def upgrade() -> None:
    for table, column in _COLUMNS:
        # Identifiers come from the constant above, never from input.
        op.execute(sa.text(f"UPDATE {table} SET {column} = now() WHERE {column} IS NULL"))
        op.alter_column(
            table,
            column,
            existing_type=sa.DateTime(timezone=True),
            existing_server_default=sa.text("now()"),
            nullable=False,
        )


def downgrade() -> None:
    for table, column in _COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=sa.DateTime(timezone=True),
            existing_server_default=sa.text("now()"),
            nullable=True,
        )
