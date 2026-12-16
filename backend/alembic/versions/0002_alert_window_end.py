"""alert window_end

Adds ``alerts.window_end``: for threshold alerts, the log time at which the
triggering window closed. The engine starts the next window for the same
(rule, source IP) after it, so events an alert already accounted for can't
fire it again. Existing rows stay NULL (no bound, the previous behaviour).

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-16
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("window_end", sa.DateTime(timezone=True), nullable=True))
    # Serves the per-(rule, IP) lookup of the latest window on every evaluation.
    op.create_index("ix_alerts_rule_id_source_ip", "alerts", ["rule_id", "source_ip"])


def downgrade() -> None:
    op.drop_index("ix_alerts_rule_id_source_ip", table_name="alerts")
    op.drop_column("alerts", "window_end")
