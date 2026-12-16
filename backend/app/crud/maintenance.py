"""Data-reset operations shared by the admin endpoint and the demo scheduler."""

from __future__ import annotations

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.enrichment import IpEnrichment
from app.models.event import Event
from app.models.log_source import LogSource

# Wiped by a clear, children first. Users and detection rules are kept.
CLEARABLE = (Alert, Event, IpEnrichment, LogSource)


def clear_ingested_data(db: Session) -> dict[str, int]:
    """Delete every event, alert, enrichment and log source; return counts."""
    deleted: dict[str, int] = {}
    for model in CLEARABLE:
        deleted[model.__tablename__] = db.scalar(select(func.count()).select_from(model)) or 0
        db.execute(delete(model))
    db.commit()
    return deleted
