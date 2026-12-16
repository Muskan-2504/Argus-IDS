"""Log source lookups shared by paste ingest and agent keys."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import SourceType
from app.models.log_source import LogSource


def get_by_name(db: Session, name: str) -> LogSource | None:
    return db.scalar(select(LogSource).where(LogSource.name == name))


def get_or_create(db: Session, name: str, source_type: SourceType = SourceType.custom) -> LogSource:
    source = get_by_name(db, name)
    if source is None:
        source = LogSource(name=name, type=source_type)
        db.add(source)
        db.commit()
        db.refresh(source)
    return source
