"""Admin management of log sources and their ingest-agent API keys."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import require_min_role
from app.crud import ingest_key as key_crud
from app.crud import log_source as source_crud
from app.db.session import get_db
from app.models.enums import Role
from app.models.ingest_key import IngestKey
from app.models.log_source import LogSource
from app.schemas.source import IngestKeyRead, IssuedKey, SourceCreate, SourceRead

router = APIRouter(
    prefix="/sources",
    tags=["sources"],
    dependencies=[Depends(require_min_role(Role.admin))],
)

DbSession = Annotated[Session, Depends(get_db)]


def _read(db: Session, source: LogSource) -> SourceRead:
    data = SourceRead.model_validate(source)
    data.keys = [IngestKeyRead.model_validate(k) for k in key_crud.keys_for(db, source.id)]
    return data


def _issue(db: Session, source: LogSource) -> IssuedKey:
    key, plaintext = key_crud.create_key(db, source)
    return IssuedKey(
        source=_read(db, source), key=IngestKeyRead.model_validate(key), api_key=plaintext
    )


def _source_or_404(db: Session, source_id: int) -> LogSource:
    source = db.get(LogSource, source_id)
    if source is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Log source not found.")
    return source


@router.get("", response_model=list[SourceRead])
def list_sources(db: DbSession) -> list[SourceRead]:
    """Every log source with its keys' metadata (never the keys themselves)."""
    return [_read(db, s) for s in key_crud.list_sources(db)]


@router.post("", response_model=IssuedKey, status_code=status.HTTP_201_CREATED)
def create_source(payload: SourceCreate, db: DbSession) -> IssuedKey:
    """Create a log source and its first agent key. The key is shown only here."""
    if source_crud.get_by_name(db, payload.name) is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A source with that name exists; add a key to it via /sources/{id}/keys.",
        )
    source = LogSource(name=payload.name, type=payload.type, description=payload.description)
    db.add(source)
    db.commit()
    db.refresh(source)
    return _issue(db, source)


@router.post("/{source_id}/keys", response_model=IssuedKey, status_code=status.HTTP_201_CREATED)
def add_key(source_id: int, db: DbSession) -> IssuedKey:
    """Issue another key for a source (rotate: add the new one, then revoke the old)."""
    return _issue(db, _source_or_404(db, source_id))


@router.delete("/{source_id}/keys/{key_id}", response_model=IngestKeyRead)
def revoke_key(source_id: int, key_id: int, db: DbSession) -> IngestKeyRead:
    """Revoke a key; agents using it get 401 from then on."""
    key = db.get(IngestKey, key_id)
    if key is None or key.source_id != source_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found.")
    return IngestKeyRead.model_validate(key_crud.revoke(db, key))
