"""Create, verify, list and revoke per-source ingest keys.

A key looks like ``argus_<prefix>_<secret>``: the prefix (8 hex chars) is
stored in clear for lookup and display; the whole key is stored only as a
SHA-256 hash and shown to the admin exactly once, at creation.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.ingest_key import IngestKey
from app.models.log_source import LogSource

KEY_PREFIX = "argus_"


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(db: Session, source: LogSource) -> tuple[IngestKey, str]:
    """Issue a new key for ``source``; return the row and the plaintext key."""
    while True:
        prefix = secrets.token_hex(4)
        if db.scalar(select(IngestKey.id).where(IngestKey.prefix == prefix)) is None:
            break
    plaintext = f"{KEY_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"
    key = IngestKey(source_id=source.id, prefix=prefix, key_hash=_hash(plaintext))
    db.add(key)
    db.commit()
    db.refresh(key)
    return key, plaintext


def verify_key(db: Session, presented: str) -> IngestKey | None:
    """The active key matching ``presented``, or ``None``."""
    if not presented.startswith(KEY_PREFIX):
        return None
    prefix, _, secret = presented[len(KEY_PREFIX) :].partition("_")
    if not prefix or not secret:
        return None
    key = db.scalar(select(IngestKey).where(IngestKey.prefix == prefix))
    if key is None or key.revoked_at is not None:
        return None
    if not hmac.compare_digest(key.key_hash, _hash(presented)):
        return None
    return key


def touch(db: Session, key: IngestKey) -> None:
    key.last_used_at = datetime.now(UTC)
    db.commit()


def revoke(db: Session, key: IngestKey) -> IngestKey:
    if key.revoked_at is None:
        key.revoked_at = datetime.now(UTC)
        db.commit()
        db.refresh(key)
    return key


def list_sources(db: Session) -> list[LogSource]:
    return list(db.scalars(select(LogSource).order_by(LogSource.name)))


def keys_for(db: Session, source_id: int) -> list[IngestKey]:
    return list(
        db.scalars(select(IngestKey).where(IngestKey.source_id == source_id).order_by(IngestKey.id))
    )
