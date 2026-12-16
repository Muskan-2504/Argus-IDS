"""Continuous ingest: log batches pushed by ``agent/argus_agent.py``.

Authenticated by a per-source API key (``Authorization: Bearer argus_...``),
not a user login: the agent runs unattended on the machine that writes the
logs. Every batch is attributed to the key's log source, parsed line by line
(formats may be mixed; blank lines are skipped) and run through detection.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.ratelimit import Blocked, get_auth_limiter
from app.crud import ingest_key as key_crud
from app.db.session import get_db
from app.ingest.service import ingest_lines
from app.models.ingest_key import IngestKey
from app.schemas.ingest import IngestResult
from app.schemas.source import AgentBatch

router = APIRouter(prefix="/ingest", tags=["ingest"])

DbSession = Annotated[Session, Depends(get_db)]


def _too_many(blocked: Blocked) -> HTTPException:
    return HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        f"Rate limit exceeded. Retry in {blocked.retry_after} seconds.",
        headers={"Retry-After": str(blocked.retry_after)},
    )


def agent_key(
    request: Request,
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> IngestKey:
    """Resolve the agent's key. Bad keys spend a per-IP budget, so they can't
    be guessed at speed; a valid key spends its own per-key budget."""
    limiter = get_auth_limiter()
    scheme, _, presented = (authorization or "").partition(" ")
    key = key_crud.verify_key(db, presented.strip()) if scheme.lower() == "bearer" else None
    if key is None:
        ip = request.client.host if request.client else "unknown"
        if blocked := limiter.check_attempt("agent", ip):
            raise _too_many(blocked)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid or revoked ingest key.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if blocked := limiter.consume(settings.agent_rate_limit_per_key, "agent-key", key.prefix):
        raise _too_many(blocked)
    return key


@router.post("/agent", response_model=IngestResult)
def agent_ingest(
    batch: AgentBatch, db: DbSession, key: Annotated[IngestKey, Depends(agent_key)]
) -> IngestResult:
    """Ingest one batch from an agent into the key's log source."""
    key_crud.touch(db, key)
    try:
        return ingest_lines(
            db, source_type=batch.source_type, lines=batch.lines, source_name=key.source.name
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
