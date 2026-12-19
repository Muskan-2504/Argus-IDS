"""Log-ingestion endpoints. All require the analyst role or higher, except that
in ``DEMO_MODE`` the read-only demo account may also use ``/ingest/analyze``
(rate-limited and size-capped) so visitors can scan the sample logs."""

from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser, has_min_role, require_min_role
from app.core.config import settings
from app.core.ratelimit import get_auth_limiter
from app.crud import alert as alert_crud
from app.db.session import get_db
from app.ingest.service import analyze_lines, ingest_lines
from app.models.enums import Role, SourceType
from app.schemas.ingest import AnalyzeRequest, AnalyzeResult, IngestRequest, IngestResult

router = APIRouter(
    prefix="/ingest",
    tags=["ingest"],
    dependencies=[Depends(require_min_role(Role.analyst))],
)
# /ingest/analyze checks access itself (see analyze_user) so the demo account
# can reach it.
analyze_router = APIRouter(prefix="/ingest", tags=["ingest"])

DbSession = Annotated[Session, Depends(get_db)]


def _is_demo_visitor(user: CurrentUser) -> bool:
    return (
        settings.demo_mode and user.username == settings.demo_username and user.role == Role.viewer
    )


def analyze_user(request: Request, user: CurrentUser) -> CurrentUser:
    """Allow analysts and up; in demo mode also the demo account, rate-limited."""
    if has_min_role(user, Role.analyst):
        return user
    if not _is_demo_visitor(user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "This action requires the 'analyst' role or higher."
        )
    ip = request.client.host if request.client else "unknown"
    limiter = get_auth_limiter()
    blocked = limiter.consume(
        settings.demo_analyze_rate_limit_per_ip, "demo-analyze", "ip", ip
    ) or limiter.consume(settings.demo_analyze_rate_limit_global, "demo-analyze", "all")
    if blocked:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Too many demo scans. Try again in {blocked.retry_after} seconds.",
            headers={"Retry-After": str(blocked.retry_after)},
        )
    return user


@router.post("", response_model=IngestResult)
def ingest(payload: IngestRequest, db: DbSession) -> IngestResult:
    """Ingest a JSON batch of raw log lines."""
    try:
        return ingest_lines(
            db,
            source_type=payload.source_type,
            lines=payload.lines,
            source_name=payload.source_name,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc


@analyze_router.post("/analyze", response_model=AnalyzeResult)
def analyze(
    payload: AnalyzeRequest, db: DbSession, user: Annotated[CurrentUser, Depends(analyze_user)]
) -> AnalyzeResult:
    """Analyze pasted log text and return the threats found in it.

    When ``source_type`` is omitted the format is detected line by line, so
    one paste can mix formats; blank lines between blocks are skipped, never
    the end of the input. Lines no specific parser recognizes fall back to the
    format-agnostic parser. Unlike :func:`ingest`, this returns the actual
    alert rows raised so the UI can show what was detected, not just a count.
    """
    lines = payload.text.splitlines()
    if _is_demo_visitor(user) and len(lines) > settings.demo_analyze_max_lines:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"The demo scans at most {settings.demo_analyze_max_lines} lines at a time.",
        )
    source_type = payload.source_type
    auto_detected = source_type is None

    try:
        result, alerts = analyze_lines(
            db,
            source_type=source_type,
            lines=lines,
            source_name=payload.source_name,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc

    enrichment = alert_crud.enrichment_map(db, [a.source_ip for a in alerts])
    return AnalyzeResult(
        detected_source_type=result.source_type,
        auto_detected=auto_detected,
        formats=result.formats,
        received=result.received,
        parsed=result.parsed,
        skipped=result.skipped,
        alerts=[alert_crud.to_read(a, enrichment) for a in alerts],
    )


@router.post("/file", response_model=IngestResult)
async def ingest_file(
    db: DbSession,
    source_type: Annotated[SourceType, Form()],
    file: Annotated[UploadFile, File()],
    source_name: Annotated[str | None, Form()] = None,
) -> IngestResult:
    """Ingest an uploaded log file (UTF-8, one log line per line)."""
    content = (await file.read()).decode("utf-8", errors="replace")
    try:
        return ingest_lines(
            db,
            source_type=source_type,
            lines=content.splitlines(),
            source_name=source_name or file.filename,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
