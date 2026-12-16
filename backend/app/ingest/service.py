"""Ingestion orchestration: parse raw log lines into persisted events.

This is the wire the original project never connected — raw logs in, parsed
and indexed ``Event`` rows out, ready for the detection engine in M2.
"""

from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.engine import run_detection
from app.enrich.service import enrich_ips
from app.ingest.detect import classify_line
from app.ingest.parsers import get_parser
from app.ingest.parsers.base import LogParser, ParsedEvent
from app.models.alert import Alert
from app.models.enums import SourceType
from app.models.event import Event
from app.models.log_source import LogSource
from app.schemas.ingest import IngestResult


def _get_or_create_source(db: Session, name: str, source_type: SourceType) -> LogSource:
    source = db.scalar(select(LogSource).where(LogSource.name == name))
    if source is None:
        source = LogSource(name=name, type=source_type)
        db.add(source)
        db.commit()
        db.refresh(source)
    return source


def ingest_lines(
    db: Session,
    *,
    source_type: SourceType | None,
    lines: list[str],
    source_name: str | None = None,
) -> IngestResult:
    """Parse ``lines`` and store the events (see :func:`analyze_lines`).

    Raises :class:`ValueError` if no parser exists for ``source_type``.
    """
    result, _alerts = analyze_lines(
        db, source_type=source_type, lines=lines, source_name=source_name
    )
    return result


def parse_lines(
    lines: list[str], source_type: SourceType | None
) -> tuple[list[ParsedEvent], dict[SourceType, int], int]:
    """Parse raw lines; return ``(events, lines parsed per format, received)``.

    Blank lines are separators: skipped, never the end of the input. With an
    explicit ``source_type`` every line must be in that format (others are
    skipped). With ``None`` each line is classified on its own, so one batch
    can mix auth.log, access-log and Suricata lines; a line no specific parser
    takes falls back to the format-agnostic parser rather than being dropped.
    """
    non_blank = [line.strip() for line in lines if line.strip()]
    parsers: dict[SourceType, LogParser] = {}

    def parser_for(kind: SourceType) -> LogParser:
        if kind not in parsers:
            parsers[kind] = get_parser(kind)  # may raise ValueError -> 422
        return parsers[kind]

    if source_type is not None:
        parser_for(source_type)  # fail fast on a type with no parser

    events: list[ParsedEvent] = []
    formats: Counter[SourceType] = Counter()
    for line in non_blank:
        kind = source_type or classify_line(line) or SourceType.custom
        parsed = parser_for(kind).parse_line(line)
        if parsed is None and source_type is None and kind is not SourceType.custom:
            # Looked like a known format but didn't parse: keep it generically.
            kind = SourceType.custom
            parsed = parser_for(kind).parse_line(line)
        if parsed is not None:
            events.append(parsed)
            formats[kind] += 1
    return events, dict(formats), len(non_blank)


def dominant_format(formats: dict[SourceType, int]) -> SourceType:
    """The most common format (ties: first seen); ``custom`` if none parsed."""
    return max(formats, key=lambda k: formats[k]) if formats else SourceType.custom


def analyze_lines(
    db: Session,
    *,
    source_type: SourceType | None,
    lines: list[str],
    source_name: str | None = None,
) -> tuple[IngestResult, list[Alert]]:
    """Like :func:`ingest_lines`, but also return the alert rows this batch
    raised — so the interactive "analyze" flow can show the user exactly which
    threats were found in what they pasted, not just a count.

    ``source_type=None`` detects the format line by line (see
    :func:`parse_lines`). Raises :class:`ValueError` if no parser exists for
    ``source_type``.
    """
    parsed_events, formats, received = parse_lines(lines, source_type)
    batch_type = source_type or (
        dominant_format(formats) if len(formats) <= 1 else SourceType.custom
    )
    source = _get_or_create_source(db, source_name, batch_type) if source_name else None
    source_id = source.id if source else None

    events = [
        Event(
            source_id=source_id,
            timestamp=parsed.timestamp,
            source_ip=parsed.source_ip,
            dest_ip=parsed.dest_ip,
            protocol=parsed.protocol,
            raw=parsed.raw,
        )
        for parsed in parsed_events
    ]
    db.add_all(events)
    db.commit()

    # Enrich new source IPs (cached; no-op when no providers are configured).
    enrich_ips(db, {event.source_ip for event in events})

    # Run detection synchronously over the new batch.
    alerts = run_detection(db, events) if events else []

    result = IngestResult(
        source_type=source_type or dominant_format(formats),
        source_id=source_id,
        received=received,
        parsed=len(events),
        skipped=received - len(events),
        alerts=len(alerts),
        formats=formats,
    )
    return result, alerts
