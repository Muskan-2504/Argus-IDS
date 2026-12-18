"""Year inference for classic syslog timestamps (``Dec 31 23:59:58``).

They carry no year. Assuming the current one breaks at New Year: a
``Dec 31`` line read on ``Jan 1`` would land almost a year in the future. A
timestamp more than a day ahead of now (a day absorbs timezone skew) must
come from last year.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

FUTURE_TOLERANCE = timedelta(days=1)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def syslog_timestamp(raw: str, *, year: int | None = None, now: datetime | None = None) -> datetime:
    """Parse ``Mon DD HH:MM:SS`` as UTC. ``year`` pins the year; otherwise it is
    the current year, or the previous one if that would put the line in the
    future. Raises ``ValueError`` on an invalid date."""
    compact = re.sub(r"\s+", " ", raw.strip())
    if year is not None:
        return _parse(year, compact)
    now = now or _utcnow()
    try:
        candidate = _parse(now.year, compact)
    except ValueError:  # Feb 29 outside a leap year: can't be this year
        return _parse(now.year - 1, compact)
    if candidate > now + FUTURE_TOLERANCE:
        return _parse(now.year - 1, compact)
    return candidate


def _parse(year: int, compact: str) -> datetime:
    return datetime.strptime(f"{year} {compact}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
