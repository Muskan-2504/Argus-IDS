"""Parser for Linux ``/var/log/auth.log`` SSH authentication lines.

Recognizes the three lines that matter for brute-force detection::

    Failed password for invalid user admin from 203.0.113.5 port 54321 ssh2
    Failed password for root from 203.0.113.5 port 54322 ssh2
    Accepted password for alice from 10.0.0.5 port 53210 ssh2

The classic syslog timestamp carries no year. It is inferred (see
``syslog_time``): the current year, or last year for a line that would
otherwise be in the future. A fixed ``year`` may be pinned instead.
"""

from __future__ import annotations

import re
from datetime import datetime

from app.ingest.parsers.base import LogParser, ParsedEvent
from app.ingest.parsers.syslog_time import syslog_timestamp
from app.models.enums import SourceType

# "Jan 10 13:55:36 host sshd[1234]: <message>"
_LINE = re.compile(r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
_FAILED = re.compile(
    r"^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED = re.compile(r"^Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_INVALID = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)")


class AuthLogParser(LogParser):
    source_type = SourceType.auth_log

    def __init__(self, year: int | None = None, now: datetime | None = None) -> None:
        self._year = year
        self._now = now  # reference time for year inference (default: now)

    def _timestamp(self, raw_ts: str) -> datetime:
        return syslog_timestamp(raw_ts, year=self._year, now=self._now)

    def parse_line(self, line: str) -> ParsedEvent | None:
        match = _LINE.match(line)
        if not match:
            return None
        timestamp = self._timestamp(match.group("ts"))
        message = match.group("msg")

        if failed := _FAILED.match(message):
            outcome = "invalid_user" if failed.group("invalid") else "failed"
            return self._event(timestamp, failed, outcome)
        if accepted := _ACCEPTED.match(message):
            return self._event(timestamp, accepted, "accepted")
        if invalid := _INVALID.match(message):
            return ParsedEvent(
                timestamp=timestamp,
                source_ip=invalid.group("ip"),
                protocol="ssh",
                raw={"outcome": "invalid_user", "username": invalid.group("user")},
            )
        return None

    @staticmethod
    def _event(timestamp: datetime, match: re.Match[str], outcome: str) -> ParsedEvent:
        return ParsedEvent(
            timestamp=timestamp,
            source_ip=match.group("ip"),
            protocol="ssh",
            raw={
                "outcome": outcome,
                "username": match.group("user"),
                "source_port": int(match.group("port")),
                "service": "sshd",
            },
        )
