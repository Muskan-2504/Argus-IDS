"""Syslog timestamps have no year: Dec 31 lines read on Jan 1 belong to last year."""

from datetime import UTC, datetime

import pytest

from app.ingest.parsers import syslog_time
from app.ingest.parsers.auth_log import AuthLogParser
from app.ingest.parsers.generic import GenericParser
from app.ingest.parsers.syslog_time import syslog_timestamp

JAN_1 = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
DEC_31_LINE = (
    "Dec 31 23:59:58 web sshd[1234]: Failed password for root from 203.0.113.5 port 22 ssh2"
)


def test_dec_31_read_on_jan_1_is_last_year() -> None:
    assert syslog_timestamp("Dec 31 23:59:58", now=JAN_1) == datetime(
        2026, 12, 31, 23, 59, 58, tzinfo=UTC
    )


def test_jan_1_read_on_jan_1_is_this_year() -> None:
    assert syslog_timestamp("Jan  1 00:01:00", now=JAN_1).year == 2027


def test_up_to_a_day_ahead_is_clock_skew_not_last_year() -> None:
    # Jan 2 00:04 is just under a day ahead of JAN_1: kept in 2027.
    assert syslog_timestamp("Jan  2 00:04:00", now=JAN_1).year == 2027
    assert syslog_timestamp("Jan  2 00:06:00", now=JAN_1).year == 2026


def test_mid_year_is_unchanged() -> None:
    now = datetime(2027, 6, 15, tzinfo=UTC)
    assert syslog_timestamp("Mar  3 10:00:00", now=now).year == 2027
    assert syslog_timestamp("Dec 31 10:00:00", now=now).year == 2026


def test_feb_29_outside_a_leap_year_falls_back() -> None:
    now = datetime(2029, 3, 1, tzinfo=UTC)  # 2029 isn't a leap year, 2028 is
    assert syslog_timestamp("Feb 29 12:00:00", now=now).year == 2028


def test_pinned_year_wins() -> None:
    assert syslog_timestamp("Dec 31 23:59:58", year=2024, now=JAN_1).year == 2024


def test_auth_log_parser_rolls_back_at_new_year() -> None:
    event = AuthLogParser(now=JAN_1).parse_line(DEC_31_LINE)
    assert event is not None
    assert event.timestamp == datetime(2026, 12, 31, 23, 59, 58, tzinfo=UTC)


def test_generic_parser_rolls_back_at_new_year(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(syslog_time, "_utcnow", lambda: JAN_1)
    event = GenericParser().parse_line(
        "Dec 31 23:59:59 fw kernel: DROP IN=eth0 SRC=192.0.2.99 DST=10.0.0.1 DPT=3389"
    )
    assert event is not None
    assert event.timestamp == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
