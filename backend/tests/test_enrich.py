"""Tests for the enrichment service (caching + graceful disable)."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy.orm import Session

import app.enrich.service as svc
from app.enrich import tor
from app.enrich.geoip import GeoLocation
from app.enrich.reputation import Reputation


def test_enrich_disabled_returns_none(db_session: Session) -> None:
    # No providers configured by default.
    assert svc.enrich_ip(db_session, "203.0.113.5") is None


def test_enrich_resolves_and_caches(db_session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(svc.settings, "geoip_use_ipapi", True)
    calls = {"geo": 0, "rep": 0}

    def fake_geo(_ip: str) -> GeoLocation:
        calls["geo"] += 1
        return GeoLocation(country="Testland", city="Test City", latitude=1.5, longitude=2.5)

    def fake_rep(_ip: str) -> Reputation:
        calls["rep"] += 1
        return Reputation(abuse_score=42)

    monkeypatch.setattr(svc, "lookup_geo", fake_geo)
    monkeypatch.setattr(svc, "lookup_reputation", fake_rep)

    first = svc.enrich_ip(db_session, "203.0.113.5")
    assert first is not None
    assert first.country == "Testland"
    assert first.latitude == 1.5
    assert first.abuse_score == 42

    # Second lookup is served from cache — providers are not called again.
    second = svc.enrich_ip(db_session, "203.0.113.5")
    assert second is not None
    assert second.ip == "203.0.113.5"
    assert calls == {"geo": 1, "rep": 1}


# -- TTL ----------------------------------------------------------------------------

T0 = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture
def providers(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Configurable fake geo/reputation providers that count their calls."""
    monkeypatch.setattr(svc.settings, "geoip_use_ipapi", True)
    state: dict = {"calls": 0, "abuse": 10, "fail": False}

    def fake_geo(_ip: str) -> GeoLocation | None:
        state["calls"] += 1
        return None if state["fail"] else GeoLocation(country="Testland", city="X")

    def fake_rep(_ip: str) -> Reputation | None:
        return None if state["fail"] else Reputation(abuse_score=state["abuse"])

    monkeypatch.setattr(svc, "lookup_geo", fake_geo)
    monkeypatch.setattr(svc, "lookup_reputation", fake_rep)
    return state


def test_fresh_rows_are_served_from_cache(db_session: Session, providers: dict) -> None:
    svc.enrich_ip(db_session, "203.0.113.5", now=T0)
    svc.enrich_ip(db_session, "203.0.113.5", now=T0 + timedelta(days=6, hours=23))
    assert providers["calls"] == 1


def test_rows_older_than_ttl_are_looked_up_again(
    db_session: Session, providers: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc.enrich_ip(db_session, "203.0.113.5", now=T0)
    providers["abuse"] = 95  # reputation changed in the meantime
    later = T0 + timedelta(days=7)
    record = svc.enrich_ip(db_session, "203.0.113.5", now=later)
    assert providers["calls"] == 2
    assert record is not None and record.abuse_score == 95
    assert record.updated_at.replace(tzinfo=UTC) == later

    monkeypatch.setattr(svc.settings, "enrichment_ttl_days", 30)
    svc.enrich_ip(db_session, "203.0.113.5", now=later + timedelta(days=20))
    assert providers["calls"] == 2  # TTL is configurable


def test_failed_refresh_keeps_old_data(db_session: Session, providers: dict) -> None:
    svc.enrich_ip(db_session, "203.0.113.5", now=T0)
    providers["fail"] = True
    later = T0 + timedelta(days=8)
    record = svc.enrich_ip(db_session, "203.0.113.5", now=later)
    assert record is not None
    assert (record.country, record.abuse_score) == ("Testland", 10)
    # Counted as refreshed, so an outage doesn't mean a lookup on every event.
    assert record.updated_at.replace(tzinfo=UTC) == later


# -- Tor exit list -----------------------------------------------------------------

EXIT_LIST = "# comment\n185.220.101.1\n\n2001:db8::1\nnot-an-ip\n"


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def tor_list(monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setattr(tor.settings, "tor_exit_list", True)
    state: dict = {"body": EXIT_LIST, "fetches": 0, "fail": False}

    def fake_get(url: str, timeout: float) -> httpx.Response:
        state["fetches"] += 1
        if state["fail"]:
            raise httpx.ConnectError("offline")
        return httpx.Response(200, text=state["body"], request=httpx.Request("GET", url))

    monkeypatch.setattr(tor.httpx, "get", fake_get)
    clock = FakeClock()
    exits = tor.TorExitList(clock=clock)
    monkeypatch.setattr(tor, "tor_exits", exits)
    state["clock"], state["list"] = clock, exits
    return state


def test_tor_disabled_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tor.settings, "tor_exit_list", False)
    assert tor.TorExitList().is_exit("185.220.101.1") is None


def test_tor_list_parsed_and_cached(tor_list: dict) -> None:
    exits = tor_list["list"]
    assert exits.is_exit("185.220.101.1") is True
    assert exits.is_exit("2001:0db8:0000::1") is True  # normalised
    assert exits.is_exit("203.0.113.5") is False
    assert tor_list["fetches"] == 1


def test_tor_list_refreshes_daily_and_survives_failures(tor_list: dict) -> None:
    exits, clock = tor_list["list"], tor_list["clock"]
    assert exits.is_exit("185.220.101.1") is True

    clock.t += 23 * 3600
    exits.is_exit("x")
    assert tor_list["fetches"] == 1  # still fresh

    clock.t += 3600  # a day later: refresh, but the fetch fails
    tor_list["fail"] = True
    assert exits.is_exit("185.220.101.1") is True  # old list keeps serving
    assert tor_list["fetches"] == 2
    clock.t += 600
    exits.is_exit("x")
    assert tor_list["fetches"] == 2  # no hammering: retry after an hour

    clock.t += 3600
    tor_list["fail"], tor_list["body"] = False, "198.51.100.7\n"
    assert exits.is_exit("198.51.100.7") is True
    assert exits.is_exit("185.220.101.1") is False


def test_tor_unknown_until_first_successful_fetch(tor_list: dict) -> None:
    tor_list["fail"] = True
    assert tor_list["list"].is_exit("185.220.101.1") is None


def test_enrich_ip_fills_is_tor(db_session: Session, tor_list: dict) -> None:
    record = svc.enrich_ip(db_session, "185.220.101.1", now=T0)
    assert record is not None and record.is_tor is True
    other = svc.enrich_ip(db_session, "203.0.113.5", now=T0)
    assert other is not None and other.is_tor is False

    # The list changes: a cached (fresh) row follows it without a provider lookup.
    tor_list["body"] = "203.0.113.5\n"
    tor_list["clock"].t += 25 * 3600
    other = svc.enrich_ip(db_session, "203.0.113.5", now=T0 + timedelta(hours=1))
    assert other is not None and other.is_tor is True
