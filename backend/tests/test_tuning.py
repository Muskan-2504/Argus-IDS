"""Tests for the false-positive tuning loop (suppression + report)."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.engine import run_detection
from app.detection.sync import sync_rules
from app.detection.tuning import suppressed_pairs, tuning_report
from app.models.enums import AlertStatus, Role
from app.models.event import Event
from app.models.user import User

BASE = datetime(2026, 7, 2, 9, 0, 0, tzinfo=UTC)


def _brute_force(db: Session, ip: str, base: datetime) -> None:
    """Add 6 failed SSH logins from one IP within 10s (trips brute_force_ssh)."""
    for i in range(6):
        db.add(
            Event(
                timestamp=base + timedelta(seconds=i),
                source_ip=ip,
                protocol="ssh",
                raw={"outcome": "failed"},
            )
        )
    db.commit()


def test_marking_false_positive_suppresses_future_alerts(db_session: Session) -> None:
    sync_rules(db_session)
    _brute_force(db_session, "203.0.113.5", BASE)
    events = list(db_session.scalars(select(Event)))
    first = run_detection(db_session, events)
    assert len(first) == 1

    # Analyst marks it a false positive.
    first[0].status = AlertStatus.false_positive
    db_session.commit()
    assert (first[0].rule_id, "203.0.113.5") in suppressed_pairs(db_session)

    # A fresh burst from the same IP (later window) is now suppressed.
    _brute_force(db_session, "203.0.113.5", BASE + timedelta(minutes=10))
    events2 = list(db_session.scalars(select(Event)))
    assert run_detection(db_session, events2) == []


def test_tuning_report_computes_false_positive_rate(
    client: TestClient,
    db_session: Session,
    make_user: Callable[..., User],
    auth_headers: Callable[..., dict[str, str]],
) -> None:
    sync_rules(db_session)
    _brute_force(db_session, "203.0.113.9", BASE)
    events = list(db_session.scalars(select(Event)))
    alerts = run_detection(db_session, events)
    alerts[0].status = AlertStatus.false_positive
    db_session.commit()

    report = {r.rule_key: r for r in tuning_report(db_session)}
    bf = report["brute_force_ssh"]
    assert bf.alerts == 1
    assert bf.false_positives == 1
    assert bf.false_positive_rate == 1.0
    assert bf.suppressed_ips == 1
    assert "suppressed" in bf.suggestion

    make_user("analyst_user", role=Role.analyst)
    resp = client.get("/api/detection/tuning", headers=auth_headers("analyst_user"))
    assert resp.status_code == 200, resp.text
    assert any(row["rule_key"] == "brute_force_ssh" for row in resp.json())


def test_tuning_is_readable_by_viewers(
    client: TestClient, make_user: Callable[..., User], auth_headers: Callable[..., dict[str, str]]
) -> None:
    # A read-only report: any signed-in user (incl. the demo viewer) may see it.
    make_user("viewer_user", role=Role.viewer)
    resp = client.get("/api/detection/tuning", headers=auth_headers("viewer_user"))
    assert resp.status_code == 200


def test_tuning_requires_login(client: TestClient) -> None:
    assert client.get("/api/detection/tuning").status_code == 401
