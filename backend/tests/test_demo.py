"""DEMO_MODE: read-only login, disabled clear, and the simulate/reset schedule."""

import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import demo
from app.core.config import settings
from app.demo import DemoScheduler, DemoUserError, ensure_demo_user, next_daily
from app.detection.sync import sync_rules
from app.main import app
from app.models.alert import Alert
from app.models.enums import Role
from app.models.event import Event
from app.models.system_state import SystemState
from app.models.user import User


@pytest.fixture
def demo_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "demo_mode", True)


def _demo_headers(client: TestClient) -> dict[str, str]:
    resp = client.post("/api/auth/demo")
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


# --- demo login -----------------------------------------------------------------


def test_demo_login_is_hidden_outside_demo_mode(client: TestClient) -> None:
    assert client.post("/api/auth/demo").status_code == 404
    assert client.get("/api/health").json()["demo_mode"] is False


@pytest.mark.usefixtures("demo_on")
def test_demo_login_issues_a_viewer_token(client: TestClient) -> None:
    assert client.get("/api/health").json()["demo_mode"] is True
    me = client.get("/api/auth/me", headers=_demo_headers(client)).json()
    assert me["username"] == "demo"
    assert me["role"] == "viewer"


@pytest.mark.usefixtures("demo_on")
def test_demo_login_reuses_one_account(client: TestClient, db_session: Session) -> None:
    _demo_headers(client)
    _demo_headers(client)
    count = db_session.scalar(select(func.count()).select_from(User).where(User.username == "demo"))
    assert count == 1


@pytest.mark.usefixtures("demo_on")
def test_demo_account_has_no_usable_password(client: TestClient) -> None:
    _demo_headers(client)  # provisions it
    for guess in ("demo", "password", "demo123"):
        resp = client.post("/api/auth/login", data={"username": "demo", "password": guess})
        assert resp.status_code == 401


@pytest.mark.usefixtures("demo_on")
def test_demo_viewer_can_read_but_not_write(client: TestClient, db_session: Session) -> None:
    alert = Alert(source_ip="203.0.113.5", title="t", score=50.0)
    db_session.add(alert)
    db_session.commit()
    headers = _demo_headers(client)

    assert client.get("/api/alerts", headers=headers).status_code == 200
    assert client.get("/api/detection/mitre-coverage", headers=headers).status_code == 200
    assert client.get("/api/detection/tuning", headers=headers).status_code == 200

    writes = [
        client.patch(
            f"/api/alerts/{alert.id}/status", json={"status": "resolved"}, headers=headers
        ),
        client.post(
            "/api/ingest", json={"lines": ["x"], "source_type": "auth_log"}, headers=headers
        ),
        client.post("/api/detection/anomaly-scan", headers=headers),
        client.post("/api/maintenance/clear", headers=headers),
        client.get("/api/users", headers=headers),
    ]
    assert [r.status_code for r in writes] == [403] * len(writes)


@pytest.mark.usefixtures("demo_on")
def test_demo_login_refuses_a_privileged_account(
    client: TestClient, make_user: Callable[..., User]
) -> None:
    # A real admin happens to be called "demo": never mint a passwordless token.
    make_user("demo", role=Role.admin)
    assert client.post("/api/auth/demo").status_code == 503


@pytest.mark.usefixtures("demo_on")
def test_demo_login_respects_deactivation(client: TestClient, db_session: Session) -> None:
    user = ensure_demo_user(db_session, "demo")
    user.is_active = False
    db_session.commit()
    assert client.post("/api/auth/demo").status_code == 503


def test_ensure_demo_user_rejects_analyst(
    db_session: Session, make_user: Callable[..., User]
) -> None:
    make_user("demo", role=Role.analyst)
    with pytest.raises(DemoUserError):
        ensure_demo_user(db_session, "demo")


# --- clear is disabled ------------------------------------------------------------


@pytest.mark.usefixtures("demo_on")
def test_clear_is_disabled_in_demo_mode(
    client: TestClient,
    db_session: Session,
    make_user: Callable[..., User],
    auth_headers: Callable[..., dict[str, str]],
) -> None:
    db_session.add(Event(timestamp=datetime(2026, 1, 1, tzinfo=UTC), raw={}))
    db_session.commit()
    make_user("root", role=Role.admin)

    resp = client.post("/api/maintenance/clear", headers=auth_headers("root"))
    assert resp.status_code == 403
    assert "demo mode" in resp.json()["detail"]
    assert db_session.scalar(select(func.count()).select_from(Event)) == 1


# --- schedule ---------------------------------------------------------------------

T0 = datetime(2026, 12, 16, 10, 7, tzinfo=UTC)  # 10:07 UTC


class Recorder:
    def __init__(self, claims: bool = True) -> None:
        self.calls: list[str] = []
        self.claimed: set[str] = set()
        self.claims = claims

    def claim(self, key: str, _ttl: int) -> bool:
        if not self.claims or key in self.claimed:
            return False
        self.claimed.add(key)
        return True


def _scheduler(
    rec: Recorder, *, reset_hour: int = 3, last_reset: datetime | None = T0 - timedelta(hours=1)
) -> DemoScheduler:
    # Default: reset an hour ago, so no catch-up interferes.
    return DemoScheduler(
        simulate=lambda: rec.calls.append("simulate"),
        reset=lambda: rec.calls.append("reset"),
        claim=rec.claim,
        interval=timedelta(minutes=15),
        reset_hour=reset_hour,
        last_reset=lambda: last_reset,
    )


def test_next_daily() -> None:
    assert next_daily(T0, 3) == datetime(2026, 12, 17, 3, tzinfo=UTC)
    assert next_daily(T0, 11) == datetime(2026, 12, 16, 11, tzinfo=UTC)
    assert next_daily(datetime(2026, 12, 16, 3, tzinfo=UTC), 3) == datetime(
        2026, 12, 17, 3, tzinfo=UTC
    )


def test_simulates_on_boot_then_on_aligned_slots() -> None:
    rec = Recorder()
    sched = _scheduler(rec)
    assert sched.tick(T0) == ["simulate"]  # boot seeds immediately
    assert sched.tick(T0 + timedelta(minutes=5)) == []  # 10:12, same slot
    assert sched.next_simulation == datetime(2026, 12, 16, 10, 15, tzinfo=UTC)
    assert sched.tick(datetime(2026, 12, 16, 10, 15, 20, tzinfo=UTC)) == ["simulate"]
    assert sched.tick(datetime(2026, 12, 16, 10, 29, tzinfo=UTC)) == []
    assert rec.calls == ["simulate", "simulate"]


def test_resets_nightly_and_reseeds() -> None:
    rec = Recorder()
    sched = _scheduler(rec, reset_hour=11)  # next reset 11:00 today
    sched.tick(T0)
    rec.calls.clear()

    assert sched.tick(datetime(2026, 12, 16, 11, 0, 10, tzinfo=UTC)) == ["reset", "simulate"]
    assert sched.next_reset == datetime(2026, 12, 17, 11, tzinfo=UTC)
    # The re-seed took the 11:00 slot: no second simulation inside it.
    assert sched.tick(datetime(2026, 12, 16, 11, 5, tzinfo=UTC)) == []
    assert rec.calls == ["reset", "simulate"]


def test_only_one_replica_runs_each_slot() -> None:
    shared = Recorder()
    a, b = _scheduler(shared, reset_hour=11), _scheduler(shared, reset_hour=11)
    assert a.tick(T0) == ["simulate"]
    assert b.tick(T0) == []  # slot already claimed by a

    at_reset = datetime(2026, 12, 16, 11, 0, 5, tzinfo=UTC)
    assert b.tick(at_reset) == ["reset", "simulate"]
    assert a.tick(at_reset) == []  # b owns tonight's reset and the slot
    assert shared.calls == ["simulate", "reset", "simulate"]


def test_unclaimed_runs_are_skipped_but_rescheduled() -> None:
    rec = Recorder(claims=False)
    sched = _scheduler(rec)
    assert sched.tick(T0) == []
    assert sched.next_simulation == datetime(2026, 12, 16, 10, 15, tzinfo=UTC)
    assert rec.calls == []


# --- catch-up on wake ---------------------------------------------------------------


def test_wake_after_more_than_a_day_resets_first() -> None:
    rec = Recorder()
    sched = _scheduler(rec, last_reset=T0 - timedelta(hours=30))  # slept through 03:00
    assert sched.tick(T0) == ["reset", "simulate"]
    assert sched.tick(T0 + timedelta(minutes=1)) == []  # once per start, slot taken
    assert rec.calls == ["reset", "simulate"]


def test_wake_with_no_recorded_reset_resets() -> None:
    rec = Recorder()
    assert _scheduler(rec, last_reset=None).tick(T0) == ["reset", "simulate"]


def test_wake_within_a_day_just_seeds() -> None:
    rec = Recorder()
    sched = _scheduler(rec, last_reset=T0 - timedelta(hours=23, minutes=59))
    assert sched.tick(T0) == ["simulate"]


def test_naive_last_reset_is_treated_as_utc() -> None:
    rec = Recorder()
    naive = (T0 - timedelta(hours=2)).replace(tzinfo=None)  # as SQLite hands it back
    assert _scheduler(rec, last_reset=naive).tick(T0) == ["simulate"]


def test_only_one_replica_catches_up() -> None:
    shared = Recorder()
    stale = T0 - timedelta(days=3)
    a, b = _scheduler(shared, last_reset=stale), _scheduler(shared, last_reset=stale)
    assert a.tick(T0) == ["reset", "simulate"]
    assert b.tick(T0) == []
    assert shared.calls == ["reset", "simulate"]


def test_each_stale_value_gets_its_own_catch_up() -> None:
    shared = Recorder()
    first = _scheduler(shared, last_reset=T0 - timedelta(days=2))
    assert first.tick(T0) == ["reset", "simulate"]
    # Same hour, a later restart sees a different stale value (e.g. it was
    # restored from backup): it must not be blocked by the first claim.
    again = _scheduler(shared, last_reset=T0 - timedelta(days=3))
    assert again.tick(T0 + timedelta(minutes=20)) == ["reset", "simulate"]


def test_catch_up_checks_only_at_startup() -> None:
    rec = Recorder()
    when = {"last": T0 - timedelta(hours=1)}
    sched = _scheduler(rec)
    sched.last_reset = lambda: when["last"]
    sched.tick(T0)
    when["last"] = T0 - timedelta(days=5)  # would trigger, but only startup checks
    assert sched.tick(T0 + timedelta(minutes=15)) == ["simulate"]


# --- real work against the database -------------------------------------------------


def test_simulate_and_reset_hit_the_database(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync_rules(db_session)
    bind = db_session.get_bind()
    monkeypatch.setattr(demo, "SessionLocal", lambda: Session(bind=bind))

    demo._simulate()
    assert db_session.scalar(select(func.count()).select_from(Alert)) > 0
    assert db_session.scalar(select(func.count()).select_from(Event)) > 0

    assert demo.get_last_reset(db_session) is None
    demo._reset()
    assert db_session.scalar(select(func.count()).select_from(Alert)) == 0
    last = demo.get_last_reset(db_session)
    assert last is not None and datetime.now(UTC) - last < timedelta(minutes=1)
    demo._reset()  # second reset updates the same row
    assert db_session.scalar(select(func.count()).select_from(SystemState)) == 1
    assert db_session.scalar(select(func.count()).select_from(Event)) == 0
    assert db_session.scalar(select(func.count()).select_from(User)) == 0  # no users seeded


# --- wiring -----------------------------------------------------------------------


def test_lifespan_starts_scheduler_only_in_demo_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()

    async def fake_scheduler() -> None:
        started.set()

    monkeypatch.setattr(demo, "run_demo_scheduler", fake_scheduler)

    with TestClient(app):
        pass
    assert not started.is_set()

    monkeypatch.setattr(settings, "demo_mode", True)
    with TestClient(app) as c:
        c.get("/api/health")  # let the loop run the task
    assert started.is_set()


# --- demo visitors scanning samples --------------------------------------------

_BRUTE_FORCE = "\n".join(
    f"Jun 10 06:11:0{i} web-01 sshd[{2000 + i}]: Failed password for root "
    f"from 198.51.100.77 port {5000 + i} ssh2"
    for i in range(6)
)


@pytest.mark.usefixtures("demo_on")
def test_demo_visitor_can_scan_logs(client: TestClient) -> None:
    resp = client.post(
        "/api/ingest/analyze", json={"text": _BRUTE_FORCE}, headers=_demo_headers(client)
    )
    assert resp.status_code == 200, resp.text
    assert [a["source_ip"] for a in resp.json()["alerts"]] == ["198.51.100.77"]


@pytest.mark.usefixtures("demo_on")
def test_demo_scans_are_rate_limited(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "demo_analyze_rate_limit_per_ip", "2/minute")
    headers = _demo_headers(client)
    codes = [
        client.post("/api/ingest/analyze", json={"text": "hello"}, headers=headers).status_code
        for _ in range(3)
    ]
    assert codes == [200, 200, 429]


@pytest.mark.usefixtures("demo_on")
def test_demo_scans_are_size_capped(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "demo_analyze_max_lines", 3)
    resp = client.post(
        "/api/ingest/analyze", json={"text": "a\nb\nc\nd"}, headers=_demo_headers(client)
    )
    assert resp.status_code == 413


@pytest.mark.usefixtures("demo_on")
def test_other_viewers_still_cannot_scan_in_demo_mode(
    client: TestClient,
    make_user: Callable[..., User],
    auth_headers: Callable[..., dict[str, str]],
) -> None:
    make_user("someone", role=Role.viewer)
    resp = client.post(
        "/api/ingest/analyze", json={"text": _BRUTE_FORCE}, headers=auth_headers("someone")
    )
    assert resp.status_code == 403


def test_demo_account_cannot_scan_outside_demo_mode(
    client: TestClient, make_user: Callable[..., User], auth_headers: Callable[..., dict[str, str]]
) -> None:
    make_user("demo", role=Role.viewer)
    resp = client.post(
        "/api/ingest/analyze", json={"text": _BRUTE_FORCE}, headers=auth_headers("demo")
    )
    assert resp.status_code == 403
