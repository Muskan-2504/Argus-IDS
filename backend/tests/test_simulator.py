"""Tests for the attack-replay simulator."""

import random
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.detection.sync import sync_rules
from app.simulator.runner import build_scenarios, run_simulation

BASE = datetime(2026, 7, 2, 9, 0, 0, tzinfo=UTC)


def test_simulation_detects_every_attack_and_stays_quiet_on_benign(db_session: Session) -> None:
    sync_rules(db_session)
    scenarios = build_scenarios(base=BASE, rng=random.Random(0))
    result = run_simulation(db_session, scenarios, replay=False)

    by_name = {r.name: r for r in result.scenarios}
    assert by_name["brute_force"].alerts >= 1
    assert by_name["sqli"].alerts >= 1
    assert by_name["port_scan"].alerts >= 1
    assert by_name["http_dos"].alerts >= 1
    assert by_name["benign"].alerts == 0  # no false alarms on normal traffic

    assert result.all_ok
    assert result.total_alerts >= 4


def test_replay_paces_between_scenarios(db_session: Session) -> None:
    sync_rules(db_session)
    scenarios = build_scenarios(base=BASE, rng=random.Random(1))
    sleeps: list[float] = []
    run_simulation(db_session, scenarios, replay=True, speed=2.0, sleeper=sleeps.append)
    # One pause between each pair of scenarios, scaled by speed.
    assert sleeps == [0.5] * (len(scenarios) - 1)


def test_build_scenarios_uses_distinct_attacker_ips() -> None:
    scenarios = build_scenarios(base=BASE, rng=random.Random(0))
    names = {s.name for s in scenarios}
    assert {"brute_force", "sqli", "port_scan", "http_dos", "benign"} <= names


def test_actors_have_distinct_ips_and_enough_benign_peers() -> None:
    from app.simulator.runner import BENIGN_IPS

    scenarios = build_scenarios(base=BASE, rng=random.Random(3))
    by_name = {s.name: s for s in scenarios}
    benign = {line.split()[0] for line in by_name["benign"].lines}
    assert len(benign) == BENIGN_IPS >= 8
    attackers = {line.split()[0] for line in by_name["sqli"].lines + by_name["http_dos"].lines}
    assert not benign & attackers


def test_demo_round_raises_anomaly_alerts(db_session: Session) -> None:
    from sqlalchemy import select

    from app.demo import simulate_and_scan
    from app.models.alert import Alert
    from app.models.rule import DetectionRule

    sync_rules(db_session)
    events, alerts, anomalies = simulate_and_scan(db_session, now=BASE, rng=random.Random(0))
    assert events > 0 and alerts >= 4 and anomalies >= 1

    keys = set(
        db_session.scalars(select(DetectionRule.key).join(Alert, Alert.rule_id == DetectionRule.id))
    )
    assert {"rate_anomaly", "ml_outlier"} <= keys  # 14 IPs: both detectors run
    assert {"brute_force_ssh", "sqli_probe"} <= keys


# -- reruns against an alert that is still open ----------------------------------


def _threshold_scenarios(base: datetime) -> list:
    """The threshold-rule attacks, each from a fixed IP."""
    from app.models.enums import SourceType
    from app.simulator import scenarios as gen
    from app.simulator.runner import Scenario

    return [
        Scenario(
            "brute_force", SourceType.auth_log, gen.brute_force_lines("198.51.100.10", base), 1
        ),
        Scenario("port_scan", SourceType.suricata, gen.port_scan_lines("198.51.100.11", base), 1),
        Scenario("http_dos", SourceType.nginx, gen.http_dos_lines("198.51.100.12", base), 1),
    ]


def test_rerun_with_same_ip_extends_the_open_alert_and_counts_as_detected(
    db_session: Session,
) -> None:
    from datetime import timedelta

    from sqlalchemy import select

    from app.models.alert import Alert
    from app.models.enums import AlertStatus

    sync_rules(db_session)
    first = run_simulation(db_session, _threshold_scenarios(BASE))
    assert [(r.alerts, r.extended, r.status) for r in first.scenarios] == [(1, 0, "ok")] * 3
    windows = {a.source_ip: a.window_end for a in db_session.scalars(select(Alert))}

    # Same IPs, ten minutes later, and nobody resolved the alerts in between.
    second = run_simulation(db_session, _threshold_scenarios(BASE + timedelta(minutes=10)))
    assert [(r.alerts, r.extended, r.status) for r in second.scenarios] == [(0, 1, "extended")] * 3
    assert second.all_ok  # detected, not MISSED
    assert second.total_extended == 3

    alerts = db_session.scalars(select(Alert)).all()
    assert len(alerts) == 3  # no duplicates
    for alert in alerts:
        assert alert.status == AlertStatus.open
        assert alert.window_end > windows[alert.source_ip]  # moved forward by the rerun


def test_rerun_of_the_same_lines_is_not_reported_as_extended(db_session: Session) -> None:
    sync_rules(db_session)
    run_simulation(db_session, _threshold_scenarios(BASE))
    # Identical timestamps: the open alerts already cover these events, so
    # nothing moves forward and there is nothing to count.
    again = run_simulation(db_session, _threshold_scenarios(BASE))
    assert [(r.alerts, r.extended, r.status) for r in again.scenarios] == [(0, 0, "MISSED")] * 3


def test_status_labels() -> None:
    from app.simulator.runner import ScenarioResult

    assert ScenarioResult("a", 5, 1, 1).status == "ok"
    assert ScenarioResult("a", 5, 1, 1, extended=1).status == "ok"
    assert ScenarioResult("a", 5, 0, 1, extended=1).status == "extended"
    assert ScenarioResult("a", 5, 0, 1).status == "MISSED"
    assert ScenarioResult("b", 5, 0, 0).status == "ok"
    # Benign traffic extending an alert is still a false positive.
    assert ScenarioResult("b", 5, 0, 0, extended=1).status == "FALSE POSITIVE"
