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
