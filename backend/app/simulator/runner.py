"""Drive the generated attack traffic through the real ingest pipeline."""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from app.ingest.service import ingest_lines
from app.models.enums import SourceType
from app.simulator import scenarios


@dataclass(frozen=True)
class Scenario:
    name: str
    source_type: SourceType
    lines: list[str]
    expected_alerts: int  # ground-truth minimum (0 = benign, should stay silent)


@dataclass
class ScenarioResult:
    name: str
    events: int
    alerts: int
    expected_alerts: int

    @property
    def ok(self) -> bool:
        """Attack scenarios must meet their expected count; benign must stay at 0."""
        if self.expected_alerts == 0:
            return self.alerts == 0
        return self.alerts >= self.expected_alerts


@dataclass
class SimulationResult:
    scenarios: list[ScenarioResult]

    @property
    def total_events(self) -> int:
        return sum(s.events for s in self.scenarios)

    @property
    def total_alerts(self) -> int:
        return sum(s.alerts for s in self.scenarios)

    @property
    def all_ok(self) -> bool:
        return all(s.ok for s in self.scenarios)


def _ip(rng: random.Random) -> str:
    # RFC 5737 documentation range; a random host so repeated runs don't dedupe.
    return f"198.51.100.{rng.randint(2, 250)}"


def build_scenarios(*, base: datetime, rng: random.Random) -> list[Scenario]:
    """The default attack playbook: one of each rule plus a benign baseline."""
    return [
        Scenario(
            "brute_force", SourceType.auth_log, scenarios.brute_force_lines(_ip(rng), base), 1
        ),
        Scenario("sqli", SourceType.nginx, scenarios.sqli_lines(_ip(rng), base), 1),
        Scenario("port_scan", SourceType.suricata, scenarios.port_scan_lines(_ip(rng), base), 1),
        Scenario("http_dos", SourceType.nginx, scenarios.http_dos_lines(_ip(rng), base), 1),
        Scenario(
            "benign",
            SourceType.nginx,
            scenarios.benign_lines([_ip(rng) for _ in range(5)], base),
            0,
        ),
    ]


def run_simulation(
    db: Session,
    scenario_list: list[Scenario],
    *,
    replay: bool = False,
    speed: float = 1.0,
    sleeper: Callable[[float], None] = time.sleep,
) -> SimulationResult:
    """Ingest each scenario through the real pipeline, collecting detection stats.

    With ``replay=True`` it pauses between scenarios (scaled by ``speed``) so a
    live dashboard fills up over time instead of all at once.
    """
    results: list[ScenarioResult] = []
    for i, scenario in enumerate(scenario_list):
        outcome = ingest_lines(
            db,
            source_type=scenario.source_type,
            lines=scenario.lines,
            source_name=f"sim:{scenario.name}",
        )
        results.append(
            ScenarioResult(scenario.name, outcome.parsed, outcome.alerts, scenario.expected_alerts)
        )
        if replay and i < len(scenario_list) - 1:
            sleeper(max(0.0, 1.0 / speed))
    return SimulationResult(results)
