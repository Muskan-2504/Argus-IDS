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
    alerts: int  # new alerts raised
    expected_alerts: int
    # Open alerts for the same rule + IP that this run moved forward instead
    # of duplicating (e.g. a rerun hitting an IP whose alert is still open).
    extended: int = 0

    @property
    def detected(self) -> int:
        return self.alerts + self.extended

    @property
    def ok(self) -> bool:
        """Attack scenarios must be detected (a new alert or an extended open
        one); benign traffic must touch no alert at all."""
        if self.expected_alerts == 0:
            return self.detected == 0
        return self.detected >= self.expected_alerts

    @property
    def status(self) -> str:
        if self.expected_alerts == 0:
            return "ok" if self.ok else "FALSE POSITIVE"
        if not self.ok:
            return "MISSED"
        # Detected, but only thanks to an existing open alert.
        return "ok" if self.alerts >= self.expected_alerts else "extended"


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
    def total_extended(self) -> int:
        return sum(s.extended for s in self.scenarios)

    @property
    def all_ok(self) -> bool:
        return all(s.ok for s in self.scenarios)


# The Isolation Forest needs at least 8 IPs (``ml_anomalies(min_samples=8)``);
# 10 benign visitors plus the 4 attackers give it, and the z-score, a baseline.
BENIGN_IPS = 10


def _ips(rng: random.Random, n: int) -> list[str]:
    # RFC 5737 documentation range; random hosts so repeated runs don't dedupe,
    # drawn without replacement so no two actors share an address.
    return [f"198.51.100.{host}" for host in rng.sample(range(2, 251), n)]


def build_scenarios(*, base: datetime, rng: random.Random) -> list[Scenario]:
    """The default attack playbook: one of each rule plus a benign baseline."""
    brute, sqli, scan, dos, *benign = _ips(rng, 4 + BENIGN_IPS)
    return [
        Scenario("brute_force", SourceType.auth_log, scenarios.brute_force_lines(brute, base), 1),
        Scenario("sqli", SourceType.nginx, scenarios.sqli_lines(sqli, base), 1),
        Scenario("port_scan", SourceType.suricata, scenarios.port_scan_lines(scan, base), 1),
        Scenario("http_dos", SourceType.nginx, scenarios.http_dos_lines(dos, base), 1),
        Scenario("benign", SourceType.nginx, scenarios.benign_lines(benign, base), 0),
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
            ScenarioResult(
                scenario.name,
                outcome.parsed,
                outcome.alerts,
                scenario.expected_alerts,
                extended=outcome.extended,
            )
        )
        if replay and i < len(scenario_list) - 1:
            sleeper(max(0.0, 1.0 / speed))
    return SimulationResult(results)
