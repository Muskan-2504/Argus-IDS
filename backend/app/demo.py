"""Public-demo mode (``DEMO_MODE=true``).

* **Read-only login** — ``POST /api/auth/demo`` hands out a token for a
  ``viewer`` account, provisioned on first use with a random password nobody
  knows, so visitors can look at everything and change nothing.
* **Live data** — the attack simulator replays through the real detection
  pipeline on boot and every ``DEMO_SIMULATE_INTERVAL_MINUTES``; alerts reach
  open dashboards over the WebSocket like any other detection.
* **Nightly reset** — at ``DEMO_RESET_HOUR_UTC`` every event, alert and
  enrichment is wiped and the simulator re-seeds a fresh set.
* **Catch-up on wake** — free hosts put idle services to sleep, so the 3 a.m.
  run can be missed. On startup, if the last reset (recorded in Postgres) is
  missing or 24 hours old or more, the reset runs right away.

The scheduler runs inside the API process (so its alerts reach this process's
WebSocket clients). Each run first claims its time slot in Redis, so when more
than one replica is up, e.g. during a rolling deploy, only one of them
simulates or resets. If Redis is unreachable it runs anyway.
"""

from __future__ import annotations

import asyncio
import logging
import random
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import redis
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.crud import user as user_crud
from app.crud.maintenance import clear_ingested_data
from app.db.session import SessionLocal
from app.models.enums import Role
from app.models.system_state import SystemState
from app.models.user import User

logger = logging.getLogger(__name__)

POLL_SECONDS = 30
CATCH_UP_AFTER = timedelta(hours=24)
LAST_RESET_KEY = "demo.last_reset"

# (key, ttl_seconds) -> True if this process should do the run.
Claim = Callable[[str, int], bool]


class DemoUserError(RuntimeError):
    """The configured demo username belongs to an account that isn't a viewer."""


def ensure_demo_user(db: Session, username: str) -> User:
    """Return the read-only demo account, creating it if needed.

    Refuses to use an existing account with more than ``viewer`` rights: the
    demo endpoint issues tokens without a password, so it must never be able
    to mint one for an analyst or admin.
    """
    user = user_crud.get_user_by_username(db, username)
    if user is None:
        return user_crud.create_user(
            db,
            username=username,
            email=f"{username}@demo.argus.invalid",
            password=secrets.token_urlsafe(32),  # never used: demo login is passwordless
            role=Role.viewer,
        )
    if user.role is not Role.viewer:
        raise DemoUserError(
            f"Demo username '{username}' belongs to a {user.role.value}; "
            "refusing to issue passwordless tokens for it."
        )
    return user


def next_daily(now: datetime, hour: int) -> datetime:
    """The next ``hour``:00 UTC strictly after ``now``."""
    candidate = now.astimezone(UTC).replace(hour=hour, minute=0, second=0, microsecond=0)
    return candidate if candidate > now else candidate + timedelta(days=1)


@dataclass
class DemoScheduler:
    """Decides what is due at a given moment. Pure timing logic: the actual
    work and the cross-replica claim are injected, so tests can drive it."""

    simulate: Callable[[], object]
    reset: Callable[[], object]
    claim: Claim
    interval: timedelta
    reset_hour: int
    # When the data was last reset (None: never/unknown); persisted by `reset`.
    last_reset: Callable[[], datetime | None] = lambda: None
    catch_up_after: timedelta = CATCH_UP_AFTER
    next_simulation: datetime | None = None
    next_reset: datetime | None = None
    _started: bool = False

    def _slot(self, now: datetime) -> int:
        return int(now.timestamp() // self.interval.total_seconds())

    def _slot_start(self, slot: int) -> datetime:
        return datetime.fromtimestamp(slot * self.interval.total_seconds(), UTC)

    def tick(self, now: datetime) -> list[str]:
        """Run whatever is due at ``now``; return what ran, in order."""
        if self.next_reset is None:
            self.next_reset = next_daily(now, self.reset_hour)
        if self.next_simulation is None:
            self.next_simulation = now  # seed straight away on boot

        ttl = int(self.interval.total_seconds())
        slot = self._slot(now)

        if not self._started:
            self._started = True
            last = self.last_reset()
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=UTC)
            # Slept through the nightly reset (or never reset): catch up now.
            # The claim is keyed on the stale value itself, so replicas waking
            # together share one run, and the next catch-up (after a newer
            # reset was recorded) gets a fresh key.
            stale_key = last.isoformat() if last is not None else "never"
            if (last is None or now - last >= self.catch_up_after) and self.claim(
                f"reset:catch-up:{stale_key}", 3600
            ):
                return self._reset_and_reseed(slot, ttl)

        if now >= self.next_reset:
            day = self.next_reset.date().isoformat()
            self.next_reset = next_daily(now, self.reset_hour)
            if self.claim(f"reset:{day}", 86_400):
                return self._reset_and_reseed(slot, ttl)

        if now >= self.next_simulation:
            # Align runs to fixed slots (e.g. :00, :15, :30, :45) so replicas
            # agree on what "this run" is.
            self.next_simulation = self._slot_start(slot + 1)
            if self.claim(f"simulate:{slot}", ttl):
                self.simulate()
                return ["simulate"]
        return []

    def _reset_and_reseed(self, slot: int, ttl: int) -> list[str]:
        self.reset()
        # Re-seed immediately so the demo is never empty after a reset, and
        # take this slot so no other replica simulates again in it.
        self.claim(f"simulate:{slot}", ttl)
        self.simulate()
        self.next_simulation = self._slot_start(slot + 1)
        return ["reset", "simulate"]


def get_last_reset(db: Session) -> datetime | None:
    row = db.scalar(select(SystemState).where(SystemState.key == LAST_RESET_KEY))
    return datetime.fromisoformat(row.value) if row is not None else None


def record_reset(db: Session, when: datetime) -> None:
    row = db.get(SystemState, LAST_RESET_KEY)
    if row is None:
        db.add(SystemState(key=LAST_RESET_KEY, value=when.isoformat()))
    else:
        row.value = when.isoformat()
    db.commit()


def _redis_claim(url: str) -> Claim:
    client = redis.Redis.from_url(url)

    def claim(key: str, ttl: int) -> bool:
        try:
            return bool(client.set(f"argus:demo:{key}", "1", nx=True, ex=ttl))
        except redis.RedisError:
            logger.warning("demo: Redis unavailable, running %s without a claim", key)
            return True

    return claim


def simulate_and_scan(db: Session, *, now: datetime, rng: random.Random) -> tuple[int, int, int]:
    """One scheduled demo round: replay the attack playbook, then run the
    anomaly scan over it, so statistical and ML alerts show up alongside the
    rule alerts. Returns (events, rule alerts, anomaly alerts)."""
    from app.detection.engine import run_anomaly_scan
    from app.simulator.runner import build_scenarios, run_simulation

    result = run_simulation(db, build_scenarios(base=now, rng=rng))
    anomalies = run_anomaly_scan(db)
    return result.total_events, result.total_alerts, len(anomalies)


def _simulate() -> None:
    db = SessionLocal()
    try:
        now, rng = datetime.now(UTC), random.Random()
        events, alerts, anomalies = simulate_and_scan(db, now=now, rng=rng)
    finally:
        db.close()
    logger.info("demo: simulated %d events, %d alerts", events, alerts)
    logger.info("demo: anomaly scan raised %d alerts", anomalies)


def _reset() -> None:
    db = SessionLocal()
    try:
        deleted = clear_ingested_data(db)
        record_reset(db, datetime.now(UTC))
    finally:
        db.close()
    logger.info("demo: reset cleared %s", deleted)


def _last_reset() -> datetime | None:
    db = SessionLocal()
    try:
        return get_last_reset(db)
    finally:
        db.close()


def build_scheduler() -> DemoScheduler:
    return DemoScheduler(
        simulate=_simulate,
        reset=_reset,
        claim=_redis_claim(settings.redis_url),
        interval=timedelta(minutes=settings.demo_simulate_interval_minutes),
        reset_hour=settings.demo_reset_hour_utc,
        last_reset=_last_reset,
    )


async def run_demo_scheduler(scheduler: DemoScheduler | None = None) -> None:
    """Poll the scheduler forever; work runs in a thread off the event loop."""
    scheduler = scheduler or build_scheduler()
    logger.info(
        "demo mode: simulating every %s, resetting daily at %02d:00 UTC",
        scheduler.interval,
        scheduler.reset_hour,
    )
    while True:
        try:
            await asyncio.to_thread(scheduler.tick, datetime.now(UTC))
        except Exception:
            logger.exception("demo: scheduled run failed; will retry on the next slot")
        await asyncio.sleep(POLL_SECONDS)
