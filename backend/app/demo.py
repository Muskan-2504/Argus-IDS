"""Public-demo mode (``DEMO_MODE=true``).

* **Read-only login** — ``POST /api/auth/demo`` hands out a token for a
  ``viewer`` account, provisioned on first use with a random password nobody
  knows, so visitors can look at everything and change nothing.
* **Live data** — the attack simulator replays through the real detection
  pipeline on boot and every ``DEMO_SIMULATE_INTERVAL_MINUTES``; alerts reach
  open dashboards over the WebSocket like any other detection.
* **Nightly reset** — at ``DEMO_RESET_HOUR_UTC`` every event, alert and
  enrichment is wiped and the simulator re-seeds a fresh set.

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
from sqlalchemy.orm import Session

from app.core.config import settings
from app.crud import user as user_crud
from app.crud.maintenance import clear_ingested_data
from app.db.session import SessionLocal
from app.models.enums import Role
from app.models.user import User

logger = logging.getLogger(__name__)

POLL_SECONDS = 30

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
    next_simulation: datetime | None = None
    next_reset: datetime | None = None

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

        if now >= self.next_reset:
            day = self.next_reset.date().isoformat()
            self.next_reset = next_daily(now, self.reset_hour)
            if self.claim(f"reset:{day}", 86_400):
                self.reset()
                # Re-seed immediately so the demo is never empty after a reset,
                # and take this slot so no other replica simulates again in it.
                self.claim(f"simulate:{slot}", ttl)
                self.simulate()
                self.next_simulation = self._slot_start(slot + 1)
                return ["reset", "simulate"]

        if now >= self.next_simulation:
            # Align runs to fixed slots (e.g. :00, :15, :30, :45) so replicas
            # agree on what "this run" is.
            self.next_simulation = self._slot_start(slot + 1)
            if self.claim(f"simulate:{slot}", ttl):
                self.simulate()
                return ["simulate"]
        return []


def _redis_claim(url: str) -> Claim:
    client = redis.Redis.from_url(url)

    def claim(key: str, ttl: int) -> bool:
        try:
            return bool(client.set(f"argus:demo:{key}", "1", nx=True, ex=ttl))
        except redis.RedisError:
            logger.warning("demo: Redis unavailable, running %s without a claim", key)
            return True

    return claim


def _simulate() -> None:
    from app.simulator.runner import build_scenarios, run_simulation

    db = SessionLocal()
    try:
        scenarios = build_scenarios(base=datetime.now(UTC), rng=random.Random())
        result = run_simulation(db, scenarios)
    finally:
        db.close()
    logger.info("demo: simulated %d events, %d alerts", result.total_events, result.total_alerts)


def _reset() -> None:
    db = SessionLocal()
    try:
        deleted = clear_ingested_data(db)
    finally:
        db.close()
    logger.info("demo: nightly reset cleared %s", deleted)


def build_scheduler() -> DemoScheduler:
    return DemoScheduler(
        simulate=_simulate,
        reset=_reset,
        claim=_redis_claim(settings.redis_url),
        interval=timedelta(minutes=settings.demo_simulate_interval_minutes),
        reset_hour=settings.demo_reset_hour_utc,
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
