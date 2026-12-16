"""Brute-force protection for the authentication endpoints.

Two independent moving-window limits guard ``/api/auth/login``:

* **per client IP** — every attempt counts, which caps how fast one source can
  guess (and how much Argon2 work it can make us do);
* **per username** — only *failed* attempts count, which stops a slow,
  distributed guess against one account without punishing a user who logs in
  successfully. A locked username stays locked for the window even with the
  right password, so a guess can't be confirmed during the lockout.

Counters live in Redis (``REDIS_URL``, or ``RATE_LIMIT_STORAGE_URI``) so they
are shared across workers and survive restarts; tests use ``memory://``. If
the store is unreachable the limiter logs and **fails open**: an outage of the
cache must not lock every user out of the dashboard.
"""

from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass
from functools import lru_cache

from limits import RateLimitItem, parse
from limits.storage import Storage, storage_from_string
from limits.strategies import MovingWindowRateLimiter

from app.core.config import settings

logger = logging.getLogger(__name__)

_NAMESPACE = "argus-auth"


@dataclass(frozen=True)
class Blocked:
    """A rejected attempt and how long until the caller may retry."""

    scope: str  # "ip" or "user"
    retry_after: int  # seconds


class AuthRateLimiter:
    def __init__(self, storage_uri: str, per_ip: str, per_user: str) -> None:
        storage = storage_from_string(storage_uri)
        if not isinstance(storage, Storage):  # an async:// URI would need awaiting
            raise ValueError(f"Unsupported rate-limit storage: {storage_uri!r}")
        self._storage = storage
        self._limiter = MovingWindowRateLimiter(self._storage)
        self._per_ip: RateLimitItem = parse(per_ip)
        self._per_user: RateLimitItem = parse(per_user)

    def _retry_after(self, item: RateLimitItem, *ids: str) -> int:
        stats = self._limiter.get_window_stats(item, _NAMESPACE, *ids)
        return max(1, math.ceil(stats.reset_time - time.time()))

    def check_attempt(self, action: str, ip: str, username: str | None = None) -> Blocked | None:
        """Count one attempt from ``ip`` and check the username isn't locked.

        Returns ``None`` when the attempt may proceed. ``action`` keeps the
        per-IP budgets of different endpoints (login, register) separate.
        """
        try:
            if not self._limiter.hit(self._per_ip, _NAMESPACE, action, "ip", ip):
                return Blocked("ip", self._retry_after(self._per_ip, action, "ip", ip))
            if username is not None:
                key = _user_key(username)
                if not self._limiter.test(self._per_user, _NAMESPACE, "user", key):
                    return Blocked("user", self._retry_after(self._per_user, "user", key))
        except Exception:  # store down: fail open, loudly
            logger.exception("auth rate limiter unavailable; allowing the attempt")
        return None

    def record_failure(self, username: str) -> None:
        """Count a failed login against ``username``."""
        try:
            self._limiter.hit(self._per_user, _NAMESPACE, "user", _user_key(username))
        except Exception:
            logger.exception("auth rate limiter unavailable; failure not recorded")

    def consume(self, limit: str, *ids: str) -> Blocked | None:
        """Count one hit against an arbitrary ``limit`` (e.g. "120/minute")
        keyed by ``ids``; ``Blocked`` once it's spent. Fails open like the rest."""
        item = parse(limit)
        try:
            if not self._limiter.hit(item, _NAMESPACE, *ids):
                return Blocked(ids[0] if ids else "", self._retry_after(item, *ids))
        except Exception:
            logger.exception("rate limiter unavailable; allowing the request")
        return None

    def reset(self) -> None:
        """Clear every counter (used by tests)."""
        self._storage.reset()


def _user_key(username: str) -> str:
    # Case-fold so "Admin" and "admin" share one budget.
    return username.strip().casefold()


@lru_cache
def get_auth_limiter() -> AuthRateLimiter:
    """The process-wide limiter, created on first use (no connect at import)."""
    return AuthRateLimiter(
        settings.rate_limit_storage_uri or settings.redis_url,
        per_ip=settings.auth_rate_limit_per_ip,
        per_user=settings.login_rate_limit_per_user,
    )
