"""Tor exit-node membership from the Tor Project's bulk exit list.

One download (a few thousand IPs, one per line) answers every lookup, so the
list is cached in process and refreshed once a day. If a refresh fails the
previous list keeps serving and the fetch is retried after an hour; before the
first successful fetch the answer is "unknown" (``None``), never a guess.
Opt-in via ``TOR_EXIT_LIST=true`` because it calls out to torproject.org.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections.abc import Callable

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

RETRY_AFTER_FAILURE = 3600.0  # seconds


class TorExitList:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._ips: frozenset[str] | None = None
        self._next_refresh = 0.0
        self._lock = threading.Lock()

    def _fetch(self) -> frozenset[str]:
        resp = httpx.get(settings.tor_exit_list_url, timeout=10.0)
        resp.raise_for_status()
        ips = set()
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ips.add(str(ipaddress.ip_address(line)))
            except ValueError:
                continue
        if not ips:
            raise ValueError("Tor exit list was empty")
        return frozenset(ips)

    def _refresh_if_due(self) -> None:
        now = self._clock()
        if now < self._next_refresh:
            return
        with self._lock:
            if now < self._next_refresh:  # another thread just did it
                return
            try:
                self._ips = self._fetch()
                self._next_refresh = now + settings.tor_exit_list_refresh_hours * 3600
                logger.info("tor: loaded %d exit nodes", len(self._ips))
            except (httpx.HTTPError, ValueError) as exc:
                self._next_refresh = now + RETRY_AFTER_FAILURE
                logger.warning("tor: exit list refresh failed (%s); keeping the old list", exc)

    def is_exit(self, ip: str) -> bool | None:
        """True/False once a list is loaded; None if disabled or never loaded."""
        if not settings.tor_exit_list:
            return None
        self._refresh_if_due()
        if self._ips is None:
            return None
        try:
            return str(ipaddress.ip_address(ip)) in self._ips
        except ValueError:
            return False


tor_exits = TorExitList()


def lookup_tor(ip: str) -> bool | None:
    return tor_exits.is_exit(ip)
