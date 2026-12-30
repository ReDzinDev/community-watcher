"""Limit alerts about many changes made at once (pure core, no discord.py dependency)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Hashable

BURST_WINDOW = dt.timedelta(minutes=10)
BURST_ALERTS = 4  # the last one says that more of the same isn't reported


class BurstLimiter:
    """Counts alerts per key in a window that starts with the first one.

    Goes by when the changes happened, so an outage that is caught up on in a second is no
    burst. Kept in memory: after a restart it allows more alerts, never fewer.
    """

    def __init__(self) -> None:
        self._bursts: dict[Hashable, tuple[dt.datetime, int, int]] = {}

    def sent(self, key: Hashable, at: dt.datetime) -> tuple[int, int, dt.datetime]:
        """The alerts in the window around `at`, the permission bits they told, and its end."""
        started, count, told = self._bursts.get(key, (at, 0, 0))
        if abs(at - started) >= BURST_WINDOW:
            started, count, told = at, 0, 0
        return count, told, started + BURST_WINDOW

    def note(self, key: Hashable, at: dt.datetime, permissions: int) -> None:
        """Count one more, once its alert is safely queued."""
        count, told, ends = self.sent(key, at)
        self._bursts = {
            k: burst for k, burst in self._bursts.items() if abs(at - burst[0]) < BURST_WINDOW
        }
        self._bursts[key] = (ends - BURST_WINDOW, count + 1, told | permissions)
