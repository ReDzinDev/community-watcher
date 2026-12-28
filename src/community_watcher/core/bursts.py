"""Limit alerts about many changes made at once (pure core, no discord.py dependency)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Hashable

BURST_WINDOW = dt.timedelta(minutes=10)
BURST_ALERTS = 4  # the last one says that the rest isn't reported


class BurstLimiter:
    """Counts alerts per key in a window that starts with the first one.

    Goes by when the changes happened, so an outage that is caught up on in a second is no
    burst. Kept in memory: after a restart it allows more alerts, never fewer.
    """

    def __init__(self) -> None:
        self._bursts: dict[Hashable, tuple[dt.datetime, int]] = {}

    def sent(self, key: Hashable, at: dt.datetime) -> tuple[int, dt.datetime]:
        """How many alerts the window around `at` had so far, and when it ends."""
        started, count = self._bursts.get(key, (at, 0))
        if abs(at - started) >= BURST_WINDOW:
            started, count = at, 0
        return count, started + BURST_WINDOW

    def note(self, key: Hashable, at: dt.datetime) -> None:
        """Count one more, once its alert is safely queued."""
        count, ends = self.sent(key, at)
        self._bursts = {
            k: burst for k, burst in self._bursts.items() if abs(at - burst[0]) < BURST_WINDOW
        }
        self._bursts[key] = (ends - BURST_WINDOW, count + 1)
