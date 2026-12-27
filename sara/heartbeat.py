"""Heartbeat planning — periodic replanning rounds on a timer.

Even when no new findings arrive, the heartbeat wakes the orchestrator
to re-evaluate goals, check for stalled workers, and potentially adjust
the plan. Catches assessments that have gone quiet.

Operator-only configuration.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from typing import Callable, Optional

_log = logging.getLogger("sara.heartbeat")

DEFAULT_INTERVAL = 600  # 10 minutes
MIN_INTERVAL = 60


class Heartbeat:
    """Periodic timer that fires a callback at a configurable interval."""

    def __init__(self, interval: float = DEFAULT_INTERVAL,
                 callback: Optional[Callable[[], None]] = None):
        self.interval = max(MIN_INTERVAL, interval)
        self.callback = callback
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_fire: float = 0
        self._fire_count: int = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="heartbeat")
        self._thread.start()
        _log.info("heartbeat started, interval=%ds", self.interval)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        _log.info("heartbeat stopped")

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self._last_fire = time.time()
            self._fire_count += 1
            _log.debug("heartbeat fire #%d", self._fire_count)
            if self.callback:
                try:
                    self.callback()
                except Exception as e:
                    _log.warning("heartbeat callback error: %s", e)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def status(self) -> dict:
        return {
            "running": self.is_running,
            "interval_seconds": self.interval,
            "fire_count": self._fire_count,
            "last_fire": self._last_fire or None,
        }

    def set_interval(self, seconds: float) -> None:
        self.interval = max(MIN_INTERVAL, seconds)
        _log.info("heartbeat interval changed to %ds", self.interval)

    def set_callback(self, cb: Callable[[], None]) -> None:
        self.callback = cb


class RunQueue:
    """Assessments waiting for the running one to finish, first in first out.

    The dashboard runs one assessment at a time. Held in memory, so a restart
    empties it. Operator-only.
    """

    def __init__(self, limit: int = 10):
        self.limit = limit
        self._lock = threading.Lock()
        self._items: list[tuple[str, dict]] = []

    def add(self, request: dict) -> str | None:
        """The queue ID, or None when the queue is full."""
        with self._lock:
            if len(self._items) >= self.limit:
                return None
            qid = uuid.uuid4().hex[:8]
            self._items.append((qid, dict(request)))
            return qid

    def pop(self) -> dict | None:
        with self._lock:
            return self._items.pop(0)[1] if self._items else None

    def remove(self, qid: str) -> bool:
        with self._lock:
            before = len(self._items)
            self._items = [i for i in self._items if i[0] != qid]
            return len(self._items) < before

    def clear(self) -> None:
        with self._lock:
            self._items = []

    def status(self) -> dict:
        with self._lock:
            return {"limit": self.limit, "queued": [
                {"id": qid, "target": r.get("target", ""), "mode": r.get("mode", "orchestrate"),
                 "objective": r.get("objective", "")} for qid, r in self._items]}
