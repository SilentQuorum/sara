"""Short-TTL cache for idempotent, read-only tool results.

The point: `--followup` runs and `iterate.py`'s own iterations re-run the
same read-only tool against the same target within minutes of each other,
redoing work whose answer hasn't changed. Caching by (tool, target, args)
for a short TTL (default 10 min) removes that waste without touching
correctness anywhere a fresh scan is actually wanted — the TTL is short
enough that a genuinely new assessment, started later, gets fresh results.

`research` (live web search/fetch) and `analyze` (operates on this run's own
findings, not the target) are never cached — their answer is either
time-sensitive or not a function of (tool, target, args) at all.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import asdict
from pathlib import Path

from .tools.base import ToolResult

_NEVER_CACHE = {"research", "analyze"}


class ToolResultCache:
    def __init__(self, path, ttl: int = 600):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, ts REAL, payload TEXT)")
        self._db.commit()

    @staticmethod
    def _key(tool: str, target: str, args: dict) -> str:
        norm_args = json.dumps({k: v for k, v in sorted(args.items()) if k != "target"}, default=str)
        return f"{tool}|{target}|{norm_args}"

    def get(self, tool: str, target: str, args: dict) -> ToolResult | None:
        if tool in _NEVER_CACHE:
            return None
        key = self._key(tool, target, args)
        with self._lock:
            row = self._db.execute("SELECT ts, payload FROM cache WHERE key=?", (key,)).fetchone()
        if not row or time.time() - row[0] > self.ttl:
            return None
        try:
            return ToolResult(**json.loads(row[1]))
        except (ValueError, TypeError, KeyError):
            return None

    def set(self, tool: str, target: str, args: dict, result: ToolResult) -> None:
        if tool in _NEVER_CACHE:
            return
        key = self._key(tool, target, args)
        payload = json.dumps(asdict(result), default=str)
        with self._lock:
            self._db.execute(
                "INSERT INTO cache(key, ts, payload) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET ts=excluded.ts, payload=excluded.payload",
                (key, time.time(), payload))
            self._db.commit()
