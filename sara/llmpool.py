"""LLM pool: optional fallback chain over several already-built provider
backends, with lightweight health tracking (consecutive-failure cooldown,
not a separate polling loop that would itself burn API quota) and a call
log for the dashboard.

Every backend here was already constructed through providers.build_llm(),
so the existing remote-opt-in gate (--allow-remote-llm / env var) is
already enforced before a backend ever reaches this pool — the pool only
decides ORDER and FAILOVER among backends the operator already permitted,
never adds a new way to reach a remote provider.

The operator's per-run provider/model choice (from the run form) is always
backend #0 — the pool behaves exactly like today's single-provider call
when no fallbacks are configured. Fallbacks are additional backends the
operator pre-configures in the dashboard for resilience, tried in order
only if an earlier one is failing.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .fsutil import atomic_write
from .metrics import METRICS
from .providers import BaseProvider, LLMError


class LLMPool(BaseProvider):
    KEEP_CALLS = 10_000

    def __init__(self, backends: list[tuple[str, BaseProvider]], db_path=None,
                 fail_threshold: int = 3, cooldown_seconds: int = 60):
        if not backends:
            raise ValueError("LLMPool needs at least one backend")
        self.backends = backends   # [(label, provider), ...] in priority order
        self.fail_threshold = max(1, int(fail_threshold))
        self.cooldown_seconds = max(1, int(cooldown_seconds))
        self._fail_counts: dict[str, int] = {label: 0 for label, _ in backends}
        self._cooldown_until: dict[str, float] = {label: 0.0 for label, _ in backends}
        self._lock = threading.Lock()
        self._db = None
        if db_path:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(db_path), check_same_thread=False)
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS llm_calls(id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "ts REAL, backend TEXT, ok INTEGER, latency_ms INTEGER, error TEXT)")
            self._db.execute("DELETE FROM llm_calls WHERE id <= "
                             "(SELECT COALESCE(MAX(id), 0) FROM llm_calls) - ?", (self.KEEP_CALLS,))
            self._db.commit()

    # BaseProvider surface — mirrors the primary (first) backend for display,
    # since that's the operator's explicit choice for this run.
    @property
    def name(self) -> str:
        return f"pool({self.backends[0][0]}+{len(self.backends)-1} fallback(s))" \
            if len(self.backends) > 1 else self.backends[0][0]

    @property
    def is_remote(self) -> bool:
        return any(p.is_remote for _l, p in self.backends)

    @property
    def host(self) -> str:
        return self.backends[0][1].host

    def ping(self) -> list[str]:
        for _label, provider in self._ordered_candidates():
            try:
                return provider.ping()
            except Exception:  # noqa: BLE001  # nosec B112 -- best-effort: a failure here means no data, not a fault
                continue
        return []

    def _ordered_candidates(self) -> list[tuple[str, BaseProvider]]:
        now = time.time()
        with self._lock:
            healthy = [(l, p) for l, p in self.backends if self._cooldown_until.get(l, 0) <= now]
        # if every backend is in cooldown, try them anyway (in order) rather
        # than hard-failing the whole pool on a transient outage of all of them
        return healthy or self.backends

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        last_err: Exception | None = None
        for label, provider in self._ordered_candidates():
            t0 = time.monotonic()
            try:
                reply = provider.chat(messages, tools=tools)
            except Exception as e:  # noqa: BLE001 — try the next backend
                self._record(label, False, time.monotonic() - t0, str(e))
                self._mark_failure(label)
                last_err = e
                continue
            self._record(label, True, time.monotonic() - t0, "")
            self._mark_success(label)
            if label != self.backends[0][0]:
                METRICS.inc("sara_llm_failovers_total", backend=provider.name)
            return reply
        raise LLMError(f"all {len(self.backends)} LLM backend(s) failed; last error: {last_err}")

    def _mark_failure(self, label: str) -> None:
        with self._lock:
            self._fail_counts[label] = self._fail_counts.get(label, 0) + 1
            if self._fail_counts[label] >= self.fail_threshold:
                self._cooldown_until[label] = time.time() + self.cooldown_seconds

    def _mark_success(self, label: str) -> None:
        with self._lock:
            self._fail_counts[label] = 0
            self._cooldown_until[label] = 0.0

    def _record(self, label: str, ok: bool, latency_s: float, error: str) -> None:
        if self._db is None:
            return
        with self._lock:
            self._db.execute(
                "INSERT INTO llm_calls(ts, backend, ok, latency_ms, error) VALUES(?,?,?,?,?)",
                (time.time(), label, int(ok), int(latency_s * 1000), error[:500]))
            self._db.commit()

    def health(self) -> list[dict]:
        now = time.time()
        with self._lock:
            return [{"label": label, "fail_count": self._fail_counts.get(label, 0),
                     "in_cooldown": self._cooldown_until.get(label, 0) > now,
                     "cooldown_remaining": max(0, round(self._cooldown_until.get(label, 0) - now))}
                    for label, _p in self.backends]

    def recent_calls(self, limit: int = 50) -> list[dict]:
        if self._db is None:
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT ts, backend, ok, latency_ms, error FROM llm_calls ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        return [{"ts": r[0], "backend": r[1], "ok": bool(r[2]), "latency_ms": r[3], "error": r[4]}
                for r in rows]


class LLMPoolConfig:
    """Operator-configured fallback backends, tried in order after the
    primary provider the operator picked for this run. Persisted so the
    chain survives a server restart; the model has no tool to touch this."""

    MAX_FALLBACKS = 5

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self._data = {}

    @property
    def fallbacks(self) -> list[dict]:
        return list(self._data.get("fallbacks", []))

    def set_fallbacks(self, fallbacks: list[dict]) -> None:
        clean = []
        for f in (fallbacks or [])[:self.MAX_FALLBACKS]:
            if not isinstance(f, dict) or not f.get("provider"):
                continue
            clean.append({
                "provider": str(f["provider"]).strip()[:40],
                "model": str(f.get("model") or "").strip()[:200],
                "base_url": str(f.get("base_url") or "").strip()[:300],
            })
        self._data["fallbacks"] = clean
        atomic_write(self.path, json.dumps(self._data, indent=2))
