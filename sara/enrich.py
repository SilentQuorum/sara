"""Background asset enrichment: a daemon thread that periodically re-resolves
DNS and re-probes HTTP for assets already in the graph, independent of any
triggered assessment — so the asset graph stays current between runs instead
of only updating when someone starts a full agent pass.

Every probe is read-only (DNS resolution, a single GET via dns_tool/headers_tool,
same stdlib tools the agent itself uses) and every target is re-checked against
the CURRENT scope before each probe — an asset that leaves scope stops being
touched immediately, not just at the next full run.

Operator-only, like the scheduler: start/stop and the interval are set from the
dashboard; the agent has no tool that touches this.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path

from .fsutil import atomic_write
from .metrics import METRICS

log = logging.getLogger("sara.enrich")


class Enricher:
    def __init__(self, graph, scope_fn, config_path=None, interval_seconds: int = 1800,
                 company: str = "default", batch_size: int = 20,
                 policy=None, halted_fn=lambda: False):
        """scope_fn: zero-arg callable returning the current Scope (so a
        scope change the operator makes takes effect on the next tick
        without restarting this worker). config_path, if given, persists
        the enabled/interval toggle across restarts (like the scheduler).
        policy and halted_fn hold this worker to the same tool approvals and
        STOP switch as the agent."""
        self.policy = policy
        self.halted_fn = halted_fn
        self._tick_lock = threading.Lock()
        self.graph = graph
        self.scope_fn = scope_fn
        self.config_path = Path(config_path) if config_path else None
        self.interval = max(60, int(interval_seconds))
        self.company = company
        self.batch_size = max(1, int(batch_size))
        self.enabled = False
        self.last_tick: float | None = None
        self.last_stats: dict = {}
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        if self.config_path and self.config_path.exists():
            try:
                cfg = json.loads(self.config_path.read_text())
                self.enabled = bool(cfg.get("enabled", False))
                self.interval = max(60, int(cfg.get("interval_seconds", self.interval)))
            except (OSError, ValueError):
                pass

    def _save_config(self) -> None:
        if self.config_path:
            atomic_write(self.config_path, json.dumps(
                {"enabled": self.enabled, "interval_seconds": self.interval}, indent=2))

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = bool(enabled)
        self._save_config()

    def set_interval(self, seconds: int) -> None:
        self.interval = max(60, int(seconds))
        self._save_config()

    def status(self) -> dict:
        return {"enabled": self.enabled, "interval_seconds": self.interval,
                "last_tick": self.last_tick, "last_stats": self.last_stats}

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                if self.enabled:
                    self.tick()
            except Exception:  # noqa: BLE001 — never let one bad tick kill the worker
                log.exception("enrichment tick failed")
            self._stop.wait(self.interval)

    def tick(self) -> dict:
        """One enrichment pass: picks the assets with the oldest
        last_enriched stamp (or none yet), probes a bounded batch of them,
        writes attrs.dns / attrs.http back, and returns a small stats dict
        (also used directly by tests, without the background thread)."""
        if not self._tick_lock.acquire(blocking=False):
            return {**self.last_stats, "busy": True}
        started = time.monotonic()
        try:
            return self._tick()
        finally:
            METRICS.observe("sara_enrich_seconds", time.monotonic() - started)
            self._tick_lock.release()

    def _permitted(self, tool: str, target: str) -> bool:
        # nobody is there to approve a background call, so "ask" means no
        return self.policy is None or self.policy.evaluate(tool, target)[0] == "allow"

    def _tick(self) -> dict:
        from .tools import dns_tool, headers_tool

        scope = self.scope_fn()
        assets = self.graph.assets(self.company)
        candidates = [a for a in assets if a["kind"] in ("root_domain", "subdomain", "ip")]
        candidates.sort(key=lambda a: a["attrs"].get("last_enriched") or "")
        batch = candidates[:self.batch_size]

        probed = skipped_out_of_scope = skipped_by_policy = errors = 0
        halted = False
        for a in batch:
            if self.halted_fn():
                halted = True
                break
            value = a["value"]
            allowed, _reason = scope.check(value) if scope else (False, "no scope loaded")
            if not allowed:
                skipped_out_of_scope += 1
                continue
            use_dns, use_http = self._permitted("dns", value), self._permitted("headers", value)
            if not (use_dns or use_http):
                skipped_by_policy += 1
                continue
            try:
                dns_res = dns_tool.run(scope.normalize(value)) if use_dns else None
                http_res = headers_tool.run(value) if use_http else None
            except Exception:  # noqa: BLE001 — one asset's failure shouldn't stop the batch
                errors += 1
                continue
            attrs = {"last_enriched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            if dns_res and dns_res.ok:
                attrs["dns"] = dns_res.data or {}
            if http_res and http_res.ok:
                attrs["http"] = {"status": http_res.data.get("status") if http_res.data else None,
                                 "summary": http_res.summary}
            self.graph.upsert_asset(self.company, a["kind"], value, attrs=attrs)
            probed += 1

        for result, n in (("probed", probed), ("out_of_scope", skipped_out_of_scope),
                          ("policy", skipped_by_policy), ("error", errors)):
            if n:
                METRICS.inc("sara_enrich_assets_total", n, result=result)
        stats = {"candidates": len(candidates), "probed": probed,
                 "skipped_by_policy": skipped_by_policy, "halted": halted,
                 "skipped_out_of_scope": skipped_out_of_scope, "errors": errors,
                 "ts": time.time()}
        self.last_tick = stats["ts"]
        self.last_stats = stats
        return stats
