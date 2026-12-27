"""Operator-only recurring re-assessments.

A schedule entry just re-runs the same /start parameters on an interval, so
an operator can get "diff me this host weekly" without a cron job of their
own. The model has no tool to create, change, or read a schedule — this is
operator-only, the same pattern as scope and policy. One background thread
checks for due jobs; it never starts a second assessment while one is
already running, and it re-validates scope on every fire (not only at
creation), so a target removed from scope stops being re-scanned.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .fsutil import atomic_write


class Scheduler:
    def __init__(self, path, run_params_fn, launch_fn, is_running_fn, poll_seconds: int = 30):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._run_params_fn = run_params_fn   # dict -> validated params, or raises
        self._launch_fn = launch_fn           # validated params -> bool (started?)
        self._is_running_fn = is_running_fn
        self.poll_seconds = poll_seconds
        self._thread = None
        try:
            self.jobs = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.jobs = []

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()

    def _loop(self) -> None:
        while True:
            time.sleep(self.poll_seconds)
            try:
                self.tick()
            except Exception:  # noqa: BLE001 — the loop must survive any one bad tick  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass

    def tick(self) -> None:
        now = datetime.now(timezone.utc)
        with self._lock:
            due = [j for j in self.jobs if j.get("enabled") and j.get("next_run")
                   and datetime.fromisoformat(j["next_run"]) <= now]
        if not due or self._is_running_fn():
            return
        self._fire(due[0])   # one at a time; the run-lock would refuse a second anyway

    def _fire(self, job: dict) -> None:
        try:
            params = self._run_params_fn(dict(job["params"]))
        except Exception as e:  # noqa: BLE001 — e.g. target no longer in scope
            with self._lock:
                job["enabled"] = False
                job["last_result"] = f"disabled: {e}"
                job["last_run"] = datetime.now(timezone.utc).isoformat()
                self._save()
            return
        ok = self._launch_fn(params)
        now = datetime.now(timezone.utc)
        with self._lock:
            job["last_run"] = now.isoformat()
            if ok:
                job["last_result"] = "started"
                hours = float(job.get("interval_hours") or 24)
                job["next_run"] = (now + timedelta(hours=hours)).isoformat()
            else:
                job["last_result"] = "skipped: another run was active; retrying soon"
                job["next_run"] = (now + timedelta(minutes=5)).isoformat()
            self._save()

    def add(self, params: dict, interval_hours: float = 24.0) -> dict:
        with self._lock:
            job = {"id": uuid.uuid4().hex[:12], "params": params,
                   "interval_hours": max(1.0, float(interval_hours)), "enabled": True,
                   "next_run": datetime.now(timezone.utc).isoformat(),
                   "last_run": None, "last_result": None}
            self.jobs.append(job)
            self._save()
        return job

    def remove(self, job_id: str) -> bool:
        with self._lock:
            before = len(self.jobs)
            self.jobs = [j for j in self.jobs if j["id"] != job_id]
            self._save()
        return len(self.jobs) < before

    def set_enabled(self, job_id: str, enabled: bool) -> bool:
        with self._lock:
            found = False
            for j in self.jobs:
                if j["id"] == job_id:
                    j["enabled"] = bool(enabled)
                    found = True
            if found:
                self._save()
        return found

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(j) for j in self.jobs]

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(self.jobs, indent=2, default=str))
