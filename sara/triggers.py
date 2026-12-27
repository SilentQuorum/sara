"""Agent triggers — event-driven automation.

An operator configures triggers that fire follow-up actions when specific
events occur: a finding is discovered, a goal is met, a tool call happens,
the assessment times out, or on a time interval. Each trigger creates a
follow-up assessment or injects operator steering into the running session.

Operator-only: the model has no tool to create/modify triggers.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .fsutil import atomic_write

log = logging.getLogger("sara.triggers")

TRIGGER_EVENTS = ("on_finding", "on_goal_met", "on_tool_call", "on_timeout", "interval")


class Trigger:
    def __init__(self, data: dict):
        self.id: str = data.get("id", uuid.uuid4().hex[:12])
        self.name: str = data.get("name", "")
        self.enabled: bool = data.get("enabled", True)
        self.event: str = data.get("event", "on_finding")
        self.tool_filter: list[str] = data.get("tool_filter", [])
        self.severity_filter: str = data.get("severity_filter", "")
        self.interval_seconds: int = data.get("interval_seconds", 3600)
        self.action: str = data.get("action", "steer")
        self.action_text: str = data.get("action_text", "")
        self.created: str = data.get("created", datetime.now(timezone.utc).isoformat())
        self.last_fire: str | None = data.get("last_fire")
        self.fire_count: int = data.get("fire_count", 0)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "enabled": self.enabled,
            "event": self.event, "tool_filter": self.tool_filter,
            "severity_filter": self.severity_filter,
            "interval_seconds": self.interval_seconds,
            "action": self.action, "action_text": self.action_text,
            "created": self.created, "last_fire": self.last_fire,
            "fire_count": self.fire_count,
        }

    def matches_finding(self, finding: dict) -> bool:
        if self.event != "on_finding" or not self.enabled:
            return False
        if self.severity_filter:
            sev = (finding.get("severity") or "info").lower()
            if sev not in self.severity_filter.lower().split(","):
                return False
        return True

    def matches_tool_call(self, tool_name: str) -> bool:
        if self.event != "on_tool_call" or not self.enabled:
            return False
        if self.tool_filter and tool_name not in self.tool_filter:
            return False
        return True

    def matches_goal_met(self) -> bool:
        return self.event == "on_goal_met" and self.enabled

    def matches_timeout(self) -> bool:
        return self.event == "on_timeout" and self.enabled

    def is_interval_due(self) -> bool:
        if self.event != "interval" or not self.enabled:
            return False
        if not self.last_fire:
            return True
        try:
            last = datetime.fromisoformat(self.last_fire)
            return (datetime.now(timezone.utc) - last).total_seconds() >= self.interval_seconds
        except (ValueError, TypeError):
            return True

    def mark_fired(self) -> None:
        self.last_fire = datetime.now(timezone.utc).isoformat()
        self.fire_count += 1


class TriggerStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._triggers: list[Trigger] = []
        self._load()
        self._fire_log: list[dict] = []

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text())
            self._triggers = [Trigger(d) for d in data]
        except (OSError, ValueError):
            self._triggers = []

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(
            [t.to_dict() for t in self._triggers], indent=2))

    def list(self) -> list[dict]:
        with self._lock:
            return [t.to_dict() for t in self._triggers]

    def get(self, tid: str) -> dict | None:
        with self._lock:
            for t in self._triggers:
                if t.id == tid:
                    return t.to_dict()
        return None

    def add(self, name: str, event: str, action: str = "steer",
            action_text: str = "", tool_filter: list[str] | None = None,
            severity_filter: str = "", interval_seconds: int = 3600) -> dict:
        name = (name or "").strip()
        if not name:
            raise ValueError("trigger name required")
        if event not in TRIGGER_EVENTS:
            raise ValueError(f"event must be one of {TRIGGER_EVENTS}")
        if action not in ("steer", "followup"):
            raise ValueError("action must be 'steer' or 'followup'")
        t = Trigger({
            "name": name, "event": event, "action": action,
            "action_text": action_text,
            "tool_filter": list(tool_filter or []),
            "severity_filter": severity_filter,
            "interval_seconds": max(60, interval_seconds),
        })
        with self._lock:
            self._triggers.append(t)
            self._save()
        return t.to_dict()

    def update(self, tid: str, **fields) -> dict | None:
        with self._lock:
            for t in self._triggers:
                if t.id == tid:
                    for k, v in fields.items():
                        if hasattr(t, k) and k not in ("id", "created"):
                            setattr(t, k, v)
                    self._save()
                    return t.to_dict()
        return None

    def remove(self, tid: str) -> bool:
        with self._lock:
            before = len(self._triggers)
            self._triggers = [t for t in self._triggers if t.id != tid]
            if len(self._triggers) < before:
                self._save()
                return True
        return False

    def set_enabled(self, tid: str, enabled: bool) -> bool:
        with self._lock:
            for t in self._triggers:
                if t.id == tid:
                    t.enabled = enabled
                    self._save()
                    return True
        return False

    def _fire(self, match, skip=()) -> list[dict]:
        fired = []
        with self._lock:
            for t in self._triggers:
                if t.id not in skip and match(t):
                    t.mark_fired()
                    fired.append(t.to_dict())
            if fired:
                self._save()
                self._fire_log.extend(fired)
        return fired

    def check_finding(self, finding: dict, skip=()) -> list[dict]:
        return self._fire(lambda t: t.matches_finding(finding), skip)

    def check_tool_call(self, tool_name: str, skip=()) -> list[dict]:
        return self._fire(lambda t: t.matches_tool_call(tool_name), skip)

    def check_goal_met(self, skip=()) -> list[dict]:
        return self._fire(Trigger.matches_goal_met, skip)

    def check_timeout(self, skip=()) -> list[dict]:
        return self._fire(Trigger.matches_timeout, skip)

    def check_intervals(self, since: float | None = None, skip=()) -> list[dict]:
        """Interval triggers that are due. With `since`, the first firing waits a
        full interval from then rather than happening at once."""
        def due(t):
            if not t.is_interval_due():
                return False
            return since is None or time.time() - since >= t.interval_seconds
        return self._fire(due, skip)

    def fire_log(self) -> list[dict]:
        return list(self._fire_log[-100:])
