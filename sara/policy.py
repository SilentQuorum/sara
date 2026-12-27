"""Operator policy: which tools need approval or are blocked, and rules of
engagement passed to the model. Only the operator writes it; the model has no
tool that touches it.

Tool modes and intercept rules are enforced in code. The free-text "rules of
engagement" are guidance to the model and are NOT enforced: use scope, tool
modes and intercept rules for anything that must hold.

Intercept rules add pattern matching on top of the flat per-tool mode: each
rule is (tool pattern, target pattern, action, priority). Evaluated highest
priority first; the first matching rule wins. This lets an operator say
"ask before nuclei on anything under staging.*" without forcing nuclei to
always ask everywhere — the plain per-tool mode is still there as the
fallback when no rule matches.
"""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from pathlib import Path

from .fsutil import atomic_write

MODES = ("allow", "ask", "deny")


class Policy:
    def __init__(self, path=None, timeout: int = 180):
        self.path = Path(path) if path else None
        self.timeout = timeout
        self._lock = threading.Lock()
        self.tools: dict[str, str] = {}
        self.rules: list[str] = []
        self.intercepts: list[dict] = []
        if self.path and self.path.exists():
            # an unreadable policy must stop startup, not silently allow everything
            data = json.loads(self.path.read_text())
            self.tools = {k: v for k, v in data.get("tools", {}).items() if v in MODES}
            self.rules = [str(r) for r in data.get("rules", [])]
            self.intercepts = list(data.get("intercepts", []))
            for r in self.intercepts:
                if not self._valid_rule(r):
                    raise ValueError(f"invalid intercept rule in {self.path}: {r!r}")
            self.intercepts.sort(key=lambda r: -r["priority"])

    @staticmethod
    def _valid_rule(r: dict) -> bool:
        if not (isinstance(r, dict) and r.get("id") and r.get("action") in MODES
                and isinstance(r.get("priority"), int)):
            return False
        try:
            for key in ("tool_pattern", "target_pattern"):
                Policy._compile(r.get(key, "*"))
        except ValueError:
            return False
        return True

    @staticmethod
    def _compile(pattern: str) -> None:
        """A rule that cannot match would silently allow what it was meant to stop."""
        if pattern and pattern != "*":
            try:
                re.compile(pattern)
            except re.error as e:
                raise ValueError(f"invalid pattern {pattern!r}: {e} "
                                 f"(use a regular expression, or * alone for anything)")

    def mode(self, tool: str) -> str:
        with self._lock:
            return self.tools.get(tool, "allow")

    @staticmethod
    def _matches(pattern: str, value: str) -> bool:
        if not pattern or pattern == "*":
            return True
        return re.search(pattern, value, re.IGNORECASE) is not None

    def evaluate(self, tool: str, target: str) -> tuple[str, str, str | None]:
        """(action, reason, matched_rule_id). Highest-priority matching
        intercept rule wins; falls back to the plain per-tool mode, then
        "allow", when nothing matches — so existing deployments with no
        rules configured behave exactly as before."""
        with self._lock:
            for r in self.intercepts:
                if not r.get("enabled", True):
                    continue
                if self._matches(r.get("tool_pattern", "*"), tool) and \
                   self._matches(r.get("target_pattern", "*"), target):
                    return r["action"], r.get("reason", ""), r["id"]
            mode = self.tools.get(tool, "allow")
            return mode, "", None

    def add_intercept(self, tool_pattern: str, target_pattern: str, action: str,
                      reason: str = "", priority: int = 0) -> dict:
        if action not in MODES:
            raise ValueError(f"action must be one of {', '.join(MODES)}")
        tool_pattern = (tool_pattern or "*").strip()[:200]
        target_pattern = (target_pattern or "*").strip()[:200]
        self._compile(tool_pattern)
        self._compile(target_pattern)
        rule = {
            "id": uuid.uuid4().hex[:12],
            "tool_pattern": tool_pattern,
            "target_pattern": target_pattern,
            "action": action,
            "reason": reason.strip()[:300],
            "priority": int(priority),
            "enabled": True,
            "created": time.time(),
        }
        with self._lock:
            self.intercepts.append(rule)
            self.intercepts.sort(key=lambda r: -r["priority"])
            self._save()
        return rule

    def remove_intercept(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self.intercepts)
            self.intercepts = [r for r in self.intercepts if r["id"] != rule_id]
            if len(self.intercepts) != before:
                self._save()
                return True
        return False

    def set_intercept_enabled(self, rule_id: str, enabled: bool) -> bool:
        with self._lock:
            for r in self.intercepts:
                if r["id"] == rule_id:
                    r["enabled"] = bool(enabled)
                    self._save()
                    return True
        return False

    def list_intercepts(self) -> list[dict]:
        with self._lock:
            return list(self.intercepts)

    def set_tool(self, tool: str, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {', '.join(MODES)}")
        with self._lock:
            if mode == "allow":
                self.tools.pop(tool, None)
            else:
                self.tools[tool] = mode
            self._save()

    def set_rules(self, rules: list[str]) -> None:
        with self._lock:
            self.rules = [r.strip()[:500] for r in rules if r.strip()][:30]
            self._save()

    def prompt_block(self) -> str:
        with self._lock:
            if not self.rules:
                return ""
            return ("\n\nRULES OF ENGAGEMENT (set by the operator; follow them):\n"
                    + "\n".join(f"- {r}" for r in self.rules))

    def as_dict(self) -> dict:
        with self._lock:
            return {"tools": dict(self.tools), "rules": list(self.rules),
                    "intercepts": list(self.intercepts), "modes": list(MODES)}

    def _save(self) -> None:
        if self.path:
            atomic_write(self.path, json.dumps(
                {"tools": self.tools, "rules": self.rules, "intercepts": self.intercepts}, indent=2))
