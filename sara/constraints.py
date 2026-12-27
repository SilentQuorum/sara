"""Operational constraints — per-assessment allow/deny rules.

Operators define constraints that are injected into the agent's system prompt
to bound its behavior. Each constraint is either an allow (things the agent
may do) or deny (things the agent must not do), with an origin (operator,
goals, or system).

Operator-only: the model has no tool to change constraints.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from .fsutil import atomic_write


class Constraint:
    def __init__(self, kind: str, text: str, origin: str = "operator"):
        if kind not in ("allow", "deny"):
            raise ValueError("kind must be 'allow' or 'deny'")
        if not text or not text.strip():
            raise ValueError("constraint text required")
        self.kind = kind
        self.text = text.strip()
        self.origin = origin if origin in ("operator", "goals", "system") else "operator"
        self.created = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {"kind": self.kind, "text": self.text, "origin": self.origin,
                "created": self.created}

    def to_prompt_line(self) -> str:
        prefix = "ALLOWED" if self.kind == "allow" else "DENIED"
        return f"- {prefix}: {self.text}"


class ConstraintStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._constraints: list[Constraint] = []
        self._load()

    def _load(self) -> None:
        if not self.path:
            return
        try:
            data = json.loads(self.path.read_text())
            for d in data:
                c = Constraint(d["kind"], d["text"], d.get("origin", "operator"))
                c.created = d.get("created", c.created)
                self._constraints.append(c)
        except (OSError, ValueError, KeyError):
            pass

    def _save(self) -> None:
        if not self.path:
            return
        atomic_write(self.path, json.dumps(
            [c.to_dict() for c in self._constraints], indent=2))

    def list(self) -> list[dict]:
        with self._lock:
            allows = [c.to_dict() for c in self._constraints if c.kind == "allow"]
            denies = [c.to_dict() for c in self._constraints if c.kind == "deny"]
            return allows + denies

    def add(self, kind: str, text: str, origin: str = "operator") -> dict:
        c = Constraint(kind, text, origin)
        with self._lock:
            self._constraints.append(c)
            self._save()
        return c.to_dict()

    def remove(self, text: str) -> bool:
        with self._lock:
            before = len(self._constraints)
            self._constraints = [c for c in self._constraints if c.text != text]
            if len(self._constraints) < before:
                self._save()
                return True
        return False

    def clear(self) -> int:
        with self._lock:
            n = len(self._constraints)
            self._constraints = []
            self._save()
        return n

    def to_prompt_block(self) -> str:
        with self._lock:
            if not self._constraints:
                return ""
            lines = ["## Operational Constraints"]
            for c in self._constraints:
                if c.kind == "allow":
                    lines.append(c.to_prompt_line())
            for c in self._constraints:
                if c.kind == "deny":
                    lines.append(c.to_prompt_line())
            return "\n".join(lines)
