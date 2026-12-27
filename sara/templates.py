"""Task templates — reusable assessment presets.

An operator saves a (target-type, objective, provider, model, mode) preset
under a human-readable name and re-launches it in one click. The model has
no tool for this — templates are operator-only, same pattern as scope/policy.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .fsutil import atomic_write

_NAME = re.compile(r".{1,120}")


class TemplateStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.templates: list[dict] = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.templates = []

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(self.templates, indent=2))

    def list(self) -> list[dict]:
        return list(self.templates)

    def get(self, tid: str) -> dict | None:
        for t in self.templates:
            if t.get("id") == tid:
                return t
        return None

    def add(self, name: str, description: str = "", target: str = "",
            objective: str = "", provider: str = "ollama", model: str = "",
            mode: str = "orchestrate", iterations: int = 1,
            constraints: list[str] | None = None) -> dict:
        name = (name or "").strip()
        if not name or not _NAME.fullmatch(name):
            raise ValueError("name must be 1-120 characters")
        t = {
            "id": uuid.uuid4().hex[:12],
            "name": name,
            "description": (description or "").strip(),
            "target": (target or "").strip(),
            "objective": (objective or "").strip(),
            "provider": (provider or "ollama").strip(),
            "model": (model or "").strip(),
            "mode": (mode or "orchestrate").strip(),
            "iterations": max(1, min(iterations, 10)),
            "constraints": list(constraints or []),
            "created": datetime.now(timezone.utc).isoformat(),
            "updated": datetime.now(timezone.utc).isoformat(),
        }
        self.templates.append(t)
        self._save()
        return t

    def update(self, tid: str, **fields) -> dict | None:
        t = self.get(tid)
        if not t:
            return None
        allowed = {"name", "description", "target", "objective", "provider",
                   "model", "mode", "iterations", "constraints"}
        for k, v in fields.items():
            if k in allowed and v is not None:
                t[k] = v
        t["updated"] = datetime.now(timezone.utc).isoformat()
        self._save()
        return t

    def remove(self, tid: str) -> bool:
        before = len(self.templates)
        self.templates = [t for t in self.templates if t.get("id") != tid]
        if len(self.templates) < before:
            self._save()
            return True
        return False

    def to_run_params(self, tid: str, overrides: dict | None = None) -> dict:
        t = self.get(tid)
        if not t:
            raise ValueError(f"template {tid!r} not found")
        params = {
            "target": t.get("target", ""),
            "objective": t.get("objective", ""),
            "provider": t.get("provider", "ollama"),
            "model": t.get("model", ""),
            "mode": t.get("mode", "orchestrate"),
            "iterations": t.get("iterations", 1),
        }
        if overrides:
            for k in ("target", "objective", "provider", "model", "mode", "iterations"):
                if k in overrides and overrides[k]:
                    params[k] = overrides[k]
        return params
