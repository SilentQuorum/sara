"""Task categories — grouping labels for assessments.

Operators tag assessments with categories for filtering and organization.
Operator-only: the model has no tool to manage categories.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .fsutil import atomic_write


class CategoryStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._categories: list[dict] = []
        self._load()

    def _load(self) -> None:
        try:
            self._categories = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self._categories = []

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(self._categories, indent=2))

    def list(self) -> list[dict]:
        with self._lock:
            return list(self._categories)

    def add(self, name: str, description: str = "", color: str = "") -> dict:
        name = (name or "").strip()
        if not name or len(name) > 60:
            raise ValueError("category name must be 1-60 characters")
        with self._lock:
            if any(c["name"] == name for c in self._categories):
                raise ValueError(f"category {name!r} already exists")
            cat = {
                "id": uuid.uuid4().hex[:8],
                "name": name,
                "description": (description or "").strip()[:500],
                "color": (color or "").strip()[:20],
                "created": datetime.now(timezone.utc).isoformat(),
            }
            self._categories.append(cat)
            self._save()
        return cat

    def update(self, cid: str, **fields) -> dict | None:
        with self._lock:
            for c in self._categories:
                if c["id"] == cid:
                    for k in ("name", "description", "color"):
                        if k in fields and fields[k] is not None:
                            c[k] = fields[k]
                    self._save()
                    return c
        return None

    def remove(self, cid: str) -> bool:
        with self._lock:
            before = len(self._categories)
            self._categories = [c for c in self._categories if c["id"] != cid]
            if len(self._categories) < before:
                self._save()
                return True
        return False

    def batch_add(self, names: list[str]) -> list[dict]:
        if len(names) > 100:
            raise ValueError("batch limit is 100 categories")
        added = []
        for n in names:
            try:
                added.append(self.add(n))
            except ValueError:
                pass
        return added
