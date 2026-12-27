"""Persistent learning store — the agent's discoveries and mistakes.

Keyed by target, it accumulates across iterations AND across runs, so the
agent can read back what it already learned and which approaches failed, and
avoid repeating them. Written to disk as JSON.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .fsutil import atomic_write


def _merge_unique(existing: list[str], new: list[str]) -> int:
    seen = {e.strip().lower() for e in existing}
    added = 0
    for item in new:
        item = (item or "").strip()
        if item and item.lower() not in seen:
            existing.append(item)
            seen.add(item.lower())
            added += 1
    return added


class LearningStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.data = json.loads(self.path.read_text())
        except Exception:
            self.data = {}

    def _bucket(self, target: str) -> dict:
        return self.data.setdefault(target, {"facts": [], "mistakes": [], "iterations": []})

    def add_iteration(self, target: str, n: int, facts: list[str],
                      mistakes: list[str], observations: list[dict]) -> int:
        b = self._bucket(target)
        new_facts = _merge_unique(b["facts"], facts)
        _merge_unique(b["mistakes"], mistakes)
        b["iterations"].append({
            "n": n,
            "ts": datetime.now(timezone.utc).isoformat(),
            "facts": facts,
            "mistakes": mistakes,
            "tools_used": sorted({o.get("tool") for o in observations}),
        })
        self.save()
        return new_facts

    def known_facts(self, target: str) -> list[str]:
        return self._bucket(target)["facts"]

    def known_mistakes(self, target: str) -> list[str]:
        return self._bucket(target)["mistakes"]

    def render(self, target: str) -> str:
        b = self.data.get(target)
        if not b or (not b["facts"] and not b["mistakes"]):
            return ""
        lines = []
        if b["facts"]:
            lines.append("Discovered so far:")
            lines += [f"  - {f}" for f in b["facts"]]
        if b["mistakes"]:
            lines.append("Mistakes / dead-ends to avoid repeating:")
            lines += [f"  - {m}" for m in b["mistakes"]]
        return "\n".join(lines)

    def save(self) -> None:
        atomic_write(self.path, json.dumps(self.data, indent=2, default=str))
