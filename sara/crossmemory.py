"""Cross-engagement tradecraft memory — learn from past assessments.

Workers can recall what worked on a target or vuln class in previous
engagements and record new tradecraft for future runs. This builds on
the existing LearningStore but adds cross-assessment and cross-target
querying.

Operator-only: the agent can read/write memories via tool calls during
execution, but the memory store configuration is operator-managed.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from .fsutil import atomic_write

_log = logging.getLogger("sara.crossmemory")


class TradecraftMemory:
    """Cross-engagement memory store for tradecraft and patterns."""

    def __init__(self, path: str | Path):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._data: dict = self._load()

    def _load(self) -> dict:
        try:
            return json.loads(self._path.read_text())
        except Exception:
            return {"entries": [], "index": {}}

    def _save(self) -> None:
        atomic_write(self._path, json.dumps(self._data, indent=2, default=str))

    def record(self, assessment_id: str, target: str,
               category: str, content: str,
               vuln_class: str = "", tool: str = "",
               tags: list[str] | None = None) -> dict:
        """Record a tradecraft memory from a worker."""
        entry = {
            "id": len(self._data["entries"]) + 1,
            "assessment_id": assessment_id,
            "target": target,
            "category": category,  # "approach", "failure", "pattern", "bypass"
            "content": content[:2000],
            "vuln_class": vuln_class,
            "tool": tool,
            "tags": tags or [],
            "ts": time.time(),
        }
        self._data["entries"].append(entry)
        # Index by target and vuln_class for fast lookup
        self._data["index"].setdefault(target, []).append(entry["id"])
        if vuln_class:
            self._data["index"].setdefault(f"vc:{vuln_class}", []).append(entry["id"])
        self._save()
        _log.info("tradecraft recorded: %s/%s/%s", assessment_id, target, category)
        return entry

    def recall_target(self, target: str, limit: int = 20) -> list[dict]:
        """Recall all tradecraft for a specific target."""
        ids = self._data["index"].get(target, [])
        entries = [e for e in self._data["entries"] if e["id"] in ids]
        return entries[-limit:]

    def recall_vuln_class(self, vuln_class: str, limit: int = 20) -> list[dict]:
        """Recall tradecraft for a vuln class across all targets."""
        ids = self._data["index"].get(f"vc:{vuln_class}", [])
        entries = [e for e in self._data["entries"] if e["id"] in ids]
        return entries[-limit:]

    def recall_tool(self, tool: str, limit: int = 20) -> list[dict]:
        """Recall tradecraft related to a specific tool."""
        return [e for e in self._data["entries"] if e.get("tool") == tool][-limit:]

    def search(self, query: str, limit: int = 20) -> list[dict]:
        """Full-text search across memory content."""
        q = query.lower()
        matches = [e for e in self._data["entries"]
                   if q in e.get("content", "").lower()
                   or q in e.get("target", "").lower()
                   or q in e.get("vuln_class", "").lower()
                   or q in " ".join(e.get("tags", [])).lower()]
        return matches[-limit:]

    def render_for_worker(self, target: str, vuln_classes: list[str] | None = None) -> str:
        """Render relevant memories as context for a worker."""
        lines = []
        target_mems = self.recall_target(target, 10)
        if target_mems:
            lines.append(f"\n## Prior knowledge about {target}:")
            for m in target_mems:
                lines.append(f"  [{m['category']}] {m['content'][:200]}")
        if vuln_classes:
            for vc in vuln_classes[:3]:
                vc_mems = self.recall_vuln_class(vc, 5)
                if vc_mems:
                    lines.append(f"\n## Tradecraft for {vc}:")
                    for m in vc_mems:
                        lines.append(f"  [{m['category']}] {m['content'][:200]}")
        return "\n".join(lines) if lines else ""

    def stats(self) -> dict:
        entries = self._data["entries"]
        categories: dict[str, int] = {}
        for e in entries:
            c = e.get("category", "other")
            categories[c] = categories.get(c, 0) + 1
        return {
            "total_entries": len(entries),
            "unique_targets": len({e["target"] for e in entries}),
            "unique_assessments": len({e["assessment_id"] for e in entries}),
            "categories": categories,
        }

    def prune(self, max_age_days: int = 90) -> int:
        cutoff = time.time() - (max_age_days * 86400)
        before = len(self._data["entries"])
        self._data["entries"] = [e for e in self._data["entries"] if e.get("ts", 0) > cutoff]
        # Rebuild index
        self._data["index"] = {}
        for e in self._data["entries"]:
            self._data["index"].setdefault(e["target"], []).append(e["id"])
            if e.get("vuln_class"):
                self._data["index"].setdefault(f"vc:{e['vuln_class']}", []).append(e["id"])
        self._save()
        removed = before - len(self._data["entries"])
        return removed
