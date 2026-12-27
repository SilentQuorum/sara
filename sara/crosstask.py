"""Cross-task orchestration: spawn assessments from assessments, read other
assessment graphs/findings, add hints cross-task.

Extends the sources module with active orchestration capabilities. The
orchestrator can inspect findings from related assessments and use them
to inform planning.

Operator-only: the agent has no tool to spawn or manage assessments.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from .fsutil import atomic_write

_log = logging.getLogger("sara.crosstask")


class CrossTaskOrchestrator:
    """Manages cross-assessment relationships and data sharing."""

    def __init__(self, path: str | Path):
        self._path = Path(path)
        self._path.mkdir(parents=True, exist_ok=True)
        self._manifest = self._path / "cross_task.json"
        self._data: dict = self._load()

    def _load(self) -> dict:
        try:
            return json.loads(self._manifest.read_text())
        except Exception:
            return {"spawned": [], "inheritance": {}, "hints_sent": []}

    def _save(self) -> None:
        atomic_write(self._manifest, json.dumps(self._data, indent=2, default=str))

    # -- spawn management --------------------------------------------------

    def record_spawn(self, parent_id: str, child_id: str,
                     reason: str, goal: str = "") -> dict:
        """Record that one assessment spawned another."""
        entry = {
            "parent_id": parent_id,
            "child_id": child_id,
            "reason": reason,
            "goal": goal,
            "ts": time.time(),
        }
        self._data["spawned"].append(entry)
        self._save()
        _log.info("spawn recorded: %s -> %s (%s)", parent_id, child_id, reason)
        return entry

    def children(self, parent_id: str) -> list[dict]:
        return [s for s in self._data["spawned"] if s["parent_id"] == parent_id]

    def parent(self, child_id: str) -> str | None:
        for s in self._data["spawned"]:
            if s["child_id"] == child_id:
                return s["parent_id"]
        return None

    # -- cross-task data access --------------------------------------------

    def setup_inheritance(self, child_id: str, parent_id: str,
                          inherit_findings: bool = True,
                          inherit_facts: bool = True) -> None:
        """Configure what a child assessment inherits from its parent."""
        self._data["inheritance"][child_id] = {
            "parent_id": parent_id,
            "inherit_findings": inherit_findings,
            "inherit_facts": inherit_facts,
            "ts": time.time(),
        }
        self._save()

    def get_inheritance(self, child_id: str) -> dict | None:
        return self._data["inheritance"].get(child_id)

    def inherited_findings(self, child_id: str,
                           graph_store) -> list[dict]:
        """Get findings from a parent assessment that this child can see."""
        inh = self.get_inheritance(child_id)
        if not inh or not inh.get("inherit_findings"):
            return []
        parent = inh["parent_id"]
        try:
            findings = graph_store.findings(parent)
            for f in findings:
                f["inherited"] = True
                f["source_assessment_id"] = parent
            return findings
        except Exception:
            return []

    # -- cross-task hints --------------------------------------------------

    def send_hint(self, from_id: str, to_id: str, hint: str,
                  escalation_engine=None) -> bool:
        """Send a strategic hint from one assessment to another."""
        entry = {
            "from_id": from_id,
            "to_id": to_id,
            "hint": hint,
            "ts": time.time(),
        }
        self._data["hints_sent"].append(entry)
        self._save()
        if escalation_engine:
            escalation_engine.add_hint(hint, to_id, priority=3)
        _log.info("hint %s -> %s: %s", from_id, to_id, hint[:60])
        return True

    def hints_for(self, assessment_id: str) -> list[dict]:
        return [h for h in self._data["hints_sent"] if h["to_id"] == assessment_id]

    # -- listing -----------------------------------------------------------

    def list_all(self) -> dict:
        return {
            "spawned": self._data["spawned"],
            "inheritance": self._data["inheritance"],
            "hints_sent": self._data["hints_sent"],
        }

    def remove_assessment(self, assessment_id: str) -> None:
        self._data["spawned"] = [
            s for s in self._data["spawned"]
            if s["parent_id"] != assessment_id and s["child_id"] != assessment_id]
        self._data["inheritance"].pop(assessment_id, None)
        self._data["hints_sent"] = [
            h for h in self._data["hints_sent"]
            if h["from_id"] != assessment_id and h["to_id"] != assessment_id]
        self._save()
