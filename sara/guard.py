"""Guard audit log — structured audit trail of every tool-call decision.

Every tool invocation passes through the guard, which logs the decision
(allow/block), the reason, the tool name, and the target. This creates an
immutable audit trail for compliance and post-incident review.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("sara.guard")


class AuditEntry:
    __slots__ = ("ts", "tool", "target", "action", "reason", "assessment_id")

    def __init__(self, tool: str, target: str, action: str, reason: str,
                 assessment_id: str = ""):
        self.ts = datetime.now(timezone.utc).isoformat()
        self.tool = tool
        self.target = target
        self.action = action
        self.reason = reason
        self.assessment_id = assessment_id

    def to_dict(self) -> dict:
        return {
            "ts": self.ts, "tool": self.tool, "target": self.target,
            "action": self.action, "reason": self.reason,
            "assessment_id": self.assessment_id,
        }


class GuardAuditLog:
    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir) if data_dir else None
        if self.data_dir:
            self.data_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._entries: list[AuditEntry] = []
        self._file = (self.data_dir / "guard_audit.jsonl") if self.data_dir else None
        self._load()

    def _load(self, limit: int = 1000) -> None:
        if not self._file:
            return
        try:
            lines = self._file.read_text().splitlines()[-limit:]
        except OSError:
            return
        for line in lines:
            try:
                d = json.loads(line)
                entry = AuditEntry(d["tool"], d["target"], d["action"], d["reason"],
                                   d.get("assessment_id", ""))
                entry.ts = d["ts"]
                self._entries.append(entry)
            except (ValueError, KeyError, TypeError):
                continue

    def log_decision(self, tool: str, target: str, action: str,
                     reason: str = "", assessment_id: str = "") -> dict:
        if action not in ("allow", "block", "ask", "deny"):
            action = "allow"
        entry = AuditEntry(tool, target, action, reason, assessment_id)
        with self._lock:
            self._entries.append(entry)
            if self._file:
                try:
                    with self._file.open("a") as f:
                        f.write(json.dumps(entry.to_dict(), default=str) + "\n")
                except OSError:
                    pass
        return entry.to_dict()

    def list(self, assessment_id: str = "", action: str = "",
             limit: int = 100) -> list[dict]:
        with self._lock:
            entries = list(self._entries)
        if assessment_id:
            entries = [e for e in entries if e.assessment_id == assessment_id]
        if action:
            entries = [e for e in entries if e.action == action]
        return [e.to_dict() for e in entries[-limit:]]

    def stats(self) -> dict:
        with self._lock:
            total = len(self._entries)
            by_action = {}
            for e in self._entries:
                by_action[e.action] = by_action.get(e.action, 0) + 1
        return {"total": total, "by_action": by_action}

    def blocked(self, limit: int = 50) -> list[dict]:
        return self.list(action="block", limit=limit)
