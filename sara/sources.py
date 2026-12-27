"""Cross-assessment source relations — link assessments for context inheritance.

When a follow-up assessment is started from a prior one, the source relation
lets the new assessment inherit context (findings, facts, assets) from its
parent. Stored in SQLite alongside the main DB.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("sara.sources")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assessment_sources(
  child_id TEXT NOT NULL,
  parent_id TEXT NOT NULL,
  relation TEXT DEFAULT 'followup',
  created TEXT,
  note TEXT DEFAULT '',
  PRIMARY KEY(child_id, parent_id)
);
CREATE INDEX IF NOT EXISTS ix_sources_child ON assessment_sources(child_id);
CREATE INDEX IF NOT EXISTS ix_sources_parent ON assessment_sources(parent_id);
"""


class SourceStore:
    def __init__(self, db_path):
        self.path = Path(db_path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def add(self, child_id: str, parent_id: str, relation: str = "followup",
            note: str = "") -> dict:
        if not child_id or not parent_id:
            raise ValueError("both child_id and parent_id required")
        if relation not in ("followup", "derivative", "retest", "escalation"):
            relation = "followup"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO assessment_sources"
                "(child_id, parent_id, relation, created, note) VALUES(?,?,?,?,?)",
                (child_id, parent_id, relation, now, (note or "")[:1000]))
            self._db.commit()
        return {"child_id": child_id, "parent_id": parent_id,
                "relation": relation, "created": now, "note": note}

    def parents(self, child_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM assessment_sources WHERE child_id=? ORDER BY created",
                (child_id,)).fetchall()
        return [dict(r) for r in rows]

    def children(self, parent_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM assessment_sources WHERE parent_id=? ORDER BY created",
                (parent_id,)).fetchall()
        return [dict(r) for r in rows]

    def remove(self, child_id: str, parent_id: str) -> bool:
        with self._lock:
            n = self._db.execute(
                "DELETE FROM assessment_sources WHERE child_id=? AND parent_id=?",
                (child_id, parent_id)).rowcount
            self._db.commit()
        return n > 0

    def list_all(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM assessment_sources ORDER BY created DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(r) for r in rows]
