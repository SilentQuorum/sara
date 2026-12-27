"""Findings follow-up notes — attach operator notes to individual findings.

Operators annotate findings with follow-up actions, verification status,
and analyst notes. Stored in the graph store alongside findings.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("sara.findingnotes")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_notes(
  id TEXT PRIMARY KEY,
  finding_id INTEGER NOT NULL,
  text TEXT NOT NULL,
  author TEXT DEFAULT 'operator',
  created TEXT,
  updated TEXT
);
CREATE INDEX IF NOT EXISTS ix_fnotes_finding ON finding_notes(finding_id);
"""

_MAX_NOTE_LEN = 4000


class FindingNoteStore:
    def __init__(self, db_path):
        self.path = Path(db_path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def add(self, finding_id: int, text: str, author: str = "operator") -> dict:
        if not text or not text.strip():
            raise ValueError("note text required")
        text = text.strip()[:_MAX_NOTE_LEN]
        now = datetime.now(timezone.utc).isoformat()
        nid = uuid.uuid4().hex[:12]
        with self._lock:
            self._db.execute(
                "INSERT INTO finding_notes(id, finding_id, text, author, created, updated)"
                " VALUES(?,?,?,?,?,?)",
                (nid, finding_id, text, author or "operator", now, now))
            self._db.commit()
        return {"id": nid, "finding_id": finding_id, "text": text,
                "author": author, "created": now, "updated": now}

    def update(self, note_id: str, text: str) -> dict | None:
        if not text or not text.strip():
            raise ValueError("note text required")
        text = text.strip()[:_MAX_NOTE_LEN]
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            n = self._db.execute(
                "UPDATE finding_notes SET text=?, updated=? WHERE id=?",
                (text, now, note_id)).rowcount
            self._db.commit()
            if n:
                row = self._db.execute(
                    "SELECT * FROM finding_notes WHERE id=?", (note_id,)).fetchone()
                return dict(row) if row else None
        return None

    def remove(self, note_id: str) -> bool:
        with self._lock:
            n = self._db.execute(
                "DELETE FROM finding_notes WHERE id=?", (note_id,)).rowcount
            self._db.commit()
        return n > 0

    def for_finding(self, finding_id: int) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM finding_notes WHERE finding_id=? ORDER BY created",
                (finding_id,)).fetchall()
        return [dict(r) for r in rows]

    def recent(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM finding_notes ORDER BY created DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(r) for r in rows]
