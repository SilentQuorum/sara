"""Searchable knowledge base — the agent's growing, persistent memory.

Every discovered fact, derived finding, and research note is added here and
can be searched back by the agent (the `recall` tool) and by the dashboard.
Backed by SQLite with an FTS5 index so search stays fast as the KB grows
across runs — this is meant to accumulate indefinitely, unlike a run's own
evidence log. A one-time import picks up any existing memory/kb.json from
before this was SQLite-backed.

Falls back to plain-table LIKE scoring if this Python's sqlite3 wasn't built
with FTS5 (rare, but not worth a hard dependency on).
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

_WORD = re.compile(r"[a-z0-9.]+")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS kb(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT, text TEXT NOT NULL, kind TEXT, target TEXT, source TEXT,
  assessment_id TEXT, norm TEXT UNIQUE
);
"""


def _norm(text: str) -> str:
    return (text or "").strip().lower()


class KnowledgeBase:
    def __init__(self, path):
        # kb.json's old sibling path, now a SQLite file at the same stem.
        self.path = Path(path).with_suffix(".db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()   # parallel orchestrator workers add facts
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._fts = self._init_fts()
        self._db.commit()
        self._import_legacy_json(Path(path))

    def _init_fts(self) -> bool:
        try:
            self._db.executescript("""
                CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts
                  USING fts5(text, content='kb', content_rowid='id');
                CREATE TRIGGER IF NOT EXISTS kb_ai AFTER INSERT ON kb BEGIN
                  INSERT INTO kb_fts(rowid, text) VALUES (new.id, new.text);
                END;
                CREATE TRIGGER IF NOT EXISTS kb_ad AFTER DELETE ON kb BEGIN
                  INSERT INTO kb_fts(kb_fts, rowid, text) VALUES('delete', old.id, old.text);
                END;
            """)
            return True
        except sqlite3.OperationalError:    # sqlite3 built without FTS5
            return False

    def _import_legacy_json(self, json_path: Path) -> None:
        if not json_path.exists():
            return
        with self._lock:
            if self._db.execute("SELECT 1 FROM kb LIMIT 1").fetchone():
                return   # already has data (either migrated before, or seeded directly)
            try:
                legacy = json.loads(json_path.read_text())
            except (OSError, ValueError):
                return
            for e in legacy:
                self._add_locked(e.get("text", ""), e.get("kind", "fact"),
                                 e.get("target", ""), e.get("source", ""),
                                 e.get("assessment_id", ""))
            json_path.rename(json_path.with_suffix(".json.migrated"))

    def add(self, text: str, kind: str = "fact", target: str = "", source: str = "",
           assessment_id: str = "") -> bool:
        with self._lock:
            return self._add_locked(text, kind, target, source, assessment_id)

    def _add_locked(self, text: str, kind: str, target: str, source: str,
                    assessment_id: str = "") -> bool:
        text = (text or "").strip()
        norm = _norm(text)
        if not norm:
            return False
        try:
            self._db.execute(
                "INSERT INTO kb(ts, text, kind, target, source, assessment_id, norm) "
                "VALUES(?,?,?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), text, kind, target, source,
                 assessment_id, norm))
            self._db.commit()
            return True
        except sqlite3.IntegrityError:
            return False   # duplicate text — already known

    def add_many(self, texts, **meta) -> int:
        return sum(1 for t in texts if self.add(t, **meta))

    def search(self, query: str, k: int = 8, assessment_id: str | None = None) -> list[dict]:
        """Full-text search, newest-highest-ranked first. `assessment_id`
        restricts to facts from one run (used to keep a report from citing
        unrelated prior assessments) — omit it for the agent's general recall."""
        query = (query or "").strip()
        if not query:
            return []
        scoped = assessment_id is not None
        with self._lock:
            if self._fts:
                match = " OR ".join(f'"{w}"' for w in _WORD.findall(query.lower())) or query
                try:
                    if scoped:
                        rows = self._db.execute(
                            "SELECT kb.* FROM kb_fts JOIN kb ON kb.id = kb_fts.rowid "
                            "WHERE kb_fts MATCH ? AND assessment_id=? ORDER BY bm25(kb_fts) LIMIT ?",
                            (match, assessment_id, k)).fetchall()
                    else:
                        rows = self._db.execute(
                            "SELECT kb.* FROM kb_fts JOIN kb ON kb.id = kb_fts.rowid "
                            "WHERE kb_fts MATCH ? ORDER BY bm25(kb_fts) LIMIT ?",
                            (match, k)).fetchall()
                    return [dict(r) for r in rows]
                except sqlite3.OperationalError:
                    pass   # malformed MATCH syntax from unusual input — fall through
            if scoped:
                rows = self._db.execute("SELECT * FROM kb WHERE assessment_id=?", (assessment_id,)).fetchall()
            else:
                rows = self._db.execute("SELECT * FROM kb").fetchall()
        qt = set(_WORD.findall(query.lower()))
        scored = []
        for r in rows:
            et = set(_WORD.findall((r["text"] or "").lower()))
            score = len(qt & et) + (2 if query.lower() in (r["text"] or "").lower() else 0)
            if score:
                scored.append((score, dict(r)))
        scored.sort(key=lambda x: (-x[0], -x[1]["id"]))
        return [e for _, e in scored[:k]]

    @property
    def entries(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM kb ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def save(self) -> None:
        pass   # every add() commits immediately; kept for interface compatibility


SCHEMA = {
    "type": "function",
    "function": {
        "name": "recall",
        "description": (
            "Search the agent's own knowledge base of everything learned so far "
            "(this run and previous ones) for a keyword or phrase. Use it before "
            "re-enumerating something you may already know."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Keyword or phrase to recall."},
            },
            "required": ["query"],
        },
    },
}
