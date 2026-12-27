"""Graph lineage edges — formal audit trail of how findings relate.

Tracks derived_from, yields, proves, spawns edges in the exploration graph,
providing full provenance from objective → tool call → observation → finding.

Stored in SQLite alongside the graph store.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from typing import Optional

_log = logging.getLogger("sara.lineage")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS lineage_edges (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    edge_type   TEXT NOT NULL,       -- derived_from, yields, proves, spawns
    source_type TEXT NOT NULL,       -- intent, fact, finding, goal, tool_call
    source_id   TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    metadata    TEXT DEFAULT '',
    created     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lineage_assessment ON lineage_edges(assessment_id);
CREATE INDEX IF NOT EXISTS idx_lineage_source ON lineage_edges(source_type, source_id);
CREATE INDEX IF NOT EXISTS idx_lineage_target ON lineage_edges(target_type, target_id);
"""


class LineageStore:
    """Manages exploration graph lineage edges in SQLite."""

    def __init__(self, db: sqlite3.Connection, lock: threading.Lock):
        self._db = db
        self._lock = lock
        with self._lock:
            self._db.executescript(_SCHEMA)

    def add_edge(self, assessment_id: str, edge_type: str,
                 source_type: str, source_id: str,
                 target_type: str, target_id: str,
                 metadata: str = "") -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO lineage_edges"
                "(assessment_id, edge_type, source_type, source_id, "
                "target_type, target_id, metadata, created)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (assessment_id, edge_type, source_type, source_id,
                 target_type, target_id, metadata, time.time()))
            self._db.commit()
            return cur.lastrowid  # type: ignore[return-value]

    def derived_from(self, assessment_id: str, child_type: str,
                     child_id: str, parent_type: str, parent_id: str,
                     meta: str = "") -> int:
        return self.add_edge(assessment_id, "derived_from",
                             child_type, child_id, parent_type, parent_id, meta)

    def yields(self, assessment_id: str, source_type: str, source_id: str,
               result_type: str, result_id: str, meta: str = "") -> int:
        return self.add_edge(assessment_id, "yields",
                             source_type, source_id, result_type, result_id, meta)

    def proves(self, assessment_id: str, evidence_type: str,
               evidence_id: str, goal_id: str, meta: str = "") -> int:
        return self.add_edge(assessment_id, "proves",
                             evidence_type, evidence_id, "goal", goal_id, meta)

    def spawns(self, assessment_id: str, parent_type: str,
               parent_id: str, child_type: str, child_id: str,
               meta: str = "") -> int:
        return self.add_edge(assessment_id, "spawns",
                             parent_type, parent_id, child_type, child_id, meta)

    # -- queries -----------------------------------------------------------

    def edges(self, assessment_id: str,
              edge_type: Optional[str] = None) -> list[dict]:
        with self._lock:
            if edge_type:
                rows = self._db.execute(
                    "SELECT id, edge_type, source_type, source_id, "
                    "target_type, target_id, metadata, created "
                    "FROM lineage_edges "
                    "WHERE assessment_id=? AND edge_type=? ORDER BY created",
                    (assessment_id, edge_type)).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT id, edge_type, source_type, source_id, "
                    "target_type, target_id, metadata, created "
                    "FROM lineage_edges "
                    "WHERE assessment_id=? ORDER BY created",
                    (assessment_id,)).fetchall()
        return [
            {
                "id": r[0], "edge_type": r[1],
                "source_type": r[2], "source_id": r[3],
                "target_type": r[4], "target_id": r[5],
                "metadata": r[6], "created": r[7],
            }
            for r in rows
        ]

    def ancestors(self, assessment_id: str, node_type: str,
                  node_id: str, max_depth: int = 10) -> list[dict]:
        """Walk the lineage graph upward from a node."""
        visited: set[tuple[str, str]] = set()
        result: list[dict] = []
        frontier = [(node_type, node_id, 0)]
        while frontier:
            ntype, nid, depth = frontier.pop(0)
            if (ntype, nid) in visited or depth >= max_depth:
                continue
            visited.add((ntype, nid))
            with self._lock:
                rows = self._db.execute(
                    "SELECT edge_type, target_type, target_id, metadata "
                    "FROM lineage_edges "
                    "WHERE assessment_id=? AND source_type=? AND source_id=?",
                    (assessment_id, ntype, nid)).fetchall()
            for r in rows:
                result.append({
                    "edge_type": r[0], "from_type": ntype, "from_id": nid,
                    "to_type": r[1], "to_id": r[2], "metadata": r[3],
                    "depth": depth + 1,
                })
                frontier.append((r[1], r[2], depth + 1))
        return result

    def descendants(self, assessment_id: str, node_type: str,
                    node_id: str, max_depth: int = 10) -> list[dict]:
        """Walk the lineage graph downward from a node."""
        visited: set[tuple[str, str]] = set()
        result: list[dict] = []
        frontier = [(node_type, node_id, 0)]
        while frontier:
            ntype, nid, depth = frontier.pop(0)
            if (ntype, nid) in visited or depth >= max_depth:
                continue
            visited.add((ntype, nid))
            with self._lock:
                rows = self._db.execute(
                    "SELECT edge_type, source_type, source_id, metadata "
                    "FROM lineage_edges "
                    "WHERE assessment_id=? AND target_type=? AND target_id=?",
                    (assessment_id, ntype, nid)).fetchall()
            for r in rows:
                result.append({
                    "edge_type": r[0], "from_type": r[1], "from_id": r[2],
                    "to_type": ntype, "to_id": nid, "metadata": r[3],
                    "depth": depth + 1,
                })
                frontier.append((r[1], r[2], depth + 1))
        return result

    def edge_count(self, assessment_id: str) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT edge_type, COUNT(*) FROM lineage_edges "
                "WHERE assessment_id=? GROUP BY edge_type",
                (assessment_id,)).fetchall()
        return {r[0]: r[1] for r in rows}
