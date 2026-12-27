"""Traffic capture — record and search HTTP exchanges from tool probes.

Stores request/response metadata in SQLite with optional body storage.
Bodies <= 256KB inline; larger bodies spill to content-addressed blob store.
Provides full-text search across captured traffic.

This is a recording layer, NOT a MITM proxy. It captures traffic that
the platform's own tools produce during probing, allowing the agent to
search and re-examine raw HTTP exchanges.

Operator-only configuration.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
from pathlib import Path

_log = logging.getLogger("sara.trafficcapture")

INLINE_LIMIT = 256 * 1024  # 256 KB

_SCHEMA = """
CREATE TABLE IF NOT EXISTS http_exchanges (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id   TEXT NOT NULL,
    tool            TEXT NOT NULL,
    method          TEXT NOT NULL DEFAULT 'GET',
    url             TEXT NOT NULL,
    host            TEXT NOT NULL DEFAULT '',
    status_code     INTEGER DEFAULT 0,
    content_type    TEXT DEFAULT '',
    request_size    INTEGER DEFAULT 0,
    response_size   INTEGER DEFAULT 0,
    request_body    TEXT DEFAULT '',
    response_body   TEXT DEFAULT '',
    request_blob    TEXT DEFAULT '',
    response_blob   TEXT DEFAULT '',
    duration_ms     INTEGER DEFAULT 0,
    created         REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_assessment ON http_exchanges(assessment_id);
CREATE INDEX IF NOT EXISTS idx_traffic_host ON http_exchanges(host);
CREATE INDEX IF NOT EXISTS idx_traffic_url ON http_exchanges(url);

CREATE VIRTUAL TABLE IF NOT EXISTS traffic_fts USING fts5(
    url, request_body, response_body,
    content='http_exchanges',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS traffic_ai AFTER INSERT ON http_exchanges BEGIN
    INSERT INTO traffic_fts(rowid, url, request_body, response_body)
    VALUES (new.id, new.url, new.request_body, new.response_body);
END;
"""


class TrafficCapture:
    """HTTP exchange recorder with SQLite storage and FTS search."""

    def __init__(self, db_path: str | Path, blobs_dir: str | Path | None = None):
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._lock = threading.Lock()
        self._blobs = Path(blobs_dir) if blobs_dir else self._db_path.parent / "_blobs"
        self._blobs.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._db.executescript(_SCHEMA)

    def record(self, assessment_id: str, tool: str, method: str, url: str,
               host: str = "", status_code: int = 0, content_type: str = "",
               request_body: str = "", response_body: str = "",
               duration_ms: int = 0) -> int:
        """Record an HTTP exchange."""
        req_blob = ""
        resp_blob = ""
        req_inline = request_body
        resp_inline = response_body

        if len(request_body.encode("utf-8", errors="replace")) > INLINE_LIMIT:
            req_blob = self._store_blob(request_body)
            req_inline = request_body[:1000] + f"...[spilled to blob {req_blob}]"
        if len(response_body.encode("utf-8", errors="replace")) > INLINE_LIMIT:
            resp_blob = self._store_blob(response_body)
            resp_inline = response_body[:1000] + f"...[spilled to blob {resp_blob}]"

        with self._lock:
            cur = self._db.execute(
                "INSERT INTO http_exchanges"
                "(assessment_id, tool, method, url, host, status_code, content_type, "
                "request_size, response_size, request_body, response_body, "
                "request_blob, response_blob, duration_ms, created)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (assessment_id, tool, method, url, host, status_code, content_type,
                 len(request_body), len(response_body), req_inline, resp_inline,
                 req_blob, resp_blob, duration_ms, time.time()))
            self._db.commit()
            return cur.lastrowid  # type: ignore[return-value]

    def search(self, query: str, assessment_id: str = "",
               host: str = "", limit: int = 50) -> list[dict]:
        """Full-text search across captured traffic."""
        with self._lock:
            if query:
                sql = ("SELECT e.id, e.assessment_id, e.tool, e.method, e.url, "
                       "e.host, e.status_code, e.content_type, e.duration_ms, e.created "
                       "FROM http_exchanges e "
                       "JOIN traffic_fts f ON f.rowid = e.id "
                       "WHERE traffic_fts MATCH ?")
                params: list = [query]
                if assessment_id:
                    sql += " AND e.assessment_id=?"
                    params.append(assessment_id)
                if host:
                    sql += " AND e.host=?"
                    params.append(host)
                sql += f" ORDER BY e.created DESC LIMIT {limit}"
            else:
                sql = ("SELECT id, assessment_id, tool, method, url, "
                       "host, status_code, content_type, duration_ms, created "
                       "FROM http_exchanges WHERE 1=1")
                params = []
                if assessment_id:
                    sql += " AND assessment_id=?"
                    params.append(assessment_id)
                if host:
                    sql += " AND host=?"
                    params.append(host)
                sql += f" ORDER BY created DESC LIMIT {limit}"
            rows = self._db.execute(sql, params).fetchall()
        return [
            {"id": r[0], "assessment_id": r[1], "tool": r[2], "method": r[3],
             "url": r[4], "host": r[5], "status_code": r[6], "content_type": r[7],
             "duration_ms": r[8], "created": r[9]}
            for r in rows
        ]

    def get(self, exchange_id: int) -> dict | None:
        """Get full exchange by ID, including bodies."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM http_exchanges WHERE id=?",
                (exchange_id,)).fetchone()
        if not row:
            return None
        cols = [d[0] for d in self._db.execute("PRAGMA table_info(http_exchanges)").fetchall()]
        # cols from PRAGMA is (cid, name, type, notnull, dflt, pk)
        col_names = ["id", "assessment_id", "tool", "method", "url", "host",
                      "status_code", "content_type", "request_size", "response_size",
                      "request_body", "response_body", "request_blob", "response_blob",
                      "duration_ms", "created"]
        return dict(zip(col_names, row))

    def get_blob(self, blob_hash: str, offset: int = 0,
                 length: int = 8192) -> str:
        """Read a chunk of a spilled body by its hash."""
        p = self._blobs / blob_hash[:2] / blob_hash
        if not p.exists():
            return ""
        text = p.read_text(errors="replace")
        return text[offset:offset + length]

    def stats(self, assessment_id: str = "") -> dict:
        with self._lock:
            if assessment_id:
                row = self._db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(request_size+response_size),0) "
                    "FROM http_exchanges WHERE assessment_id=?",
                    (assessment_id,)).fetchone()
            else:
                row = self._db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(request_size+response_size),0) "
                    "FROM http_exchanges").fetchone()
        return {"exchange_count": row[0], "total_bytes": row[1]}

    def _store_blob(self, content: str) -> str:
        h = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
        d = self._blobs / h[:2]
        d.mkdir(parents=True, exist_ok=True)
        p = d / h
        if not p.exists():
            p.write_text(content, errors="replace")
        return h

    def cleanup(self, assessment_id: str) -> int:
        with self._lock:
            cur = self._db.execute(
                "DELETE FROM http_exchanges WHERE assessment_id=?",
                (assessment_id,))
            self._db.commit()
            return cur.rowcount
