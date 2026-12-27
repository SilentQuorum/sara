"""SQLite-backed store — the single source of truth for assessments, their
events, derived findings and operator notes.

One row per assessment in ``assessments``; the full event stream, the
observation-level findings and the operator notes live in their own tables so
history is queryable (``events()`` / ``findings()`` / ``notes()`` / ``stats()``)
instead of being locked inside per-run files.

It is a drop-in for :class:`sara.runstore.RunStore` — same
``start`` / ``finalize`` / ``list`` / ``get`` — so the dashboard needs no new
plumbing. The per-run ``runs/<id>/`` JSON files are still written, now as a
portable export rather than the system of record, and any that predate the DB
are imported on first start so no past assessment is lost.

Detection / enumeration / reporting only: this just persists what was observed.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from sara.runstore import _SAFE_ID, _slug, _tally

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments(
  id TEXT PRIMARY KEY, target TEXT, provider TEXT, model TEXT, mode TEXT,
  started TEXT, ended TEXT, status TEXT, report TEXT DEFAULT '',
  report_bytes INTEGER DEFAULT 0, event_count INTEGER DEFAULT 0,
  obs_count INTEGER DEFAULT 0, ok_count INTEGER DEFAULT 0, poa_count INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events(
  assessment_id TEXT, seq INTEGER, ts TEXT, kind TEXT, tool TEXT, target TEXT,
  ok INTEGER, summary TEXT, data TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_aid ON events(assessment_id, seq);
CREATE TABLE IF NOT EXISTS findings(
  assessment_id TEXT, tool TEXT, target TEXT, ok INTEGER,
  summary TEXT, detail TEXT, ts TEXT
);
CREATE INDEX IF NOT EXISTS ix_findings_aid ON findings(assessment_id);
CREATE TABLE IF NOT EXISTS notes(
  assessment_id TEXT, ts TEXT, text TEXT
);
CREATE INDEX IF NOT EXISTS ix_notes_aid ON notes(assessment_id);
"""


log = logging.getLogger("sara.db")

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, db_path, export_dir=None):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.export_dir = Path(export_dir) if export_dir else None
        if self.export_dir:
            self.export_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._db.commit()
        self._import_legacy()

    # -- lifecycle ---------------------------------------------------------

    def start(self, target: str, provider: str, model: str, mode: str) -> str:
        """Open a fresh assessment record and return its id."""
        base = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "_" + _slug(target)
        now = _now()
        with self._lock:
            rid, n = base, 1
            while self._db.execute("SELECT 1 FROM assessments WHERE id=?",
                                   (rid,)).fetchone():
                n += 1
                rid = f"{base}-{n}"
            self._db.execute(
                "INSERT INTO assessments(id,target,provider,model,mode,started,status)"
                " VALUES(?,?,?,?,?,?, 'running')",
                (rid, target, provider, model or "", mode, now))
            self._db.commit()
        return rid

    def finalize(self, rid: str, report: str, events: list[dict],
                 status: str = "done", notes: list[str] | None = None) -> None:
        """Persist the final report, event log, findings and closing metadata."""
        if not rid or not _SAFE_ID.match(rid):
            return
        try:
            with self._lock:
                row = self._db.execute(
                    "SELECT target,provider,model,mode,started FROM assessments"
                    " WHERE id=?", (rid,)).fetchone()
            self._persist(
                rid,
                row["target"] if row else "", row["provider"] if row else "",
                row["model"] if row else "", row["mode"] if row else "",
                row["started"] if row else _now(), _now(),
                status, report or "", events, list(notes or []))
            self._write_export(rid, report or "", events)
        except Exception:  # noqa: BLE001 — persistence must never crash a run
            log.exception("failed to persist assessment %s", rid)

    def mark_interrupted(self) -> int:
        """Close records left 'running' by a crash or restart. Call at startup."""
        with self._lock:
            n = self._db.execute(
                "UPDATE assessments SET status='interrupted', ended=? WHERE status='running'",
                (_now(),)).rowcount
            self._db.commit()
        return n

    # -- read --------------------------------------------------------------

    def list(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM assessments ORDER BY started DESC").fetchall()
            notes: dict[str, list[str]] = {}
            for r in self._db.execute(
                    "SELECT assessment_id,text FROM notes ORDER BY rowid"):
                notes.setdefault(r["assessment_id"], []).append(r["text"])
        return [self._meta(r, notes.get(r["id"], [])) for r in rows]

    def by_target(self, target: str, limit: int = 5, status: str = "done") -> list[dict]:
        """Completed assessments of this exact target, most recent first —
        used to diff findings between successive runs of the same host."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM assessments WHERE target=? AND status=? "
                "ORDER BY started DESC LIMIT ?", (target, status, limit)).fetchall()
        return [self._meta(r, []) for r in rows]

    def get(self, rid: str) -> dict | None:
        if not rid or not _SAFE_ID.match(rid):
            return None
        with self._lock:
            r = self._db.execute(
                "SELECT * FROM assessments WHERE id=?", (rid,)).fetchone()
            if not r:
                return None
            notes = [x["text"] for x in self._db.execute(
                "SELECT text FROM notes WHERE assessment_id=? ORDER BY rowid", (rid,))]
        return {"meta": self._meta(r, notes), "report": r["report"] or ""}

    def events(self, rid: str) -> list[dict]:
        if not rid or not _SAFE_ID.match(rid):
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT data FROM events WHERE assessment_id=? ORDER BY seq",
                (rid,)).fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r["data"]))
            except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        return out

    def findings(self, rid: str) -> list[dict]:
        if not rid or not _SAFE_ID.match(rid):
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT tool,target,ok,summary,detail,ts FROM findings"
                " WHERE assessment_id=? ORDER BY rowid", (rid,)).fetchall()
        return [{"tool": r["tool"], "target": r["target"], "ok": bool(r["ok"]),
                 "summary": r["summary"], "detail": r["detail"], "ts": r["ts"]}
                for r in rows]

    def notes(self, rid: str) -> list[str]:
        if not rid or not _SAFE_ID.match(rid):
            return []
        with self._lock:
            return [r["text"] for r in self._db.execute(
                "SELECT text FROM notes WHERE assessment_id=? ORDER BY rowid", (rid,))]

    def stats(self) -> dict:
        with self._lock:
            a = self._db.execute(
                "SELECT COUNT(*) c, COALESCE(SUM(obs_count),0) obs,"
                " COALESCE(SUM(ok_count),0) ok FROM assessments").fetchone()
            f = self._db.execute("SELECT COUNT(*) c FROM findings").fetchone()
        return {"assessments": a["c"], "observations": a["obs"],
                "ok_observations": a["ok"], "findings": f["c"]}

    # -- internals ---------------------------------------------------------

    @staticmethod
    def _meta(r: sqlite3.Row, notes: list[str]) -> dict:
        return {
            "id": r["id"], "target": r["target"], "provider": r["provider"],
            "model": r["model"], "mode": r["mode"], "started": r["started"],
            "ended": r["ended"], "status": r["status"], "notes": notes,
            "report_bytes": r["report_bytes"], "event_count": r["event_count"],
            "findings": {"observations": r["obs_count"], "ok": r["ok_count"],
                         "plan_of_action": r["poa_count"]},
        }

    def _persist(self, rid, target, provider, model, mode, started, ended,
                 status, report, events, notes) -> None:
        tally = _tally(events)
        with self._lock:
            c = self._db
            c.execute(
                "INSERT OR REPLACE INTO assessments(id,target,provider,model,mode,"
                "started,ended,status,report,report_bytes,event_count,obs_count,"
                "ok_count,poa_count) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, target, provider, model, mode, started, ended, status,
                 report or "", len(report or ""), len(events),
                 tally["observations"], tally["ok"], tally["plan_of_action"]))
            c.execute("DELETE FROM events WHERE assessment_id=?", (rid,))
            c.execute("DELETE FROM findings WHERE assessment_id=?", (rid,))
            c.execute("DELETE FROM notes WHERE assessment_id=?", (rid,))
            for i, e in enumerate(events):
                c.execute(
                    "INSERT INTO events(assessment_id,seq,ts,kind,tool,target,ok,"
                    "summary,data) VALUES(?,?,?,?,?,?,?,?,?)",
                    (rid, i, e.get("ts", ""), e.get("kind", ""), e.get("tool", ""),
                     e.get("target", ""), 1 if e.get("ok") else 0,
                     (e.get("summary") or "")[:2000], json.dumps(e, default=str)))
                if e.get("kind") == "observation":
                    c.execute(
                        "INSERT INTO findings(assessment_id,tool,target,ok,summary,"
                        "detail,ts) VALUES(?,?,?,?,?,?,?)",
                        (rid, e.get("tool", ""), e.get("target", ""),
                         1 if e.get("ok") else 0, e.get("summary", ""),
                         (e.get("detail") or "")[:4000], e.get("ts", "")))
            for t in notes:
                c.execute("INSERT INTO notes(assessment_id,ts,text) VALUES(?,?,?)",
                          (rid, ended, t))
            c.commit()

    def _write_export(self, rid: str, report: str, events: list[dict]) -> None:
        """Mirror the record to runs/<id>/ as a portable, human-readable export."""
        if not self.export_dir:
            return
        try:
            d = self.export_dir / rid
            d.mkdir(parents=True, exist_ok=True)
            rec = self.get(rid)
            if rec:
                (d / "meta.json").write_text(json.dumps(rec["meta"], indent=2))
            (d / "report.md").write_text(report or "")
            with (d / "events.jsonl").open("w") as f:
                for e in events:
                    f.write(json.dumps(e, default=str) + "\n")
        except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
            pass

    def _import_legacy(self) -> None:
        """Pull any pre-existing runs/<id>/ folders into the DB once."""
        if not self.export_dir or not self.export_dir.exists():
            return
        for mp in sorted(self.export_dir.glob("*/meta.json")):
            rid = mp.parent.name
            if not _SAFE_ID.match(rid):
                continue
            with self._lock:
                if self._db.execute("SELECT 1 FROM assessments WHERE id=?",
                                    (rid,)).fetchone():
                    continue
            try:
                meta = json.loads(mp.read_text())
            except Exception:  # noqa: BLE001  # nosec B112 -- best-effort: a failure here means no data, not a fault
                continue
            rp = mp.parent / "report.md"
            report = rp.read_text() if rp.exists() else ""
            events: list[dict] = []
            ep = mp.parent / "events.jsonl"
            if ep.exists():
                for line in ep.read_text().splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
                        pass
            try:
                self._persist(
                    rid, meta.get("target", ""), meta.get("provider", ""),
                    meta.get("model", ""), meta.get("mode", ""),
                    meta.get("started") or "", meta.get("ended"),
                    meta.get("status", "done"), report, events,
                    list(meta.get("notes") or []))
            except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
