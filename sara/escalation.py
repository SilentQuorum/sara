"""Escalation engine — provenance-tracked, goal-aware replanning.

What it keeps track of:
  * **Provenance** — every added phase records *which* observations triggered it.
  * **Goal decomposition** — objectives break into verifiable sub-goals; each
    goal is marked met/unmet as evidence accumulates.
  * **Tool coverage** — per-target record of which tools have run, used to
    identify gaps the planner should fill.
  * **Operator hints** — injected as highest-priority context into worker
    system prompts so the operator can steer without changing scope.
  * **Todo store** — persistent scratchpad for serial escalation chains that
    span multiple planner rounds.

Detection / enumeration / reporting only — no exploitation.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from datetime import datetime, timezone

log = logging.getLogger("sara.escalation")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_coverage(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_id TEXT NOT NULL,
  target TEXT NOT NULL,
  tool TEXT NOT NULL,
  ran_at TEXT NOT NULL,
  observation_count INTEGER DEFAULT 0,
  UNIQUE(assessment_id, target, tool)
);
CREATE INDEX IF NOT EXISTS ix_tc_aid ON tool_coverage(assessment_id);

CREATE TABLE IF NOT EXISTS operator_hints(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_id TEXT DEFAULT '',
  hint TEXT NOT NULL,
  priority INTEGER DEFAULT 0,
  created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS escalation_provenance(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_id TEXT NOT NULL,
  phase_name TEXT NOT NULL,
  trigger_tool TEXT,
  trigger_summary TEXT,
  trigger_observation TEXT,
  reason TEXT,
  created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ep_aid ON escalation_provenance(assessment_id);

CREATE TABLE IF NOT EXISTS todo_chains(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_id TEXT NOT NULL,
  chain_id TEXT NOT NULL,
  step_index INTEGER NOT NULL,
  description TEXT NOT NULL,
  status TEXT DEFAULT 'pending',
  phase_name TEXT DEFAULT '',
  evidence TEXT DEFAULT '',
  created TEXT NOT NULL,
  UNIQUE(assessment_id, chain_id, step_index)
);
CREATE INDEX IF NOT EXISTS ix_todo_aid ON todo_chains(assessment_id);

CREATE TABLE IF NOT EXISTS goals(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assessment_id TEXT NOT NULL,
  label TEXT NOT NULL,
  criteria TEXT DEFAULT '',
  status TEXT DEFAULT 'unmet',
  evidence TEXT DEFAULT '',
  created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_goals_aid ON goals(assessment_id);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EscalationEngine:
    """Tracks provenance, goals, coverage, hints and todo chains for one DB."""

    def __init__(self, db: sqlite3.Connection, lock: threading.Lock):
        self._db = db
        self._lock = lock
        self._db.executescript(_SCHEMA)
        self._db.commit()

    # -- tool coverage -------------------------------------------------------

    def record_tool_run(self, assessment_id: str, target: str, tool: str,
                        observation_count: int = 0) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO tool_coverage(assessment_id,target,tool,ran_at,observation_count)"
                " VALUES(?,?,?,?,?) ON CONFLICT(assessment_id,target,tool)"
                " DO UPDATE SET ran_at=excluded.ran_at,"
                " observation_count=observation_count+excluded.observation_count",
                (assessment_id, target.lower().strip(), tool, _now(), observation_count))
            self._db.commit()

    def tool_coverage(self, assessment_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT target,tool,ran_at,observation_count FROM tool_coverage "
                "WHERE assessment_id=? ORDER BY target,tool", (assessment_id,)).fetchall()
        return [{"target": r[0], "tool": r[1], "ran_at": r[2],
                 "observations": r[3]} for r in rows]

    def tools_used_on(self, assessment_id: str, target: str) -> set[str]:
        with self._lock:
            rows = self._db.execute(
                "SELECT tool FROM tool_coverage WHERE assessment_id=? AND target=?",
                (assessment_id, target.lower().strip())).fetchall()
        return {r[0] for r in rows}

    def coverage_gaps(self, assessment_id: str,
                      expected_tools: list[str] | None = None) -> dict:
        """Per-target, which expected tools haven't been run yet."""
        cov = self.tool_coverage(assessment_id)
        by_target: dict[str, set[str]] = {}
        for c in cov:
            by_target.setdefault(c["target"], set()).add(c["tool"])
        if not expected_tools:
            return {"targets": {t: {"ran": sorted(ts), "gaps": []}
                                for t, ts in by_target.items()}}
        exp = set(expected_tools)
        return {"targets": {t: {"ran": sorted(ts), "gaps": sorted(exp - ts)}
                            for t, ts in by_target.items()}}

    # -- escalation provenance -----------------------------------------------

    def record_provenance(self, assessment_id: str, phase_name: str,
                          triggers: list[dict], reason: str) -> None:
        with self._lock:
            for t in triggers:
                self._db.execute(
                    "INSERT INTO escalation_provenance"
                    "(assessment_id,phase_name,trigger_tool,trigger_summary,"
                    "trigger_observation,reason,created) VALUES(?,?,?,?,?,?,?)",
                    (assessment_id, phase_name, t.get("tool", ""),
                     t.get("summary", "")[:500],
                     json.dumps(t, default=str)[:2000], reason, _now()))
            self._db.commit()

    def provenance(self, assessment_id: str,
                   phase_name: str | None = None) -> list[dict]:
        with self._lock:
            if phase_name:
                rows = self._db.execute(
                    "SELECT * FROM escalation_provenance "
                    "WHERE assessment_id=? AND phase_name=? ORDER BY id",
                    (assessment_id, phase_name)).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM escalation_provenance "
                    "WHERE assessment_id=? ORDER BY id",
                    (assessment_id,)).fetchall()
        return [{"phase": r[2], "trigger_tool": r[3], "trigger_summary": r[4],
                 "reason": r[6], "created": r[7]} for r in rows]

    # -- operator hints ------------------------------------------------------

    def add_hint(self, hint: str, assessment_id: str = "",
                 priority: int = 0) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO operator_hints(assessment_id,hint,priority,created)"
                " VALUES(?,?,?,?)", (assessment_id, hint[:2000], priority, _now()))
            self._db.commit()
            return cur.lastrowid

    def hints(self, assessment_id: str = "") -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id,hint,priority FROM operator_hints "
                "WHERE assessment_id IN ('',?) ORDER BY priority DESC, id",
                (assessment_id,)).fetchall()
        return [{"id": r[0], "hint": r[1], "priority": r[2]} for r in rows]

    def remove_hint(self, hint_id: int) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM operator_hints WHERE id=?", (hint_id,))
            self._db.commit()
            return cur.rowcount > 0

    def hints_block(self, assessment_id: str = "") -> str:
        """Highest-priority-first text block for injection into agent prompts."""
        hs = self.hints(assessment_id)
        if not hs:
            return ""
        lines = [f"- {h['hint']}" for h in hs]
        return ("OPERATOR HINTS (follow these; they take priority over your own "
                "planning decisions):\n" + "\n".join(lines))

    # -- todo / chain store --------------------------------------------------

    def add_chain(self, assessment_id: str, chain_id: str,
                  steps: list[str]) -> None:
        with self._lock:
            for i, desc in enumerate(steps):
                self._db.execute(
                    "INSERT OR IGNORE INTO todo_chains"
                    "(assessment_id,chain_id,step_index,description,created)"
                    " VALUES(?,?,?,?,?)",
                    (assessment_id, chain_id, i, desc[:500], _now()))
            self._db.commit()

    def advance_chain(self, assessment_id: str, chain_id: str,
                      step_index: int, status: str = "done",
                      evidence: str = "", phase_name: str = "") -> None:
        with self._lock:
            self._db.execute(
                "UPDATE todo_chains SET status=?, evidence=?, phase_name=? "
                "WHERE assessment_id=? AND chain_id=? AND step_index=?",
                (status, evidence[:2000], phase_name,
                 assessment_id, chain_id, step_index))
            self._db.commit()

    def pending_chains(self, assessment_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT chain_id, step_index, description, status, phase_name "
                "FROM todo_chains WHERE assessment_id=? ORDER BY chain_id, step_index",
                (assessment_id,)).fetchall()
        chains: dict[str, list] = {}
        for r in rows:
            chains.setdefault(r[0], []).append({
                "step": r[1], "description": r[2],
                "status": r[3], "phase": r[4]})
        return [{"chain_id": k, "steps": v,
                 "next_pending": next((s for s in v if s["status"] == "pending"), None)}
                for k, v in chains.items()]

    # -- goal decomposition --------------------------------------------------

    def add_goal(self, assessment_id: str, label: str,
                 criteria: str = "") -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO goals(assessment_id,label,criteria,created)"
                " VALUES(?,?,?,?)",
                (assessment_id, label[:300], criteria[:1000], _now()))
            self._db.commit()
            return cur.lastrowid

    def update_goal(self, goal_id: int, status: str,
                    evidence: str = "") -> None:
        if status not in ("unmet", "partial", "met"):
            raise ValueError("goal status must be unmet, partial or met")
        with self._lock:
            self._db.execute(
                "UPDATE goals SET status=?, evidence=? WHERE id=?",
                (status, evidence[:2000], goal_id))
            self._db.commit()

    def goals(self, assessment_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id,label,criteria,status,evidence FROM goals "
                "WHERE assessment_id=? ORDER BY id",
                (assessment_id,)).fetchall()
        return [{"id": r[0], "label": r[1], "criteria": r[2],
                 "status": r[3], "evidence": r[4]} for r in rows]

    def evaluate_goals(self, assessment_id: str, obs: list[dict]) -> list[dict]:
        """Auto-evaluate goals against observations using keyword matching.

        Returns goals whose status changed (caller emits events)."""
        gs = self.goals(assessment_id)
        changed = []
        blob = " ".join(f"{o.get('summary','')} {o.get('detail','')}"
                        for o in obs).lower()
        for g in gs:
            if g["status"] == "met":
                continue
            criteria = g["criteria"].lower()
            if not criteria:
                continue
            keywords = [k.strip() for k in criteria.split(",") if k.strip()]
            matched = [k for k in keywords if k in blob]
            if len(matched) == len(keywords) and keywords:
                self.update_goal(g["id"], "met",
                                 f"All criteria matched: {', '.join(matched)}")
                g["status"] = "met"
                changed.append(g)
            elif matched and g["status"] == "unmet":
                self.update_goal(g["id"], "partial",
                                 f"Partial: {', '.join(matched)}")
                g["status"] = "partial"
                changed.append(g)
        return changed

    # -- fact queries (over exploration_nodes) --------------------------------

    def facts(self, db: sqlite3.Connection, assessment_id: str,
              tool: str | None = None, target: str | None = None,
              limit: int = 100) -> list[dict]:
        """Query fact nodes from the exploration graph with optional filters."""
        sql = ("SELECT id,label,data FROM exploration_nodes "
               "WHERE assessment_id=? AND kind='fact'")
        params: list = [assessment_id]
        if tool:
            sql += " AND json_extract(data,'$.tool')=?"
            params.append(tool)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = db.execute(sql, params).fetchall()
        out = []
        for r in rows:
            try:
                data = json.loads(r[2] or "{}")
            except (ValueError, TypeError):
                data = {}
            if target and data.get("target", "").lower() != target.lower():
                continue
            out.append({"id": r[0], "label": r[1], **data})
        return out

    def fact_summary(self, db: sqlite3.Connection,
                     assessment_id: str) -> dict:
        """Categorized summary of all facts for this assessment."""
        all_facts = self.facts(db, assessment_id, limit=500)
        by_tool: dict[str, int] = {}
        by_target: dict[str, int] = {}
        for f in all_facts:
            by_tool[f.get("tool", "unknown")] = by_tool.get(f.get("tool", "unknown"), 0) + 1
            by_target[f.get("target", "unknown")] = by_target.get(f.get("target", "unknown"), 0) + 1
        return {"total_facts": len(all_facts), "by_tool": by_tool,
                "by_target": by_target}
