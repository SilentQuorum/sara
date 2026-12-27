"""Two-graph store, used only for detection, enumeration and reporting.

Two graphs that answer two different questions, joined by anchors:

* **Asset graph** — a shared, cross-assessment picture of *what exists*:
  nodes ``root_domain -> subdomain -> ip / service -> endpoint`` owned by a
  company, de-duplicated by (company, kind, value). This is the real-value
  library every assessment contributes to and reads from.

* **Exploration graph** — a *per-assessment* record of *how the reasoning
  went*: nodes ``goal / intent / fact / finding / hint`` joined by typed
  edges ``spawns / yields / derived_from / proves``. This is the blood-chain
  of one assessment.

* **Anchors** tie an exploration node to the asset it concerns, which is what
  makes an **asset-coverage** view possible: assets in scope vs. assets an
  assessment actually touched.

Also here: **structured findings** (severity / vuln-class / confidence /
evidence) and an **asset importer** (e.g. ScopeSentry-style bulk ingest).

Nothing in this module executes anything against a target. It only records
and relates what the recon tools observed. Scope is operator-owned: the store
can report whether a value is in a company's authorized scope, but it never
decides scope on an agent's behalf.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .exposure import derive

from sara.runstore import _SAFE_ID

ASSET_KINDS = ("root_domain", "subdomain", "ip", "service", "app", "endpoint")
NODE_KINDS = ("goal", "intent", "fact", "finding", "hint")
EDGE_RELS = ("spawns", "yields", "derived_from", "proves")
log = logging.getLogger("sara.graph")
STATUSES = ("pending", "in_progress", "confirmed", "resolved",
            "false_positive", "ignored", "duplicate", "risk_accepted")
SEVERITIES = ("info", "low", "medium", "high", "critical")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS companies(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, created TEXT
);
CREATE TABLE IF NOT EXISTS company_scope(
  company_id INTEGER, pattern TEXT, created TEXT,
  UNIQUE(company_id, pattern)
);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER, kind TEXT,
  value TEXT, parent_id INTEGER, attrs TEXT DEFAULT '{}',
  first_seen TEXT, last_seen TEXT,
  UNIQUE(company_id, kind, value)
);
CREATE INDEX IF NOT EXISTS ix_assets_company ON assets(company_id);
CREATE TABLE IF NOT EXISTS exploration_nodes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT, kind TEXT,
  label TEXT, data TEXT DEFAULT '{}', created TEXT
);
CREATE INDEX IF NOT EXISTS ix_xnodes_aid ON exploration_nodes(assessment_id);
CREATE TABLE IF NOT EXISTS exploration_edges(
  id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT,
  src INTEGER, dst INTEGER, rel TEXT
);
CREATE INDEX IF NOT EXISTS ix_xedges_aid ON exploration_edges(assessment_id);
CREATE TABLE IF NOT EXISTS exploration_anchors(
  node_id INTEGER, asset_id INTEGER, UNIQUE(node_id, asset_id)
);
CREATE TABLE IF NOT EXISTS vuln_findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT, asset_id INTEGER,
  title TEXT, severity TEXT, vulnclass TEXT, confidence TEXT,
  evidence TEXT, summary TEXT, created TEXT
);
-- keyed by host+title, so a decision outlives rebuilds and later assessments
CREATE TABLE IF NOT EXISTS finding_triage(
  fp TEXT PRIMARY KEY, status TEXT NOT NULL, note TEXT DEFAULT '', updated TEXT,
  confirmed_count INTEGER DEFAULT 1, last_assessment_id TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_vf_aid ON vuln_findings(assessment_id);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _host_of(value: str) -> str:
    """Hostname (or IP) for a URL or a bare host[:port]."""
    v = (value or "").strip()
    if "://" in v:
        return (urlparse(v).hostname or "").lower()
    return re.sub(r":\d+$", "", v).lower()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_subdomain(host: str) -> bool:
    # more than two labels and not an IP, e.g. a.b.example.com / www.example.com
    return not is_ip(host) and host.count(".") >= 2


# "Apache 2.4.49 — 2 CVE(s)": the count changes as CVEs are published, the finding does not
_CVE_COUNT = re.compile(r" — \d+ CVE\(s\)$")


# checks of a whole host or domain; every other tool looks at one service, so its port matters
_HOST_TOOLS = {"dnsaudit", "mailsec", "takeover", "dns", "nmap"}


def _service_of(target: str) -> str:
    """host[:port] of a URL or address, without credentials or a default port."""
    v = (target or "").strip().lower()
    scheme, sep, rest = v.partition("://")
    netloc = (rest if sep else v).split("/")[0].split("?")[0].rpartition("@")[2]
    default = {"http": ":80", "https": ":443"}.get(scheme if sep else "", "")
    return netloc.removesuffix(default) if default else netloc


def _fingerprint(where: str, title: str) -> str:
    """What makes two sightings the same finding: where it is, and its title."""
    return f"{where.lower()}|{_CVE_COUNT.sub('', title)}"


def _root_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def asset_chain(target: str) -> list[tuple[str, str]]:
    """Break a target into an ordered broad->narrow chain of (kind, value).

    e.g. ``https://api.example.com:8443/v1/users`` ->
      [(root_domain, example.com), (subdomain, api.example.com),
       (service, https://api.example.com:8443), (endpoint, .../v1/users)]
    IP targets yield an ``ip`` node in place of the domain nodes.
    """
    t = (target or "").strip()
    if not t:
        return []
    host = _host_of(t)
    if not host:
        return []
    chain: list[tuple[str, str]] = []
    if is_ip(host):
        chain.append(("ip", host))
    else:
        chain.append(("root_domain", _root_domain(host)))
        if _is_subdomain(host):
            chain.append(("subdomain", host))
    parsed = urlparse(t if "://" in t else "//" + t, scheme="")
    if parsed.scheme and parsed.netloc:
        chain.append(("service", f"{parsed.scheme}://{parsed.netloc}".lower()))
        if parsed.path and parsed.path not in ("", "/"):
            chain.append(("endpoint", t))
    return chain


class GraphStore:
    def __init__(self, db_path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        columns = {r["name"] for r in self._db.execute("PRAGMA table_info(vuln_findings)")}
        if "fp" not in columns:           # databases created before triage existed
            self._db.execute("ALTER TABLE vuln_findings ADD COLUMN fp TEXT")
        self._db.execute("CREATE INDEX IF NOT EXISTS ix_vf_fp ON vuln_findings(fp)")
        triage_cols = {r["name"] for r in self._db.execute("PRAGMA table_info(finding_triage)")}
        if "confirmed_count" not in triage_cols:
            self._db.execute("ALTER TABLE finding_triage ADD COLUMN confirmed_count INTEGER DEFAULT 1")
            self._db.execute("ALTER TABLE finding_triage ADD COLUMN last_assessment_id TEXT DEFAULT ''")
        if "reopened" not in triage_cols:
            self._db.execute("ALTER TABLE finding_triage ADD COLUMN reopened TEXT DEFAULT ''")
        self._drop_cve_counts()
        self._db.commit()

    def _drop_cve_counts(self) -> None:
        """Fingerprints used to include the CVE count. The latest decision wins on a clash."""
        rows = self._db.execute("SELECT * FROM finding_triage WHERE fp LIKE '% CVE(s)' "
                                "ORDER BY status='pending' DESC, updated").fetchall()
        for r in rows:
            fp = _CVE_COUNT.sub("", r["fp"])
            if fp == r["fp"]:
                continue
            self._db.execute("DELETE FROM finding_triage WHERE fp IN (?,?)", (fp, r["fp"]))
            self._db.execute("UPDATE vuln_findings SET fp=? WHERE fp=?", (fp, r["fp"]))
            seen = self._db.execute("SELECT COUNT(DISTINCT assessment_id) n FROM vuln_findings "
                                    "WHERE fp=?", (fp,)).fetchone()["n"]
            self._db.execute(
                "INSERT INTO finding_triage(fp,status,note,updated,confirmed_count,last_assessment_id)"
                " VALUES(?,?,?,?,?,?)",
                (fp, r["status"], r["note"], r["updated"], max(seen, 1), r["last_assessment_id"]))
        for r in self._db.execute("SELECT DISTINCT fp FROM vuln_findings "    # never triaged
                                  "WHERE fp LIKE '% CVE(s)'").fetchall():
            self._db.execute("UPDATE vuln_findings SET fp=? WHERE fp=?",
                             (_CVE_COUNT.sub("", r["fp"]), r["fp"]))

    # -- companies & scope (operator-owned) --------------------------------

    def ensure_company(self, name: str) -> int:
        name = (name or "default").strip() or "default"
        with self._lock:
            row = self._db.execute(
                "SELECT id FROM companies WHERE name=?", (name,)).fetchone()
            if row:
                return row["id"]
            cur = self._db.execute(
                "INSERT INTO companies(name,created) VALUES(?,?)", (name, _now()))
            self._db.commit()
            return cur.lastrowid

    def companies(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT c.id, c.name, COUNT(a.id) assets FROM companies c "
                "LEFT JOIN assets a ON a.company_id=c.id GROUP BY c.id "
                "ORDER BY c.name").fetchall()
        return [{"id": r["id"], "name": r["name"], "assets": r["assets"]} for r in rows]

    def add_scope(self, company: str, pattern: str) -> None:
        cid = self.ensure_company(company)
        pattern = (pattern or "").strip().lower()
        if not pattern:
            return
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO company_scope(company_id,pattern,created)"
                " VALUES(?,?,?)", (cid, pattern, _now()))
            self._db.commit()

    def scope(self, company: str) -> list[str]:
        cid = self.ensure_company(company)
        with self._lock:
            return [r["pattern"] for r in self._db.execute(
                "SELECT pattern FROM company_scope WHERE company_id=? ORDER BY pattern",
                (cid,))]

    def in_scope(self, company: str, value: str) -> bool:
        """True if value's host matches a scope pattern (exact or domain suffix).

        Advisory only — the agent cannot change scope; the operator owns it.
        """
        host = _host_of(value)
        if not host:
            return False
        for pat in self.scope(company):
            if host == pat or host.endswith("." + pat):
                return True
        return False

    # -- asset graph -------------------------------------------------------

    def upsert_asset(self, company: str, kind: str, value: str,
                     parent_id=None, attrs=None) -> int:
        if kind not in ASSET_KINDS:
            raise ValueError(f"bad asset kind: {kind}")
        cid = self.ensure_company(company)
        value = (value or "").strip()
        now = _now()
        with self._lock:
            row = self._db.execute(
                "SELECT id, attrs FROM assets WHERE company_id=? AND kind=? AND value=?",
                (cid, kind, value)).fetchone()
            if row:
                merged = {}
                try:
                    merged = json.loads(row["attrs"] or "{}")
                except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
                    pass
                merged.update(attrs or {})
                self._db.execute(
                    "UPDATE assets SET last_seen=?, attrs=?, "
                    "parent_id=COALESCE(parent_id,?) WHERE id=?",
                    (now, json.dumps(merged), parent_id, row["id"]))
                self._db.commit()
                return row["id"]
            cur = self._db.execute(
                "INSERT INTO assets(company_id,kind,value,parent_id,attrs,"
                "first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
                (cid, kind, value, parent_id, json.dumps(attrs or {}), now, now))
            self._db.commit()
            return cur.lastrowid

    def ingest_target(self, company: str, target: str, attrs=None) -> int | None:
        """Upsert the whole broad->narrow chain for a target, linking parents.
        Returns the id of the most specific asset (or None if unparseable)."""
        chain = asset_chain(target)
        parent = None
        last = None
        for i, (kind, value) in enumerate(chain):
            a = attrs if i == len(chain) - 1 else None
            last = self.upsert_asset(company, kind, value, parent_id=parent, attrs=a)
            parent = last
        return last

    def assets(self, company: str | None = None, tag: str | None = None) -> list[dict]:
        with self._lock:
            if company:
                cid = self._db.execute(
                    "SELECT id FROM companies WHERE name=?", (company,)).fetchone()
                if not cid:
                    return []
                rows = self._db.execute(
                    "SELECT * FROM assets WHERE company_id=? ORDER BY kind,value",
                    (cid["id"],)).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM assets ORDER BY company_id,kind,value").fetchall()
        out = [self._asset(r) for r in rows]
        if tag:
            out = [a for a in out if tag in (a["attrs"].get("tags") or [])]
        return out

    def set_asset_tags(self, asset_id: int, tags: list[str]) -> bool:
        """Free-form grouping (e.g. "prod" vs "staging") so coverage and
        findings views can be filtered by it. Operator-set, like scope."""
        clean = sorted({str(t).strip()[:40] for t in (tags or []) if str(t).strip()})[:20]
        with self._lock:
            row = self._db.execute("SELECT attrs FROM assets WHERE id=?", (asset_id,)).fetchone()
            if not row:
                return False
            try:
                attrs = json.loads(row["attrs"] or "{}")
            except (ValueError, TypeError):
                attrs = {}
            attrs["tags"] = clean
            self._db.execute("UPDATE assets SET attrs=? WHERE id=?", (json.dumps(attrs), asset_id))
            self._db.commit()
        return True

    def all_tags(self, company: str | None = None) -> list[str]:
        tags: set[str] = set()
        for a in self.assets(company):
            tags.update(a["attrs"].get("tags") or [])
        return sorted(tags)

    @staticmethod
    def _asset(r: sqlite3.Row) -> dict:
        try:
            attrs = json.loads(r["attrs"] or "{}")
        except Exception:  # noqa: BLE001
            attrs = {}
        return {"id": r["id"], "company_id": r["company_id"], "kind": r["kind"],
                "value": r["value"], "parent_id": r["parent_id"], "attrs": attrs,
                "first_seen": r["first_seen"], "last_seen": r["last_seen"]}

    def import_assets(self, company: str, items: list[dict]) -> dict:
        """Bulk ingest known assets (ScopeSentry-style). Each item:
        {"kind": <asset kind>, "value": "...", "attrs": {...}} or just
        {"value": "..."} to auto-classify via the target chain."""
        added = 0
        for it in items or []:
            value = (it.get("value") or "").strip()
            if not value:
                continue
            kind = it.get("kind")
            if kind in ASSET_KINDS:
                self.upsert_asset(company, kind, value, attrs=it.get("attrs"))
            else:
                self.ingest_target(company, value, attrs=it.get("attrs"))
            added += 1
        return {"imported": added, "company": company}

    # -- exploration graph (per assessment) --------------------------------

    def add_node(self, assessment_id: str, kind: str, label: str,
                 data=None) -> int:
        if kind not in NODE_KINDS:
            raise ValueError(f"bad node kind: {kind}")
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO exploration_nodes(assessment_id,kind,label,data,created)"
                " VALUES(?,?,?,?,?)",
                (assessment_id, kind, (label or "")[:300],
                 json.dumps(data or {}), _now()))
            self._db.commit()
            return cur.lastrowid

    def add_edge(self, assessment_id: str, src: int, dst: int, rel: str) -> None:
        if rel not in EDGE_RELS:
            raise ValueError(f"bad edge rel: {rel}")
        with self._lock:
            self._db.execute(
                "INSERT INTO exploration_edges(assessment_id,src,dst,rel)"
                " VALUES(?,?,?,?)", (assessment_id, src, dst, rel))
            self._db.commit()

    def anchor(self, node_id: int, asset_id: int) -> None:
        if not asset_id:
            return
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO exploration_anchors(node_id,asset_id)"
                " VALUES(?,?)", (node_id, asset_id))
            self._db.commit()

    def exploration(self, assessment_id: str) -> dict:
        if not assessment_id or not _SAFE_ID.match(assessment_id):
            return {"nodes": [], "edges": []}
        with self._lock:
            nodes = self._db.execute(
                "SELECT n.*, GROUP_CONCAT(a.asset_id) anchors FROM exploration_nodes n "
                "LEFT JOIN exploration_anchors a ON a.node_id=n.id "
                "WHERE n.assessment_id=? GROUP BY n.id ORDER BY n.id",
                (assessment_id,)).fetchall()
            edges = self._db.execute(
                "SELECT src,dst,rel FROM exploration_edges WHERE assessment_id=?",
                (assessment_id,)).fetchall()
        out_nodes = []
        for r in nodes:
            try:
                data = json.loads(r["data"] or "{}")
            except Exception:  # noqa: BLE001
                data = {}
            out_nodes.append({
                "id": r["id"], "kind": r["kind"], "label": r["label"], "data": data,
                "anchors": [int(x) for x in (r["anchors"] or "").split(",") if x]})
        return {"nodes": out_nodes,
                "edges": [{"src": e["src"], "dst": e["dst"], "rel": e["rel"]}
                          for e in edges]}

    # -- structured findings ----------------------------------------------

    def add_finding(self, assessment_id: str, title: str, severity: str = "info",
                    vulnclass=None, confidence=None, evidence=None,
                    summary=None, asset_id=None, target=None) -> int:
        sev = severity if severity in SEVERITIES else "info"
        fp = _fingerprint(_service_of(target) or assessment_id, (title or "")[:300])
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO vuln_findings(assessment_id,asset_id,title,severity,"
                "vulnclass,confidence,evidence,summary,created,fp) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (assessment_id, asset_id, (title or "")[:300], sev, vulnclass,
                 confidence, (evidence or "")[:4000], (summary or "")[:2000], _now(), fp))
            new_id = cur.lastrowid
            self._bump_confirmation_locked(fp, assessment_id)
            self._db.commit()
            return new_id

    def _bump_confirmation_locked(self, fp: str, assessment_id: str) -> None:
        """Same host+title reappearing in a DIFFERENT assessment is an
        independent re-confirmation (a fresh run saw it again), not just a
        duplicate within one run — track how many times that's happened.

        A finding marked resolved goes back to pending, because it was not fixed
        or has returned. Every other decision stands."""
        row = self._db.execute(
            "SELECT confirmed_count, last_assessment_id FROM finding_triage WHERE fp=?",
            (fp,)).fetchone()
        if not row:
            self._db.execute(
                "INSERT INTO finding_triage(fp, status, updated, confirmed_count, last_assessment_id) "
                "VALUES(?, 'pending', ?, 1, ?)", (fp, _now(), assessment_id))
        elif row["last_assessment_id"] != assessment_id:
            self._db.execute(
                "UPDATE finding_triage SET confirmed_count=confirmed_count+1, "
                "last_assessment_id=? WHERE fp=?", (assessment_id, fp))
            self._db.execute(
                "UPDATE finding_triage SET status='pending', reopened=? "
                "WHERE fp=? AND status='resolved'", (_now(), fp))

    def findings(self, assessment_id: str | None = None) -> list[dict]:
        """One assessment's findings; without an id, every finding once per target.

        A merged finding is its latest sighting, plus when it was first and last
        seen and in which assessments (newest first).
        """
        if assessment_id and not _SAFE_ID.match(assessment_id):
            return []
        sql = ("SELECT f.*, COALESCE(t.status,'pending') AS status, COALESCE(t.note,'') AS note, "
               "COALESCE(t.confirmed_count,1) AS confirmed_count, "
               "COALESCE(t.reopened,'') AS reopened "
               "FROM vuln_findings f LEFT JOIN finding_triage t ON t.fp=f.fp ")
        with self._lock:
            if assessment_id:
                rows = self._db.execute(sql + "WHERE f.assessment_id=? ORDER BY f.id",
                                        (assessment_id,)).fetchall()
            else:
                rows = self._db.execute(sql + "ORDER BY f.created DESC, f.id DESC").fetchall()
        keys = ("id", "assessment_id", "asset_id", "title", "severity", "vulnclass",
                "confidence", "evidence", "summary", "created", "status", "note", "fp",
                "confirmed_count", "reopened")
        out: dict[object, dict] = {}
        for r in rows:
            # rows from before fingerprints have nothing to be matched on
            key = r["id"] if assessment_id or not r["fp"] else r["fp"]
            if key in out:                  # an earlier sighting of the same finding
                known = out[key]
                known["first_seen"] = r["created"]
                if r["assessment_id"] not in known["assessments"]:
                    known["assessments"].append(r["assessment_id"])
                continue
            where = (r["fp"] or "").split("|", 1)[0]
            out[key] = {**{k: r[k] for k in keys},
                        "target": "" if where == r["assessment_id"].lower() else where,
                        "first_seen": r["created"], "last_seen": r["created"],
                        "assessments": [r["assessment_id"]]}
        for d in out.values():
            d["confirmed_count"] = max(d["confirmed_count"] or 1, len(d["assessments"]))
            # independent re-confirmation across runs is stronger evidence than
            # a single pass, regardless of what confidence the run itself reported
            if d["confirmed_count"] >= 2:
                d["confidence"] = "high"
        rank = {s: i for i, s in enumerate(("critical", "high", "medium", "low"))}
        return sorted(out.values(), key=lambda d: rank.get(d["severity"], len(rank)))

    def diff(self, old_assessment_id: str, new_assessment_id: str) -> dict:
        """Compare two assessments' findings by fingerprint (host+title), so a
        re-run can show what's new, what got resolved, and what's unchanged —
        without the operator re-triaging from scratch each time."""
        old = {f["fp"] or f"{old_assessment_id}|{f['title']}": f
               for f in self.findings(old_assessment_id)}
        new = {f["fp"] or f"{new_assessment_id}|{f['title']}": f
               for f in self.findings(new_assessment_id)}
        return {
            "new": [new[k] for k in new if k not in old],
            "resolved": [old[k] for k in old if k not in new],
            "unchanged": [new[k] for k in new if k in old],
        }

    def set_finding_status(self, finding_id: int, status: str, note: str = "") -> bool:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        with self._lock:
            row = self._db.execute("SELECT fp,assessment_id,title FROM vuln_findings WHERE id=?",
                                   (finding_id,)).fetchone()
            if not row:
                return False
            fp = row["fp"]
            if not fp:                     # row predates fingerprints
                fp = f"{row['assessment_id']}|{row['title']}"
                self._db.execute("UPDATE vuln_findings SET fp=? WHERE id=?", (fp, finding_id))
            self._db.execute(
                "INSERT INTO finding_triage(fp,status,note,updated) VALUES(?,?,?,?) "
                "ON CONFLICT(fp) DO UPDATE SET status=excluded.status, note=excluded.note, "
                "updated=excluded.updated, reopened=''", (fp, status, note[:1000], _now()))
            self._db.commit()
        return True

    def findings_by_severity(self, assessment_id: str | None = None) -> dict:
        counts = {s: 0 for s in SEVERITIES}
        for f in self.findings(assessment_id):
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return counts

    # -- derive both graphs from an assessment's event stream --------------

    def _clear_assessment(self, assessment_id: str) -> None:
        with self._lock:
            ids = [r["id"] for r in self._db.execute(
                "SELECT id FROM exploration_nodes WHERE assessment_id=?",
                (assessment_id,))]
            if ids:
                self._db.execute(
                    "DELETE FROM exploration_anchors WHERE node_id IN (SELECT value FROM json_each(?))",
                    (json.dumps(ids),))
            self._db.execute(
                "DELETE FROM exploration_nodes WHERE assessment_id=?", (assessment_id,))
            self._db.execute(
                "DELETE FROM exploration_edges WHERE assessment_id=?", (assessment_id,))
            self._db.execute(
                "DELETE FROM vuln_findings WHERE assessment_id=?", (assessment_id,))
            self._db.commit()

    def _ensure_goal(self, assessment_id, target, objective, company, state) -> int:
        """Create the assessment's single goal node on first use; cache it in state."""
        if state.get("goal") is None:
            self.ensure_company(company)
            a = self.ingest_target(company, target)
            gid = self.add_node(assessment_id, "goal",
                                objective or target or "assessment", {"target": target})
            if a:
                self.anchor(gid, a)
            state["goal"] = gid
            state.setdefault("intents", {})
        return state["goal"]

    def apply_event(self, assessment_id, target, objective, company, ev, state) -> int:
        """Fold ONE recon event into both graphs, maintaining ``state``
        ({"goal": id, "intents": {name: id}}) across calls. Shared by the live
        writer and the finalize-time derivation so they can never drift."""
        k = ev.get("kind")
        if k in ("objective", "orchestration") and ev.get("name"):
            g = self._ensure_goal(assessment_id, target, objective, company, state)
            nm = ev["name"]
            if nm not in state["intents"]:
                nid = self.add_node(assessment_id, "intent", nm,
                                    {"focus": ev.get("focus", "")})
                self.add_edge(assessment_id, g, nid, "spawns")
                state["intents"][nm] = nid
        elif k == "observation" and ev.get("ok"):
            g = self._ensure_goal(assessment_id, target, objective, company, state)
            tgt = ev.get("target") or target
            # research/analyze hit external lookup URLs or offline data —
            # record the fact, but don't pollute the asset graph with them
            if ev.get("tool") in ("research", "analyze"):
                asset_id = None
            else:
                asset_id = self.ingest_target(company, tgt) if tgt else None
            fid = self.add_node(assessment_id, "fact",
                                f"{ev.get('tool', '?')}: {ev.get('summary', '')}"[:300],
                                {"tool": ev.get("tool"), "target": tgt,
                                 "detail": (ev.get("detail") or "")[:1500]})
            self.add_edge(assessment_id, g, fid, "yields")
            if asset_id:
                self.anchor(fid, asset_id)
            seen = state.setdefault("titles", set())
            place = tgt
            if ev.get("tool") not in _HOST_TOOLS:
                place = ev.get("address") or tgt
                # events from before addresses were recorded: assume the assessed service
                if "address" not in ev and _service_of(tgt) == _host_of(target):
                    place = target
            for found in derive({**ev, "target": _service_of(place)}):
                if (_service_of(place), found["title"]) in seen:
                    continue
                seen.add((_service_of(place), found["title"]))
                nid = self.add_node(assessment_id, "finding", found["title"],
                                    {"severity": found["severity"]})
                self.add_edge(assessment_id, fid, nid, "proves")
                if asset_id:
                    self.anchor(nid, asset_id)
                self.add_finding(assessment_id, asset_id=asset_id, target=place, **found)
            return len(derive(ev))
        elif k == "cve" and ev.get("count"):
            g = self._ensure_goal(assessment_id, target, objective, company, state)
            kev, exp = ev.get("kev", 0), ev.get("exploit", 0)
            sev = "high" if kev else ("medium" if exp else "low")
            top = ev.get("top") or []
            title = f"{ev.get('query', 'CVE match')} — {ev['count']} CVE(s)"
            asset_id = self.ingest_target(company, target)
            nid = self.add_node(assessment_id, "finding", title,
                                {"kev": kev, "exploit": exp, "cves": top})
            self.add_edge(assessment_id, g, nid, "proves")
            if asset_id:
                self.anchor(nid, asset_id)
            self.add_finding(
                assessment_id, title, severity=sev, vulnclass="known-cve",
                confidence=("high" if kev else "medium"), evidence=", ".join(top),
                summary=(f"{ev['count']} CVE candidate(s); "
                         f"{kev} KEV, {exp} with exploit refs"),
                asset_id=asset_id, target=target)
            return 1
        return 0

    def build_from_events(self, assessment_id: str, target: str, objective: str,
                          events: list[dict], company: str = "default") -> dict:
        """Derive the asset graph and this assessment's exploration graph from
        the recon event stream. Idempotent: replaces any prior derivation for
        this assessment. Detection-only — it reads observations, runs nothing.
        """
        if not assessment_id or not _SAFE_ID.match(assessment_id):
            return {"ok": False}
        try:
            self._clear_assessment(assessment_id)
            state: dict = {"goal": None, "intents": {}}
            # keep a goal node even for an empty run, for a stable exploration view
            self._ensure_goal(assessment_id, target, objective, company, state)
            for e in events:
                self.apply_event(assessment_id, target, objective, company, e, state)
            return {"ok": True, "goal": state["goal"], "intents": len(state["intents"])}
        except Exception:  # noqa: BLE001 — derivation must never crash a run
            log.exception("could not derive the graph for %s", assessment_id)
            return {"ok": False}

    def writer(self, assessment_id: str, target: str, objective: str,
               company: str = "default") -> "LiveGraphWriter":
        """A stateful sink that folds events into the graph AS THEY HAPPEN.
        Clears any prior derivation for this assessment, then each handled
        event updates the asset + exploration graphs live. Idempotent against
        a later build_from_events (which re-clears and rebuilds)."""
        self._clear_assessment(assessment_id)
        return LiveGraphWriter(self, assessment_id, target, objective, company)

    # -- coverage ----------------------------------------------------------

    def coverage(self, company: str) -> dict:
        """Assets in a company vs. those an assessment actually touched
        (i.e. anchored by at least one exploration node)."""
        with self._lock:
            crow = self._db.execute(
                "SELECT id FROM companies WHERE name=?", (company,)).fetchone()
            if not crow:
                return {"company": company, "total": 0, "tested": 0, "assets": []}
            cid = crow["id"]
            rows = self._db.execute(
                "SELECT a.*, "
                "(SELECT COUNT(*) FROM exploration_anchors an WHERE an.asset_id=a.id) hits "
                "FROM assets a WHERE a.company_id=? ORDER BY a.kind,a.value",
                (cid,)).fetchall()
        assets = []
        tested = 0
        for r in rows:
            d = self._asset(r)
            d["tested"] = r["hits"] > 0
            if d["tested"]:
                tested += 1
            assets.append(d)
        return {"company": company, "total": len(assets), "tested": tested,
                "percent": round(100 * tested / len(assets)) if assets else 0,
                "scope": self.scope(company), "assets": assets}


class LiveGraphWriter:
    """Feeds a LiveSession's event stream into a GraphStore during a run, so the
    asset + exploration graphs fill in live instead of only at finalize. Never
    raises into emit(): a write failure must not break the run."""

    def __init__(self, store: "GraphStore", assessment_id: str, target: str,
                 objective: str, company: str = "default"):
        self._s = store
        self.assessment_id = assessment_id
        self.target = target
        self.objective = objective
        self.company = company
        self._state: dict = {"goal": None, "intents": {}}

    def handle(self, ev: dict) -> int:
        try:
            return self._s.apply_event(self.assessment_id, self.target, self.objective,
                                       self.company, ev, self._state) or 0
        except Exception:  # noqa: BLE001
            return 0
