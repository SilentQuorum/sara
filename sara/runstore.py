"""Per-assessment run store — one folder per assessment, so every run is
traceable on its own instead of overwriting a single live report.

Each assessment gets ``runs/<id>/`` holding:
  - ``meta.json``   target, provider, model, mode, start/end, status, notes, tallies
  - ``report.md``   the final consolidated report
  - ``events.jsonl`` the full event history for that run (one JSON object/line)

A new assessment never clobbers an older one: the id carries a UTC timestamp,
so prior reports stay on disk and can be listed, reopened and compared.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

_SAFE_ID = re.compile(r"^[0-9]{8}-[0-9]{6}_[A-Za-z0-9._-]{1,60}$")


def _slug(target: str) -> str:
    s = target or "target"
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)   # drop scheme
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s)
    return s.strip("_.")[:60] or "target"


class RunStore:
    def __init__(self, base: Path):
        self.base = Path(base)
        self.base.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------

    def start(self, target: str, provider: str, model: str, mode: str) -> str:
        """Open a fresh assessment record and return its id."""
        rid = (datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
               + "_" + _slug(target))
        with self._lock:
            d = self.base / rid
            d.mkdir(parents=True, exist_ok=True)
            meta = {
                "id": rid, "target": target, "provider": provider,
                "model": model or "", "mode": mode,
                "started": datetime.now(timezone.utc).isoformat(),
                "ended": None, "status": "running", "notes": [],
            }
            (d / "meta.json").write_text(json.dumps(meta, indent=2))
        return rid

    def finalize(self, rid: str, report: str, events: list[dict],
                 status: str = "done", notes: list[str] | None = None) -> None:
        """Persist the final report, event log and closing metadata."""
        if not rid or not _SAFE_ID.match(rid):
            return
        with self._lock:
            d = self.base / rid
            d.mkdir(parents=True, exist_ok=True)
            try:
                (d / "report.md").write_text(report or "")
                with (d / "events.jsonl").open("w") as f:
                    for e in events:
                        f.write(json.dumps(e, default=str) + "\n")
                mp = d / "meta.json"
                meta = json.loads(mp.read_text()) if mp.exists() else {"id": rid}
                meta["ended"] = datetime.now(timezone.utc).isoformat()
                meta["status"] = status
                meta["notes"] = list(notes or [])
                meta["report_bytes"] = len(report or "")
                meta["event_count"] = len(events)
                meta["findings"] = _tally(events)
                mp.write_text(json.dumps(meta, indent=2))
            except Exception:  # noqa: BLE001 — persistence must never crash a run  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass

    # -- read --------------------------------------------------------------

    def list(self) -> list[dict]:
        out = []
        for mp in self.base.glob("*/meta.json"):
            try:
                out.append(json.loads(mp.read_text()))
            except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        out.sort(key=lambda m: m.get("started") or "", reverse=True)
        return out

    def get(self, rid: str) -> dict | None:
        if not rid or not _SAFE_ID.match(rid):
            return None
        d = self.base / rid
        mp = d / "meta.json"
        if not mp.exists():
            return None
        try:
            meta = json.loads(mp.read_text())
        except Exception:  # noqa: BLE001
            return None
        rp = d / "report.md"
        report = rp.read_text() if rp.exists() else ""
        return {"meta": meta, "report": report}


def _tally(events: list[dict]) -> dict:
    """Quick counts for the history list: observations and plan-of-action size."""
    obs = sum(1 for e in events if e.get("kind") == "observation")
    ok = sum(1 for e in events if e.get("kind") == "observation" and e.get("ok"))
    poa = 0
    for e in events:
        if e.get("kind") == "plan_of_action":
            poa = e.get("count", 0)
    return {"observations": obs, "ok": ok, "plan_of_action": poa}
