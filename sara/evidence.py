"""Append-only, timestamped evidence log (JSON Lines).

Every tool call, scope decision, and agent step is recorded so the run is
reproducible and reportable. Never deletes; one file per run.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


class EvidenceLog:
    def __init__(self, evidence_dir: str | os.PathLike, run_id: str | None = None):
        self.dir = Path(evidence_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = self.dir / f"run-{self.run_id}.jsonl"
        # concurrent orchestrator workers write here; serialize appends so JSONL
        # lines never interleave.
        self._lock = threading.Lock()
        self.record("run_start", {"run_id": self.run_id})

    def record(self, kind: str, data: dict) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "mono": round(time.monotonic(), 3),
            "kind": kind,
            **data,
        }
        line = json.dumps(entry, default=str) + "\n"
        with self._lock:
            with self.path.open("a") as fh:
                fh.write(line)

    # convenience wrappers
    def scope_decision(self, target, allowed, reason):
        self.record("scope_decision", {"target": target, "allowed": allowed, "reason": reason})

    def tool_call(self, tool, args):
        self.record("tool_call", {"tool": tool, "args": args})

    def tool_result(self, tool, target, ok, summary):
        self.record("tool_result", {"tool": tool, "target": target, "ok": ok, "summary": summary})

    def agent_step(self, n, content):
        self.record("agent_step", {"step": n, "content": content})

    def blocked(self, tool, target, reason):
        self.record("blocked", {"tool": tool, "target": target, "reason": reason})
