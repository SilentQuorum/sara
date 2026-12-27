"""LLM call recording — full capture of every LLM request/response.

Records every LLM call with prompt, response, model, tokens, latency and
assessment context for post-hoc inspection and debugging. Stored as NDJSON
in the data directory. Operator-only viewing.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("sara.llmrecord")


class LLMRecorder:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._enabled = True
        self._records: list[dict] = []
        self._file = self.data_dir / "llm_calls.jsonl"
        try:
            for line in self._file.read_text().splitlines()[-1000:]:
                self._records.append(json.loads(line))
        except (OSError, ValueError):
            pass

    @property
    def enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled

    def record(self, model: str, prompt: str, response: str,
               tokens_in: int = 0, tokens_out: int = 0,
               latency_ms: float = 0, assessment_id: str = "",
               provider: str = "", error: str = "") -> dict | None:
        if not self._enabled:
            return None
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "model": model or "",
            "provider": provider or "",
            "assessment_id": assessment_id or "",
            "prompt_chars": len(prompt or ""),
            "response_chars": len(response or ""),
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "latency_ms": round(latency_ms, 1),
            "error": error or "",
            "prompt_preview": (prompt or "")[:500],
            "response_preview": (response or "")[:500],
        }
        with self._lock:
            self._records.append(rec)
            try:
                with self._file.open("a") as f:
                    f.write(json.dumps(rec, default=str) + "\n")
            except OSError:
                pass
        return rec

    def list(self, assessment_id: str = "", limit: int = 50) -> list[dict]:
        with self._lock:
            recs = list(self._records)
        if assessment_id:
            recs = [r for r in recs if r.get("assessment_id") == assessment_id]
        return recs[-limit:]

    def stats(self) -> dict:
        with self._lock:
            total = len(self._records)
            tokens_in = sum(r.get("tokens_in", 0) for r in self._records)
            tokens_out = sum(r.get("tokens_out", 0) for r in self._records)
            errors = sum(1 for r in self._records if r.get("error"))
            avg_latency = (sum(r.get("latency_ms", 0) for r in self._records) / total) if total else 0
        return {
            "enabled": self._enabled,
            "total_calls": total,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "errors": errors,
            "avg_latency_ms": round(avg_latency, 1),
        }

    def clear(self) -> int:
        with self._lock:
            n = len(self._records)
            self._records = []
        return n


class RecordingLLM:
    """Wraps a provider and records each chat() call. Everything else passes through."""

    def __init__(self, llm, recorder: LLMRecorder, provider: str = "", model: str = "",
                 run_id=None):
        self._llm, self._recorder = llm, recorder
        self._provider, self._model = provider, model
        self._run_id = run_id or (lambda: "")

    def __getattr__(self, name):
        return getattr(self._llm, name)

    def _record(self, messages, started: float, response: str = "", error: str = "") -> None:
        # the newest message is what changed since the previous call
        prompt = str(messages[-1].get("content") or "") if messages else ""
        self._recorder.record(
            self._model or getattr(self._llm, "model", ""), prompt, response,
            latency_ms=(time.monotonic() - started) * 1000,
            assessment_id=self._run_id() or "", provider=self._provider, error=error)

    def chat(self, messages, tools=None):
        started = time.monotonic()
        try:
            reply = self._llm.chat(messages, tools=tools)
        except Exception as e:
            self._record(messages, started, error=str(e)[:500])
            raise
        calls = ", ".join(str(c.get("function", {}).get("name", ""))
                          for c in reply.get("tool_calls") or [])
        text = str(reply.get("content") or "")
        self._record(messages, started, f"{text} [tools: {calls}]" if calls else text)
        return reply
