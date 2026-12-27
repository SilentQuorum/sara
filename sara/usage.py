"""Count model calls and tool runs for one assessment."""

from __future__ import annotations

import threading
import time
from collections import Counter

from .metrics import METRICS


class MeteredLLM:
    """Wraps a provider; everything except chat() passes straight through."""

    def __init__(self, llm):
        self._llm = llm
        self._lock = threading.Lock()
        self.calls, self.seconds, self.chars_in, self.chars_out = 0, 0.0, 0, 0

    def __getattr__(self, name):
        return getattr(self._llm, name)

    def chat(self, messages, tools=None):
        start = time.monotonic()
        backend = getattr(self._llm, "name", "unknown")
        try:
            reply = self._llm.chat(messages, tools=tools)
        except Exception:
            METRICS.observe("sara_llm_seconds", time.monotonic() - start,
                            backend=backend, outcome="error")
            raise
        METRICS.observe("sara_llm_seconds", time.monotonic() - start,
                        backend=backend, outcome="ok")
        with self._lock:
            self.calls += 1
            self.seconds += time.monotonic() - start
            self.chars_in += sum(len(str(m.get("content") or "")) for m in messages)
            self.chars_out += len(str(reply.get("content") or ""))
        return reply

    def summary(self, events: list[dict], available_tools: dict[str, bool] | None = None) -> dict:
        tools = Counter(e.get("tool") for e in events if e.get("kind") == "action")
        used = ", ".join(f"{name}×{n}" for name, n in tools.most_common()) or "none"
        text = (f"{self.calls} model call(s), {self.seconds:.0f}s in the model "
               f"(parallel calls add up), {self.chars_in:,} characters sent; "
               f"tools requested: {used}")
        unused = []
        if available_tools:
            installed = {n for n, ok in available_tools.items() if ok}
            unused = sorted(installed - set(tools))
            if unused:
                text += f"\ninstalled but never run this assessment: {', '.join(unused)}"
        return {"calls": self.calls, "seconds": round(self.seconds, 1),
                "chars_in": self.chars_in, "chars_out": self.chars_out, "tools": dict(tools),
                "unused_tools": unused, "text": text}
