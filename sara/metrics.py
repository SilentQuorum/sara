"""In-process metrics: counters and histograms, rendered in the Prometheus text
format or as a JSON snapshot for the dashboard.

Labels must stay low-cardinality and non-sensitive: tool names, outcomes and
route names are fine; targets, URLs, findings and free text never go in here.
"""

from __future__ import annotations

import threading
import time
from bisect import bisect_left

BUCKETS = (0.05, 0.25, 1, 5, 15, 60, 300, 1800)

HELP = {
    "sara_http_requests_total": "Dashboard requests by method, route and status.",
    "sara_http_request_seconds": "Dashboard request latency.",
    "sara_http_rejected_total": "Requests refused before routing, by status.",
    "sara_tool_seconds": "Tool execution time by tool and outcome.",
    "sara_tool_refused_total": "Tool calls refused, by tool and reason (scope or policy).",
    "sara_tool_cache_hits_total": "Tool calls answered from the result cache.",
    "sara_llm_seconds": "Model call time by backend and outcome.",
    "sara_llm_failovers_total": "Model calls answered by a fallback backend.",
    "sara_run_seconds": "Assessment duration by mode and final status.",
    "sara_findings_total": "Findings added to the graph.",
    "sara_enrich_assets_total": "Assets handled by background enrichment, by result.",
    "sara_enrich_seconds": "Background enrichment pass duration.",
}


def _escape(value) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(pairs) -> str:
    return "{" + ",".join(f'{k}="{_escape(v)}"' for k, v in pairs) + "}" if pairs else ""


class Metrics:
    def __init__(self):
        self._lock = threading.Lock()
        self._counters: dict[tuple, float] = {}
        self._histograms: dict[tuple, dict] = {}
        self.started = time.time()

    def inc(self, name: str, value: float = 1, **labels) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + value

    def observe(self, name: str, seconds: float, **labels) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            h = self._histograms.setdefault(
                key, {"count": 0, "sum": 0.0, "buckets": [0] * (len(BUCKETS) + 1)})
            h["count"] += 1
            h["sum"] += seconds
            h["buckets"][bisect_left(BUCKETS, seconds)] += 1

    def _copy(self):
        with self._lock:
            return (sorted(self._counters.items()),
                    sorted((k, {**h, "buckets": list(h["buckets"])})
                           for k, h in self._histograms.items()))

    def render(self, gauges: dict[str, float] | None = None) -> str:
        counters, histograms = self._copy()
        out: list[str] = []
        seen: set[str] = set()

        def header(name: str, kind: str) -> None:
            if name not in seen:
                seen.add(name)
                if name in HELP:
                    out.append(f"# HELP {name} {HELP[name]}")
                out.append(f"# TYPE {name} {kind}")

        for name, value in sorted((gauges or {}).items()):
            header(name, "gauge")
            out.append(f"{name} {value:g}")
        for (name, labels), value in counters:
            header(name, "counter")
            out.append(f"{name}{_labels(labels)} {value:.15g}")
        for (name, labels), h in histograms:
            header(name, "histogram")
            running = 0
            for bound, n in zip((*BUCKETS, "+Inf"), h["buckets"]):
                running += n
                out.append(f"{name}_bucket{_labels((*labels, ('le', bound)))} {running}")
            out.append(f"{name}_sum{_labels(labels)} {h['sum']:.6f}")
            out.append(f"{name}_count{_labels(labels)} {h['count']}")
        return "\n".join(out) + "\n"

    def snapshot(self) -> dict:
        counters, histograms = self._copy()
        return {
            "uptime_seconds": round(time.time() - self.started),
            "counters": [{"name": n, "labels": dict(l), "value": v} for (n, l), v in counters],
            "timings": [{"name": n, "labels": dict(l), "count": h["count"],
                         "total_seconds": round(h["sum"], 3),
                         "avg_seconds": round(h["sum"] / h["count"], 3)}
                        for (n, l), h in histograms],
        }


METRICS = Metrics()
