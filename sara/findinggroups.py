"""Findings grouping — group findings by vulnerability class or other criteria.

Provides aggregation, dedup-aware grouping, and severity-based rollup
for better reporting and triage views.

Operator-only: the agent has no tool to manage groups.
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from pathlib import Path

from .fsutil import atomic_write

_log = logging.getLogger("sara.findinggroups")

VULN_CLASS_ORDER = [
    "injection", "xss", "auth", "ssrf", "idor", "misconfig",
    "disclosure", "crypto", "cors", "redirect", "header",
    "takeover", "other",
]


class FindingGroups:
    """Group and aggregate findings by vuln class, target, severity, etc."""

    def __init__(self, path: str | Path | None = None):
        self._path = Path(path) if path else None
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._custom_groups: dict[str, dict] = self._load()

    def _load(self) -> dict:
        if self._path and self._path.exists():
            try:
                return json.loads(self._path.read_text())
            except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        return {}

    def _save(self) -> None:
        if self._path:
            atomic_write(self._path, json.dumps(self._custom_groups, indent=2))

    # -- auto grouping by vuln class ---------------------------------------

    def by_vuln_class(self, findings: list[dict]) -> dict[str, list[dict]]:
        groups: dict[str, list[dict]] = defaultdict(list)
        for f in findings:
            vc = (f.get("vulnclass") or "other").lower()
            groups[vc].append(f)
        ordered = {}
        for vc in VULN_CLASS_ORDER:
            if vc in groups:
                ordered[vc] = groups.pop(vc)
        for vc in sorted(groups):
            ordered[vc] = groups[vc]
        return ordered

    def by_severity(self, findings: list[dict]) -> dict[str, list[dict]]:
        order = ["critical", "high", "medium", "low", "info"]
        groups: dict[str, list[dict]] = defaultdict(list)
        for f in findings:
            sev = (f.get("severity") or "info").lower()
            groups[sev].append(f)
        return {s: groups[s] for s in order if s in groups}

    def by_target(self, findings: list[dict]) -> dict[str, list[dict]]:
        groups: dict[str, list[dict]] = defaultdict(list)
        for f in findings:
            t = f.get("target") or "unknown"
            groups[t].append(f)
        return dict(groups)

    def by_tool(self, findings: list[dict]) -> dict[str, list[dict]]:
        groups: dict[str, list[dict]] = defaultdict(list)
        for f in findings:
            t = f.get("tool") or "unknown"
            groups[t].append(f)
        return dict(groups)

    # -- severity rollup ---------------------------------------------------

    def severity_counts(self, findings: list[dict]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in findings:
            sev = (f.get("severity") or "info").lower()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def risk_score(self, findings: list[dict]) -> float:
        """Simple weighted risk score: critical=10, high=7, medium=4, low=1, info=0."""
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}
        return sum(weights.get((f.get("severity") or "info").lower(), 0) for f in findings)

    # -- custom groups (operator-defined) ----------------------------------

    def create_group(self, name: str, description: str = "",
                     filter_vulnclass: str = "",
                     filter_severity: str = "",
                     filter_target: str = "") -> dict:
        self._custom_groups[name] = {
            "name": name,
            "description": description,
            "filter_vulnclass": filter_vulnclass,
            "filter_severity": filter_severity,
            "filter_target": filter_target,
        }
        self._save()
        return self._custom_groups[name]

    def delete_group(self, name: str) -> bool:
        if name in self._custom_groups:
            del self._custom_groups[name]
            self._save()
            return True
        return False

    def apply_group(self, name: str, findings: list[dict]) -> list[dict]:
        g = self._custom_groups.get(name)
        if not g:
            return []
        result = findings
        if g.get("filter_vulnclass"):
            vc = g["filter_vulnclass"].lower()
            result = [f for f in result if (f.get("vulnclass") or "").lower() == vc]
        if g.get("filter_severity"):
            sev = g["filter_severity"].lower()
            result = [f for f in result if (f.get("severity") or "").lower() == sev]
        if g.get("filter_target"):
            t = g["filter_target"].lower()
            result = [f for f in result if t in (f.get("target") or "").lower()]
        return result

    def list_groups(self) -> list[dict]:
        return list(self._custom_groups.values())
