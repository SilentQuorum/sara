"""Deliverable report generator — polished pentest report from exploration graph.

Generates a professional Markdown report from the graph store's findings,
assets, and assessment metadata. Supports summary, per-finding detail,
and CSV export formats.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import datetime, timezone

log = logging.getLogger("sara.report")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_REPORT_HEADER = """\
# Penetration Test Report

**Generated:** {date}
**Target:** {target}
**Assessment ID:** {assessment_id}
**Mode:** {mode}
**Provider:** {provider}

---

## Executive Summary

{summary}

---

"""

_FINDING_TEMPLATE = """\
### {index}. {title}

| Field | Value |
|-------|-------|
| Severity | **{severity}** |
| Target | `{target}` |
| Tool | {tool} |
| Discovered | {ts} |

**Details:**

{detail}

{remediation}

---

"""


def _severity_key(f: dict) -> tuple:
    sev = (f.get("severity") or f.get("ok", "info"))
    if isinstance(sev, bool):
        sev = "info" if sev else "high"
    return (_SEVERITY_ORDER.get(str(sev).lower(), 4), f.get("ts", ""))


class ReportGenerator:
    def __init__(self, graph_store=None, db_store=None):
        self._graph = graph_store
        self._db = db_store

    def generate(self, assessment_id: str = "", target: str = "",
                 format: str = "markdown") -> str:
        findings = self._gather_findings(assessment_id)
        meta = self._gather_meta(assessment_id)

        if format == "csv":
            return self._to_csv(findings)
        elif format == "summary":
            return self._to_summary(findings, meta, target)
        else:
            return self._to_markdown(findings, meta, target)

    def _gather_findings(self, assessment_id: str) -> list[dict]:
        findings = []
        if self._graph:
            try:
                raw = self._graph.findings(severity=None, status=None, limit=500)
                findings = raw if isinstance(raw, list) else []
            except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        if not findings and self._db and assessment_id:
            try:
                findings = self._db.findings(assessment_id)
            except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        findings.sort(key=_severity_key)
        return findings

    def _gather_meta(self, assessment_id: str) -> dict:
        if self._db and assessment_id:
            try:
                rec = self._db.get(assessment_id)
                if rec:
                    return rec.get("meta", {})
            except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        return {}

    def _to_markdown(self, findings: list[dict], meta: dict, target: str) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        total = len(findings)
        by_sev = {}
        for f in findings:
            sev = self._get_severity(f)
            by_sev[sev] = by_sev.get(sev, 0) + 1

        summary_parts = [f"**{total} findings** discovered during this assessment."]
        for sev in ("critical", "high", "medium", "low", "info"):
            if by_sev.get(sev):
                summary_parts.append(f"- {sev.capitalize()}: {by_sev[sev]}")

        report = _REPORT_HEADER.format(
            date=now,
            target=target or meta.get("target", "N/A"),
            assessment_id=meta.get("id", "N/A"),
            mode=meta.get("mode", "N/A"),
            provider=meta.get("provider", "N/A"),
            summary="\n".join(summary_parts),
        )

        report += "## Detailed Findings\n\n"
        for i, f in enumerate(findings, 1):
            title = f.get("summary") or f.get("title") or "Untitled Finding"
            detail = f.get("detail") or f.get("description") or "No details available."
            sev = self._get_severity(f)
            remediation = ""
            if f.get("remediation"):
                remediation = f"**Remediation:** {f['remediation']}"

            report += _FINDING_TEMPLATE.format(
                index=i,
                title=title,
                severity=sev.capitalize(),
                target=f.get("target", "N/A"),
                tool=f.get("tool", "N/A"),
                ts=f.get("ts", "N/A"),
                detail=detail,
                remediation=remediation,
            )

        report += self._asset_summary()
        return report

    def _to_summary(self, findings: list[dict], meta: dict, target: str) -> str:
        total = len(findings)
        by_sev = {}
        for f in findings:
            sev = self._get_severity(f)
            by_sev[sev] = by_sev.get(sev, 0) + 1

        lines = [
            f"# Assessment Summary — {target or meta.get('target', 'N/A')}",
            "",
            f"**Total findings:** {total}",
            "",
        ]
        for sev in ("critical", "high", "medium", "low", "info"):
            if by_sev.get(sev):
                lines.append(f"- {sev.capitalize()}: {by_sev[sev]}")
        lines.append("")
        lines.append("## Top Findings")
        lines.append("")
        for f in findings[:10]:
            sev = self._get_severity(f)
            title = f.get("summary") or f.get("title") or "Untitled"
            lines.append(f"- **[{sev.upper()}]** {title} — `{f.get('target', 'N/A')}`")

        return "\n".join(lines)

    def _to_csv(self, findings: list[dict]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["severity", "title", "target", "tool", "detail", "ts"])
        for f in findings:
            writer.writerow([
                self._get_severity(f),
                f.get("summary") or f.get("title", ""),
                f.get("target", ""),
                f.get("tool", ""),
                (f.get("detail") or "")[:500],
                f.get("ts", ""),
            ])
        return buf.getvalue()

    def _asset_summary(self) -> str:
        if not self._graph:
            return ""
        try:
            assets = self._graph.assets(limit=200)
            if not assets:
                return ""
            lines = ["\n## Asset Inventory\n"]
            by_type = {}
            for a in assets:
                t = a.get("type", "unknown")
                by_type.setdefault(t, []).append(a)
            for atype, items in sorted(by_type.items()):
                lines.append(f"\n### {atype.capitalize()} ({len(items)})\n")
                for item in items[:20]:
                    lines.append(f"- `{item.get('value', 'N/A')}`")
            return "\n".join(lines) + "\n"
        except Exception:
            return ""

    @staticmethod
    def _get_severity(f: dict) -> str:
        sev = f.get("severity") or f.get("ok", "info")
        if isinstance(sev, bool):
            return "info" if sev else "high"
        return str(sev).lower()
