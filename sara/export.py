"""Export findings as CSV, Markdown or JSON."""

from __future__ import annotations

import csv
import io
import json

FIELDS = ("severity", "status", "title", "vulnclass", "confidence", "summary",
          "evidence", "assessment_id", "created", "target", "first_seen", "last_seen",
          "confirmed_count", "reopened")


def _csv_cell(value) -> str:
    text = str(value or "")
    # Evidence comes from the target; stop spreadsheets treating it as a formula.
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def export(findings: list[dict], fmt: str) -> tuple[bytes, str, str]:
    """Return (body, content_type, filename). Raises ValueError on a bad format."""
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(FIELDS)
        writer.writerows([_csv_cell(f.get(k)) for k in FIELDS] for f in findings)
        return buf.getvalue().encode(), "text/csv; charset=utf-8", "findings.csv"
    if fmt == "json":
        return json.dumps(findings, indent=2).encode(), "application/json", "findings.json"
    if fmt == "md":
        lines = ["# Findings", ""]
        for f in findings:
            lines += [f"## [{f['severity']}] {f['title']}", "",
                      f"- Status: {f['status']}", f"- Class: {f.get('vulnclass') or '-'}",
                      f"- Target: {f.get('target') or '-'}",
                      f"- Assessment: {f.get('assessment_id') or '-'}",
                      f"- First seen: {f.get('first_seen') or '-'}",
                      f"- Last seen: {f.get('last_seen') or '-'}",
                      f"- Assessments that saw it: {f.get('confirmed_count') or 1}",
                      *([f"- Came back after being resolved: {f['reopened']}"] if f.get("reopened") else []),
                      "",
                      f.get("summary") or "", ""]
            if f.get("evidence"):
                lines += ["```", str(f["evidence"]).replace("```", "'''"), "```", ""]
        return "\n".join(lines).encode(), "text/markdown; charset=utf-8", "findings.md"
    raise ValueError("format must be csv, md or json")
