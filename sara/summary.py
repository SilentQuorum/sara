"""A short, non-technical executive summary, built only from structured
findings already triaged by the operator — not a second model call. That
makes it instant, and it can never say something the operator's own triage
decisions disagree with (a model paraphrase of the full report could).
"""

from __future__ import annotations

from collections import Counter

_ORDER = ("critical", "high", "medium", "low", "info")
_CLOSED = {"resolved", "false_positive", "ignored", "duplicate", "risk_accepted"}


def _rank(f: dict) -> int:
    return _ORDER.index(f["severity"]) if f["severity"] in _ORDER else len(_ORDER)


def exec_summary(findings: list[dict], target: str, status: str) -> str:
    lines = [f"# Executive Summary — {target}", "", f"Assessment status: **{status}**.", ""]
    if not findings:
        lines.append("No structured findings were recorded for this assessment.")
        return "\n".join(lines)

    counts = Counter(f["severity"] for f in findings)
    open_findings = [f for f in findings if f["status"] not in _CLOSED]
    resolved = [f for f in findings if f["status"] in _CLOSED]

    breakdown = ", ".join(f"{counts[s]} {s}" for s in _ORDER if counts.get(s))
    lines.append(f"**{len(findings)} finding(s)** recorded: {breakdown}.")
    if resolved:
        lines.append(f"{len(resolved)} already triaged as resolved, accepted, or a false positive.")

    top = sorted(open_findings, key=_rank)[:5]
    if top:
        lines += ["", "## Top open items", ""]
        for f in top:
            confirmed = f" (confirmed independently {f['confirmed_count']}× across runs)" \
                if f.get("confirmed_count", 1) > 1 else ""
            summary = f" — {f['summary']}" if f.get("summary") else ""
            lines.append(f"- **[{f['severity']}]** {f['title']}{confirmed}{summary}")
    elif counts:
        lines.append("\nEverything found has already been triaged as closed.")

    return "\n".join(lines)
