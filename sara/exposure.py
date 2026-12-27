"""Findings derived directly from tool output.

No model is involved: what a scanner actually observed becomes a finding, so an
exposed file cannot go missing because a report writer left it out.
"""

from __future__ import annotations

import json
import re

_PATHS = {   # path -> (severity, what it may expose)
    "/.env": ("high", "environment file, often holding credentials"),
    "/.git/HEAD": ("high", "git repository, which can expose source and history"),
    "/.svn/entries": ("medium", "Subversion metadata"),
    "/config.php.bak": ("high", "configuration backup"),
    "/backup.zip": ("high", "backup archive"),
    "/actuator/env": ("high", "application environment endpoint"),
    "/phpinfo.php": ("medium", "PHP configuration page"),
    "/server-status": ("medium", "web server status page"),
    "/server-info": ("medium", "web server configuration page"),
    "/.DS_Store": ("low", "directory listing metadata"),
}
_PATH_HIT = re.compile(r'"path":\s*"([^"]+)",\s*"status":\s*200\b')


def _finding(title, severity, vulnclass, summary, evidence, confidence="medium"):
    return {"title": title, "severity": severity, "vulnclass": vulnclass,
            "summary": summary, "evidence": evidence, "confidence": confidence}


_ISSUE_TOOLS = {"webpolicy", "wellknown", "apispec", "mailsec", "dnsaudit", "takeover"}
_ISSUE = re.compile(r"^ISSUE \[(high|medium|low|info)\] (.+?): (.+)$", re.MULTILINE)


def derive(observation: dict) -> list[dict]:
    """Findings supported by one successful tool observation."""
    tool = observation.get("tool")
    detail = observation.get("detail") or ""
    summary = observation.get("summary") or ""
    target = observation.get("target") or ""
    out = []
    if tool == "app":
        for path in dict.fromkeys(_PATH_HIT.findall(detail)):
            if path in _PATHS:
                severity, what = _PATHS[path]
                out.append(_finding(
                    f"Exposed {path}", severity, "exposure",
                    f"{path} answered HTTP 200: {what}. Confirm the content before acting.",
                    f"GET {path} on {target} returned 200"))
    elif tool == "headers":
        m = re.search(r"missing: ([^;\n]+)", summary)
        if m and m.group(1).strip() != "none":
            out.append(_finding(
                "Missing HTTP security headers", "low", "misconfiguration",
                f"Not sent: {m.group(1).strip()}.", summary, "high"))
    elif tool == "tls" and "WEAK:" in summary:
        out.append(_finding("Weak TLS configuration", "medium", "misconfiguration",
                            summary.split("WEAK:", 1)[1].strip(), summary, "high"))
    elif tool in _ISSUE_TOOLS:
        for severity, title, why in _ISSUE.findall(detail):
            out.append(_finding(title, severity, "misconfiguration", why, f"{tool} on {target}", "high"))
    elif tool == "nuclei":
        for line in detail.splitlines():
            if not line.startswith("{"):
                continue
            try:
                hit = json.loads(line)
                info = hit["info"]
                name, severity = info["name"], info["severity"]
            except (ValueError, KeyError, TypeError):
                continue
            out.append(_finding(str(name), str(severity), str(hit.get("template-id") or "nuclei"),
                                f"nuclei template match at {hit.get('matched-at', target)}",
                                str(hit.get("matched-at") or "")))
    return out


def report_section(observations: list[dict]) -> str:
    """Markdown table of every derived finding, most severe first."""
    order = ("critical", "high", "medium", "low", "info")
    found = {}
    for obs in observations:
        for f in derive(obs):
            found.setdefault((obs.get("target"), f["title"]), f)
    if not found:
        return ""
    rank = lambda f: order.index(f["severity"]) if f["severity"] in order else len(order)
    cell = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
    rows = [f"| {f['severity']} | {cell(f['title'])} | {cell(f['evidence'])[:160]} |"
            for f in sorted(found.values(), key=rank)]
    return "\n".join(["## Findings from tool evidence", "",
                      "_Listed directly from scanner output, not written by the model._", "",
                      "| Severity | Finding | Evidence |", "|---|---|---|", *rows])
