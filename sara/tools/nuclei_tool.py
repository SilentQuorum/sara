"""nuclei (ProjectDiscovery) wrapper — template-based vuln/misconfig checks.

Defaults to info/low/medium/high/critical detection templates. This is
detection, not exploitation.
"""

from __future__ import annotations

import json

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "nuclei"
INSTALL = "brew install nuclei  (ProjectDiscovery; or: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"


# Detection-focused template set: exposures, misconfig, tech fingerprinting,
# takeovers, CVE *detection*, and network/ssl/dns checks. This
# is far faster than scanning all ~14k templates and keeps nuclei on the
# detection side. Default-login (credential guessing), intrusive/DoS/injection/OAST tags are excluded so no
# exploit payloads or out-of-band callbacks are sent.
TEMPLATE_DIRS = [
    "http/exposures", "http/misconfiguration", "http/technologies",
    "http/takeovers", "http/cves",
    "network", "ssl", "dns",
]
EXCLUDE_TAGS = "default-login,intrusive,dos,fuzz,brute-force,sqli,xss,rce,lfi,ssrf,injection,oast"


def run(target: str, severity: str = "low,medium,high,critical", timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("nuclei", target, BINARY, INSTALL)
    argv = [
        BINARY, "-u", target, "-silent", "-jsonl",
        "-severity", severity, "-no-color",
        "-exclude-tags", EXCLUDE_TAGS, "-timeout", "10", "-retries", "1",
    ]
    for d in TEMPLATE_DIRS:
        argv += ["-t", d]
    rc, out, err = run_cmd(argv, timeout=timeout)
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                f = json.loads(line)
                info = f.get("info", {})
                findings.append({
                    "template": f.get("template-id"),
                    "name": info.get("name"),
                    "severity": info.get("severity"),
                    "matched": f.get("matched-at"),
                })
            except json.JSONDecodeError:
                pass
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.get("severity", "?")] = by_sev.get(f.get("severity", "?"), 0) + 1
    summary = (
        f"{len(findings)} finding(s)"
        + (f" by severity {by_sev}" if findings else " (nothing matched)")
    )
    return ToolResult(
        tool="nuclei",
        target=target,
        ok=(rc == 0),
        summary=summary,
        data={"findings": findings},
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "nuclei",
        "description": (
            "Run template-based vulnerability and misconfiguration DETECTION "
            "against an authorized URL. Reports findings; does not exploit."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL/host (must be in scope)."},
                "severity": {
                    "type": "string",
                    "description": "Comma list: info,low,medium,high,critical",
                },
            },
            "required": ["target"],
        },
    },
}
