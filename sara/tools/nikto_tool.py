"""Nikto wrapper — web server misconfiguration & known-file detection.

Nikto is an assessment scanner: it checks an authorized web server for
interesting/outdated files, server misconfigurations and information
disclosure, and reports them. Like nuclei, it DETECTS and reports — it does
not exploit.

To stay strictly on the detection side, the tuning is pinned to the
detection-only categories and the attack categories are never enabled:
    1 = interesting files / seen in logs
    2 = misconfiguration / default files
    3 = information disclosure
    b = software identification
Explicitly EXCLUDED: 4 injection (XSS/HTML), 6 denial of service,
8 command execution, 9 SQL injection, c remote source inclusion.
"""

from __future__ import annotations

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "nikto"
INSTALL = "brew install nikto"
# detection-only tuning (see module docstring); attack categories never set.
TUNING = "123b"


def run(target: str, timeout: int = 240) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("nikto", target, BINARY, INSTALL)
    url = target if "://" in target else "http://" + target
    argv = [
        BINARY, "-h", url, "-Tuning", TUNING,
        "-nointeractive", "-ask", "no", "-nossl" if url.startswith("http://") else "-ssl",
        "-maxtime", f"{max(30, timeout - 30)}s", "-Display", "V",
    ]
    rc, out, err = run_cmd(argv, timeout=timeout)
    # Nikto prefixes findings with "+ ".
    findings = [l.strip()[2:].strip() for l in out.splitlines()
                if l.strip().startswith("+ ") and "Target IP" not in l and "Start Time" not in l]
    findings = [f for f in findings if f and not f.startswith(("Server:", "Target"))]
    ran = ("host(s) tested" in out.lower()) or ("items checked" in out.lower()) or bool(findings)
    return ToolResult(
        "nikto", target, ran,
        f"nikto: {len(findings)} finding(s) [tuning={TUNING}, detection-only]",
        data={"tuning": TUNING, "findings": findings[:200]}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "nikto",
        "description": ("Scan an in-scope web server for interesting/outdated files, "
                        "misconfigurations and information disclosure. Detection-only tuning "
                        "(no injection, DoS, command-execution or SQLi probes). Can be slow."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host or URL (in scope)."}},
            "required": ["target"],
        },
    },
}
