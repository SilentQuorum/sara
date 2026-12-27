"""OWASP ZAP passive baseline wrapper."""

from __future__ import annotations

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "zap-baseline.py"
INSTALL = "Install OWASP ZAP and ensure zap-baseline.py is on PATH"


def run(target: str, timeout: int = 600) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("zap", target, BINARY, INSTALL)
    url = target if "://" in target else "https://" + target
    argv = [BINARY, "-t", url, "-m", "1", "-I"]
    rc, out, err = run_cmd(argv, timeout=timeout)
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return ToolResult(
        tool="zap",
        target=target,
        ok=rc in (0, 1, 2),
        summary=f"ZAP passive baseline completed for {url}",
        data={"lines": lines[:500]},
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "zap",
        "description": "Run OWASP ZAP's passive baseline scan against an authorized web URL; no active attack mode.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "HTTP(S) URL or host (must be in scope)."},
            },
            "required": ["target"],
        },
    },
}
