"""httpx (ProjectDiscovery) wrapper — HTTP service fingerprinting."""

from __future__ import annotations

import json

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "httpx"
INSTALL = "brew install httpx  (ProjectDiscovery; or: go install github.com/projectdiscovery/httpx/cmd/httpx@latest)"


def run(target: str, timeout: int = 90) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("httpx", target, BINARY, INSTALL)
    argv = [
        BINARY, "-u", target, "-silent", "-json",
        "-status-code", "-title", "-tech-detect", "-server", "-no-color",
    ]
    rc, out, err = run_cmd(argv, timeout=timeout)
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    if rows:
        r = rows[0]
        summary = (
            f"status={r.get('status_code')} title={r.get('title')!r} "
            f"server={r.get('webserver')!r} tech={r.get('tech') or r.get('technologies')}"
        )
    else:
        summary = "no HTTP response parsed (host may not serve HTTP, or httpx found nothing)"
    return ToolResult(
        tool="httpx",
        target=target,
        ok=(rc == 0 and bool(rows)),
        summary=summary,
        data={"rows": rows},
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "httpx",
        "description": (
            "Probe an authorized host/URL over HTTP(S): status code, page "
            "title, web server, and detected technologies."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or URL (must be in scope)."},
            },
            "required": ["target"],
        },
    },
}
