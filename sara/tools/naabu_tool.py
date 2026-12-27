"""naabu wrapper (ProjectDiscovery) — fast port discovery.

Finds open TCP ports on an authorized host. A port scan is enumeration: it
reports what is listening, it does not attack the services. Complements nmap
(naabu is faster for wide sweeps; nmap does deeper service/version work).
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "naabu"
INSTALL = "brew install naabu  (or: go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest)"


def _host(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    return t.split("/")[0]


def run(target: str, top_ports: int = 100, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("naabu", target, BINARY, INSTALL)
    host = _host(target)
    tp = max(1, min(int(top_ports or 100), 1000))
    # connect scan (no root needed), silent JSON lines.
    rc, out, err = run_cmd([BINARY, "-host", host, "-top-ports", str(tp),
                            "-silent", "-json"], timeout=timeout)
    ports = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                ports.append(json.loads(line).get("port"))
            except json.JSONDecodeError:
                pass
    ports = sorted({p for p in ports if p})
    return ToolResult(
        "naabu", host, rc == 0,
        f"{len(ports)} open port(s): {', '.join(map(str, ports)) or 'none in top ' + str(tp)}",
        data={"ports": ports, "top_ports": tp}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "naabu",
        "description": ("Fast TCP port discovery on an in-scope host (naabu). Reports which ports "
                        "are open — enumeration only, no service attacks. Use nmap for deeper "
                        "service/version detail on the ports it finds."),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP (in scope)."},
                "top_ports": {"type": "integer", "description": "How many top ports to scan (default 100, max 1000)."},
            },
            "required": ["target"],
        },
    },
}
