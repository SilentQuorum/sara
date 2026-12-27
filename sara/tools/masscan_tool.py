"""masscan wrapper — high-speed TCP port discovery.

Very fast asynchronous port scanner for sweeping an authorized host/range. Like
nmap/naabu it is enumeration — it reports which ports are open, it does not
attack the services. masscan uses raw sockets and normally needs root; without
it the scan degrades to a clear error (use naabu/nmap, which work unprivileged).
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "masscan"
INSTALL = "brew install masscan"


def _host(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    return t.split("/")[0].split(":")[0]


def run(target: str, ports: str = "1-1024", rate: int = 1000, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("masscan", target, BINARY, INSTALL)
    host = _host(target)
    # constrain inputs; list output to stdout.
    ports = re.sub(r"[^0-9,\-]", "", str(ports)) or "1-1024"
    rate = max(100, min(int(rate or 1000), 10000))
    rc, out, err = run_cmd([BINARY, host, "-p", ports, "--rate", str(rate), "-oL", "-"],
                           timeout=timeout)
    open_ports = sorted({int(m) for m in re.findall(r"^open tcp (\d+)", out, re.M)})
    blob = (out + err).lower()
    if not open_ports and ("permission" in blob or "root" in blob or "privile" in blob):
        return ToolResult("masscan", host, False,
                          "masscan needs root for raw sockets on this host — run it privileged, "
                          "or use naabu/nmap (unprivileged). No ports read.", raw=(out or err)[:2000])
    return ToolResult(
        "masscan", host, rc == 0,
        f"{len(open_ports)} open port(s) [{ports} @ {rate}/s]: "
        f"{', '.join(map(str, open_ports)) or 'none'}",
        data={"ports": open_ports, "scanned": ports, "rate": rate}, raw=(out or err)[:8000],
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "masscan",
        "description": ("High-speed TCP port discovery on an in-scope host/range (masscan). Reports "
                        "open ports — enumeration only. Needs root for raw sockets; prefer naabu/nmap "
                        "if unprivileged."),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host, IP or CIDR (in scope)."},
                "ports": {"type": "string", "description": "Port spec, e.g. '1-1024' or '80,443,8080'."},
                "rate": {"type": "integer", "description": "Packets/sec (100-10000, default 1000)."},
            },
            "required": ["target"],
        },
    },
}
