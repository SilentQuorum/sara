"""Raw TCP banner grabbing. Connects to a port and reads the first bytes
the service sends — SSH versions, FTP greetings, SMTP banners, database
identifiers. Detection only: nothing is sent beyond the TCP handshake."""

from __future__ import annotations

import socket

from .base import ToolResult
from ._probe import one_line, report, summarize

_DEFAULT_PORTS = [21, 22, 23, 25, 80, 110, 143, 443, 445, 993, 995,
                  1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]


def _grab(host: str, port: int, timeout: int) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            return s.recv(1024).decode("utf-8", "replace").strip()
    except Exception:
        return None


def run(target: str, ports: str = "", timeout: int = 5) -> ToolResult:
    host = target.split("/")[0].split(":")[0]
    if ports:
        try:
            port_list = [int(p.strip()) for p in ports.split(",") if p.strip()]
        except ValueError:
            return ToolResult("banner", target, False, "invalid port list")
    else:
        port_list = _DEFAULT_PORTS

    banners: dict[int, str] = {}
    for port in port_list[:50]:
        banner = _grab(host, port, timeout)
        if banner:
            banners[port] = one_line(banner, 300)

    issues, facts = [], []
    for port, banner in banners.items():
        facts.append(f"port {port}: {banner}")
        lower = banner.lower()
        if any(k in lower for k in ("mysql", "mariadb", "postgresql", "redis", "mongo", "elastic")):
            issues.append(("high", f"Database service exposed on port {port}",
                           f"Banner: {one_line(banner, 120)}"))
        elif "ftp" in lower and "220" in banner:
            if "anonymous" in lower:
                issues.append(("high", f"FTP anonymous access on port {port}",
                               f"Banner: {one_line(banner, 120)}"))

    return ToolResult("banner", target, True,
                      summarize(issues, f"{len(banners)} banner(s) grabbed from {len(port_list)} ports"),
                      data={"host": host, "banners": banners},
                      raw=report(issues, facts))


SCHEMA = {
    "type": "function",
    "function": {
        "name": "banner",
        "description": "Grab raw TCP banners from open ports. Reads the first bytes a service "
                       "sends — SSH, FTP, SMTP, database identifiers. Nothing sent beyond the "
                       "TCP handshake. Flags exposed databases and anonymous FTP.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP (in scope)."},
                "ports": {"type": "string", "description": "Comma-separated port list (default: common 22 ports)."},
            },
            "required": ["target"],
        },
    },
}
