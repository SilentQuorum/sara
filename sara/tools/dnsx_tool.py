"""dnsx wrapper (ProjectDiscovery) — DNS resolution & record toolkit.

Resolves an authorized domain and pulls its DNS records (A/AAAA/CNAME/MX/NS/TXT)
at speed. Passive enumeration — it queries DNS, nothing on the target host.
Complements the stdlib `dns` tool with ProjectDiscovery's resolver.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "dnsx"
INSTALL = "brew install dnsx  (or: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest)"


def _domain(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).hostname or t      # .hostname drops any :port
    t = t.split("/")[0].lstrip("*.").lower()
    # strip a trailing :port on a bare host:port (not an IPv6 literal)
    if t.count(":") == 1 and t.rsplit(":", 1)[1].isdigit():
        t = t.rsplit(":", 1)[0]
    return t


def run(target: str, timeout: int = 90) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("dnsx", target, BINARY, INSTALL)
    domain = _domain(target)
    argv = [BINARY, "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp"]
    rc, out, err = run_cmd(argv, timeout=timeout, input_text=domain + "\n")
    rec: dict[str, list] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        for k in ("a", "aaaa", "cname", "mx", "ns", "txt"):
            if d.get(k):
                rec.setdefault(k, [])
                for v in (d[k] if isinstance(d[k], list) else [d[k]]):
                    if v not in rec[k]:
                        rec[k].append(v)
    parts = [f"{k.upper()}={len(v)}" for k, v in rec.items()]
    return ToolResult(
        "dnsx", domain, rc == 0,
        f"resolved {domain}: " + (", ".join(parts) if parts else "no records parsed"),
        data={"records": rec}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "dnsx",
        "description": ("Resolve an in-scope domain and pull its DNS records "
                        "(A/AAAA/CNAME/MX/NS/TXT) with ProjectDiscovery dnsx. Passive — queries "
                        "DNS only, nothing on the target host."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Domain (in scope)."}},
            "required": ["target"],
        },
    },
}
