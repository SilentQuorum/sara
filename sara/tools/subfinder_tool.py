"""subfinder (ProjectDiscovery) wrapper — passive subdomain enumeration.

Optional high-powered alternative to the built-in CT enumeration; uses many
passive sources. Degrades cleanly if not installed.
"""

from __future__ import annotations

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "subfinder"
INSTALL = "brew install subfinder  (or: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)"


def run(target: str, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("subfinder", target, BINARY, INSTALL)
    domain = target.lstrip("*.").lower()
    rc, out, err = run_cmd([BINARY, "-d", domain, "-silent"], timeout=timeout)
    subs = sorted({l.strip().lower() for l in out.splitlines() if l.strip()})
    return ToolResult(
        "subfinder", domain, rc == 0,
        f"{len(subs)} subdomain(s) via passive sources",
        data={"subdomains": subs}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "subfinder",
        "description": "Passive subdomain enumeration of an in-scope domain using ProjectDiscovery subfinder (many OSINT sources).",
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Root domain (in scope)."}},
            "required": ["target"],
        },
    },
}
