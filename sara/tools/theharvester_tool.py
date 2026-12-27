"""theHarvester wrapper — passive OSINT (emails, hosts, subdomains).

Gathers public footprint for an authorized domain from open sources (search
engines, certificate transparency, passive DNS, etc.). Fully passive with
respect to the target: the queries go to the OSINT sources, not the target.

Only keyless/no-auth sources are used by default so it runs out of the box.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "theHarvester"
INSTALL = "pipx install theHarvester  (installed self-contained by tools/install.sh)"
# keyless sources that work without API keys
SOURCES = "crtsh,otx,rapiddns,urlscan,hackertarget,bing,duckduckgo,threatminer"
_EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


def _domain(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    return t.split("/")[0].lstrip("*.").lower()


def run(target: str, timeout: int = 240) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("theHarvester", target, BINARY, INSTALL)
    domain = _domain(target)
    rc, out, err = run_cmd([BINARY, "-d", domain, "-b", SOURCES], timeout=timeout)
    blob = out + "\n" + err
    emails = sorted({e.lower() for e in _EMAIL.findall(blob) if e.lower().endswith(domain)
                     or domain in e.lower()})
    # hosts: lines that look like sub.domain
    hosts = sorted({h.lower() for h in re.findall(r"\b([a-z0-9][a-z0-9.-]*\." + re.escape(domain) + r")\b",
                                                  blob.lower())})
    return ToolResult(
        "theHarvester", domain, rc == 0,
        f"OSINT for {domain}: {len(emails)} email(s), {len(hosts)} host(s)/subdomain(s)",
        data={"emails": emails[:200], "hosts": hosts[:400], "sources": SOURCES},
        raw=(out or err)[:8000],
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "theHarvester",
        "description": ("Passive OSINT footprint for an in-scope domain (theHarvester): public "
                        "emails, hosts and subdomains from open sources. Queries OSINT services, "
                        "not the target."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Domain (in scope)."}},
            "required": ["target"],
        },
    },
}
