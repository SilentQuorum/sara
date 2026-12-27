"""Subdomain enumeration.

Passive: Certificate Transparency logs via crt.sh (only the domain name is
sent to crt.sh; no packets to the target).
Active (optional): resolve a small wordlist of common names against DNS.

Note: crt.sh is a third-party OSINT service. Querying it discloses the
domain you are researching to crt.sh. Use only for domains you are
authorized to assess.
"""

from __future__ import annotations

import json
import socket
import time
import urllib.parse
import urllib.request

from ..netguard import note_request
from .base import ToolResult

COMMON = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "api", "dev", "staging", "test", "portal",
    "admin", "app", "gitlab", "git", "jenkins", "jira", "confluence",
    "mx", "cpanel", "autodiscover", "m", "shop", "static", "cdn", "assets",
]


def _crtsh(domain: str, timeout: int = 30) -> set[str]:
    url = "https://crt.sh/?q=" + urllib.parse.quote(f"%.{domain}") + "&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "sara"})
    found: set[str] = set()
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 -- URL comes from the operator's target or config, not from the model
            note_request(req, r.status, r.headers, started)
            data = json.loads(r.read())
        for row in data:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lstrip("*.").lower()
                if name.endswith(domain):
                    found.add(name)
    except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
        pass
    return found


def _bruteforce(domain: str) -> set[str]:
    found = set()
    for sub in COMMON:
        host = f"{sub}.{domain}"
        try:
            socket.getaddrinfo(host, None)
            found.add(host)
        except socket.gaierror:
            pass
    return found


def run(target: str, active: bool = True, timeout: int = 30) -> ToolResult:
    domain = target.lstrip("*.").lower()
    passive = _crtsh(domain, timeout=timeout)
    active_found = _bruteforce(domain) if active else set()
    all_subs = sorted(passive | active_found)
    summary = (
        f"{len(all_subs)} unique subdomain(s) "
        f"(CT={len(passive)}, active={len(active_found)})"
    )
    return ToolResult(
        tool="subdomains", target=domain, ok=bool(all_subs),
        summary=summary,
        data={"subdomains": all_subs, "from_ct": sorted(passive), "from_active": sorted(active_found)},
        raw="\n".join(all_subs),
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "subdomains",
        "description": "Enumerate subdomains of an in-scope domain via Certificate Transparency (passive) and optional active DNS brute of common names.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Root domain (in scope)."},
                "active": {"type": "boolean", "description": "Also brute-force common names via DNS (default true)."},
            },
            "required": ["target"],
        },
    },
}
