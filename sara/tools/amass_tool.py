"""Amass wrapper (OWASP) — subdomain / attack-surface enumeration.

Enumerates an authorized domain's subdomains and external assets. Run in
PASSIVE mode by default: it pulls from OSINT sources (certificate transparency,
passive DNS, search data) and does not brute-force the target's DNS. Pure
reconnaissance.
"""

from __future__ import annotations

from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "amass"
INSTALL = "brew install amass  (or: go install github.com/owasp-amass/amass/v4/...@master)"


def _domain(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    return t.split("/")[0].lstrip("*.").lower()


def run(target: str, timeout: int = 300) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("amass", target, BINARY, INSTALL)
    domain = _domain(target)
    mins = max(1, min(timeout // 60, 10))
    # -passive: OSINT only, no active DNS brute-force against the target.
    argv = [BINARY, "enum", "-passive", "-d", domain, "-nocolor", "-timeout", str(mins)]
    rc, out, err = run_cmd(argv, timeout=timeout)
    subs = sorted({l.strip().lower() for l in out.splitlines()
                   if l.strip() and domain in l.strip().lower()
                   and " " not in l.strip()})
    return ToolResult(
        "amass", domain, rc == 0,
        f"{len(subs)} subdomain(s)/asset(s) via passive OSINT",
        data={"subdomains": subs[:1000]}, raw=(out or err)[:8000],
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "amass",
        "description": ("Enumerate an in-scope domain's subdomains and external assets with OWASP "
                        "Amass in PASSIVE mode (OSINT sources only — no DNS brute-force of the "
                        "target). Reconnaissance."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Root domain (in scope)."}},
            "required": ["target"],
        },
    },
}
