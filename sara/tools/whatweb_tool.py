"""WhatWeb wrapper — passive web technology fingerprinting.

Identifies the stack behind an authorized URL (server, CMS, frameworks,
JS libraries, analytics, etc.). Runs at aggression level 1 (passive): it
reads what the normal response already reveals and does NOT guess URLs or
send attack payloads. Detection/enumeration only.
"""

from __future__ import annotations

import re

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "whatweb"
INSTALL = "brew install whatweb  (or: gem install whatweb)"


def run(target: str, timeout: int = 120) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("whatweb", target, BINARY, INSTALL)
    url = target if "://" in target else "http://" + target
    # -a 1 = passive (stealthy): no URL guessing, no aggressive probes.
    rc, out, err = run_cmd([BINARY, "-a", "1", "--color=never", "--no-errors", url],
                           timeout=timeout)
    text = out.strip()
    blob = (out + err)
    # Known upstream bug: whatweb 0.6.x + OpenSSL 3 raises "can't modify frozen
    # Hash" on HTTPS targets (HTTP is fine). Report it honestly and point at
    # httpx, which fingerprints HTTPS without this issue.
    if ("frozen Hash" in blob or "ERROR Opening" in blob) and not re.search(r"\w+\[[^\]]*\]", text):
        return ToolResult(
            "whatweb", target, False,
            "whatweb could not read this HTTPS target (upstream OpenSSL-3/frozen-Hash "
            "bug in whatweb 0.6.x). Use httpx for HTTPS fingerprinting; whatweb works on HTTP.",
            data={"error": "whatweb_https_frozen_hash"}, raw=blob[:2000])
    # Tokens look like "Apache[2.4.49]" or "HTTPServer[Unix]" or bare "Country".
    techs = [{"name": n, "detail": d}
             for n, d in re.findall(r"([A-Za-z][\w.+ /-]*?)\[([^\]]*)\]", text)]
    status = None
    m = re.search(r"\[(\d{3})\s", text)
    if m:
        status = int(m.group(1))
    names = ", ".join(sorted({t["name"].strip() for t in techs})) or "none parsed"
    return ToolResult(
        "whatweb", target, rc == 0 and bool(text),
        f"status={status} · {len(techs)} technology signal(s): {names[:200]}",
        data={"status": status, "technologies": techs}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "whatweb",
        "description": ("Passively fingerprint the technology stack of an in-scope web URL "
                        "(server, CMS, frameworks, JS libraries). Aggression level 1 — "
                        "reads the normal response only, no URL guessing or payloads."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host or URL (in scope)."}},
            "required": ["target"],
        },
    },
}
