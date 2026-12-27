"""dnstwist wrapper — look-alike / typosquat domain detection.

Generates permutations of an authorized domain (typos, homoglyphs, TLD swaps,
etc.) and checks which are registered — surfacing phishing / brand-impersonation
infrastructure. Defensive reconnaissance: it resolves permutation domains via
DNS, it never touches the target itself and sends no attack traffic.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "dnstwist"
INSTALL = "pipx install dnstwist  (installed self-contained by tools/install.sh)"


def _domain(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    return t.split("/")[0].lstrip("*.").lower()


def run(target: str, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("dnstwist", target, BINARY, INSTALL)
    domain = _domain(target)
    # --registered: only permutations that actually resolve; JSON output.
    rc, out, err = run_cmd([BINARY, "--format", "json", "--registered", domain], timeout=timeout)
    rows = []
    try:
        rows = json.loads(out) if out.strip().startswith("[") else []
    except json.JSONDecodeError:
        rows = []
    # drop the original domain row; keep look-alikes
    hits = [r for r in rows if (r.get("domain") or "").lower() != domain]
    sample = ", ".join(sorted({r.get("domain", "") for r in hits})[:8])
    return ToolResult(
        "dnstwist", domain, rc == 0,
        f"{len(hits)} registered look-alike domain(s)" + (f": {sample}" if sample else ""),
        data={"lookalikes": hits[:300]}, raw=(out or err)[:8000],
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "dnstwist",
        "description": ("Detect registered look-alike / typosquat domains for an in-scope domain "
                        "(dnstwist) — phishing & brand-impersonation recon. Resolves permutation "
                        "domains via DNS; never touches the target."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Domain (in scope)."}},
            "required": ["target"],
        },
    },
}
