"""tlsx wrapper (ProjectDiscovery) — TLS configuration grabber.

Connects to an authorized host's TLS service and reports the certificate
(CN/SANs/issuer/expiry), negotiated TLS version and weak-config flags
(expired, self-signed, mismatched). Read-only inspection of the handshake —
complements the stdlib `tls` tool with ProjectDiscovery's grabber (handy at
scale and for SAN-based host discovery).
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "tlsx"
INSTALL = "brew install tlsx  (or: go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest)"


def _hostport(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    t = t.split("/")[0]
    return t if ":" in t else t + ":443"


def run(target: str, timeout: int = 60) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("tlsx", target, BINARY, INSTALL)
    hp = _hostport(target)
    # tlsx forbids -san/-cn alongside other probes; the default JSON already
    # carries subject_cn / subject_an / tls_version / issuer / validity, so we
    # only add the weak-config probes (which combine fine).
    argv = [BINARY, "-u", hp, "-silent", "-json",
            "-expired", "-self-signed", "-mismatched"]
    rc, out, err = run_cmd(argv, timeout=timeout)
    data = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    sans = data.get("subject_an") or data.get("san") or []
    ver = data.get("tls_version")
    flags = [f for f in ("expired", "self_signed", "mismatched") if data.get(f)]
    summary = (f"{hp}: TLS={ver} CN={data.get('subject_cn')!r} "
               f"SANs={len(sans)}" + (f" ⚠ {','.join(flags)}" if flags else "")) if data \
        else f"{hp}: no TLS data parsed (service may not speak TLS)"
    return ToolResult(
        "tlsx", hp, rc == 0 and bool(data),
        summary, data={"tls": data, "sans": sans, "flags": flags}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "tlsx",
        "description": ("Inspect an in-scope host's TLS service (tlsx): certificate CN/SANs/issuer, "
                        "negotiated version, and weak-config flags (expired/self-signed/mismatched). "
                        "Read-only handshake inspection."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host or host:port (in scope)."}},
            "required": ["target"],
        },
    },
}
