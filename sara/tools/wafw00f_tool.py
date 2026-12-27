"""wafw00f wrapper — Web Application Firewall detection.

Fingerprints whether an authorized host sits behind a WAF/CDN and which one.
It sends a small, bounded set of benign discriminator requests to read the
responses; it does NOT attempt to bypass or attack the WAF. Detection only.
"""

from __future__ import annotations

import re

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "wafw00f"
INSTALL = "brew install wafw00f  (or: pipx install wafw00f)"


def run(target: str, timeout: int = 120) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("wafw00f", target, BINARY, INSTALL)
    url = target if "://" in target else "http://" + target
    rc, out, err = run_cmd([BINARY, "-a", "-o", "-", url], timeout=timeout)
    blob = out or err
    # "is behind <WAF> (<vendor>) WAF" — collect every detected product.
    wafs = sorted({w.strip() for w in re.findall(r"is behind\s+(.+?)\s+WAF", blob)})
    none = bool(re.search(r"No WAF detected", blob, re.I)) and not wafs
    if wafs:
        summary = f"WAF/CDN detected: {', '.join(wafs)}"
    elif none:
        summary = "no WAF detected by generic fingerprinting"
    else:
        summary = "wafw00f ran; result inconclusive"
    return ToolResult(
        "wafw00f", target, rc == 0,
        summary, data={"wafs": wafs, "none_detected": none}, raw=blob,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "wafw00f",
        "description": ("Detect whether an in-scope web host is behind a WAF/CDN and identify "
                        "which one. Sends only benign discriminator requests — no bypass or attack."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host or URL (in scope)."}},
            "required": ["target"],
        },
    },
}
