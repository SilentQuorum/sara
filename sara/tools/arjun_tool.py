"""Arjun wrapper — HTTP parameter discovery.

Finds hidden query/body parameters an authorized endpoint accepts but doesn't
advertise, by diffing responses to candidate names. This is enumeration — it
discovers the parameter surface; it does not fuzz values or inject payloads.
"""

from __future__ import annotations

import json
import os
import tempfile

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "arjun"
INSTALL = "pipx install arjun  (installed self-contained by tools/install.sh)"


def run(target: str, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("arjun", target, BINARY, INSTALL)
    url = target if "://" in target else "http://" + target
    fd, outfile = tempfile.mkstemp(suffix=".json", prefix="arjun_")
    os.close(fd)
    try:
        rc, out, err = run_cmd([BINARY, "-u", url, "-oJ", outfile, "-t", "10"], timeout=timeout)
        params: list[str] = []
        try:
            with open(outfile) as fh:
                doc = json.load(fh)
            # arjun writes {"<url>": {"params":[...], ...}} or {"<url>": [...]}
            for v in (doc.values() if isinstance(doc, dict) else []):
                if isinstance(v, dict):
                    params += v.get("params", []) or []
                elif isinstance(v, list):
                    params += v
        except (OSError, json.JSONDecodeError):
            pass
        params = sorted(set(params))
        return ToolResult(
            "arjun", target, rc == 0,
            f"{len(params)} hidden parameter(s) discovered" + (f": {', '.join(params[:20])}" if params else ""),
            data={"parameters": params}, raw=(out or err)[:4000],
        )
    finally:
        try:
            os.unlink(outfile)
        except OSError:
            pass


SCHEMA = {
    "type": "function",
    "function": {
        "name": "arjun",
        "description": ("Discover hidden HTTP query/body parameters an in-scope endpoint accepts "
                        "(arjun). Enumeration of the parameter surface — does not fuzz values or "
                        "inject payloads."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "URL/endpoint (in scope)."}},
            "required": ["target"],
        },
    },
}
