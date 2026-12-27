"""Shodan CLI passive OSINT wrapper."""

from __future__ import annotations

from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "shodan"
INSTALL = "pip install shodan && shodan init <API_KEY>"


def _host(target: str) -> str:
    target = target.strip()
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/")[0].strip().lower()


def run(target: str, timeout: int = 120) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("shodan", target, BINARY, INSTALL)
    host = _host(target)
    rc, out, err = run_cmd([BINARY, "host", host], timeout=timeout)
    return ToolResult(
        tool="shodan",
        target=host,
        ok=rc == 0,
        summary=f"Shodan passive host lookup completed for {host}",
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "shodan",
        "description": "Query Shodan for passive internet-facing exposure data about an in-scope host.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP (must be in scope)."},
            },
            "required": ["target"],
        },
    },
}
