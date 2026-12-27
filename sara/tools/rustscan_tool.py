"""RustScan wrapper — bounded, high-speed TCP port discovery."""

from __future__ import annotations

from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "rustscan"
INSTALL = "brew install rustscan"


def _host(target: str) -> str:
    target = target.strip()
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0].strip().lower()


def run(target: str, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("rustscan", target, BINARY, INSTALL)
    host = _host(target)
    argv = [BINARY, "-a", host, "--ulimit", "1500", "--", "-sT", "-Pn", "-n", "-T3"]
    rc, out, err = run_cmd(argv, timeout=timeout)
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return ToolResult(
        tool="rustscan",
        target=host,
        ok=rc == 0,
        summary=f"RustScan completed for {host}: {len(lines)} output line(s)",
        data={"lines": lines[:500]},
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "rustscan",
        "description": "Fast bounded TCP port discovery on an in-scope host, followed only by a conservative TCP nmap pass.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP (must be in scope)."},
            },
            "required": ["target"],
        },
    },
}
