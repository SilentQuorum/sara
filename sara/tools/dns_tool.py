"""DNS reconnaissance — stdlib A/AAAA + reverse, richer records via `dig`."""

from __future__ import annotations

import socket

from .base import ToolResult, binary_available, run_cmd

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def _stdlib_addrs(host: str) -> list[str]:
    out = []
    try:
        for res in socket.getaddrinfo(host, None):
            ip = res[4][0]
            if ip not in out:
                out.append(ip)
    except socket.gaierror:
        pass
    return out


def _dig(host: str, rtype: str) -> list[str]:
    rc, out, _ = run_cmd(["dig", "+short", host, rtype], timeout=20)
    return [l.strip() for l in out.splitlines() if l.strip()] if rc == 0 else []


def run(target: str, timeout: int = 30) -> ToolResult:
    records: dict[str, list[str]] = {}
    addrs = _stdlib_addrs(target)
    if addrs:
        records["resolved"] = addrs
    # reverse PTR for each address
    ptrs = []
    for ip in addrs:
        try:
            ptrs.append(socket.gethostbyaddr(ip)[0])
        except (socket.herror, socket.gaierror):
            pass
    if ptrs:
        records["ptr"] = ptrs

    if binary_available("dig"):
        for rt in RECORD_TYPES:
            vals = _dig(target, rt)
            if vals:
                records[rt] = vals

    found = {k: v for k, v in records.items() if v}
    summary = "; ".join(f"{k}={len(v)}" for k, v in found.items()) or "no records found"
    return ToolResult(
        tool="dns", target=target, ok=bool(found),
        summary=summary, data=found,
        raw="\n".join(f"{k}: {', '.join(v)}" for k, v in found.items()),
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "dns",
        "description": "Resolve DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA) and reverse PTR for an in-scope host/domain.",
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host/domain (in scope)."}},
            "required": ["target"],
        },
    },
}
