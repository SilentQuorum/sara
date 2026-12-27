"""SNMP community string probe. Sends SNMPv2c GET-REQUEST for sysDescr
with well-known read-only community strings. Detection only — no writes."""

from __future__ import annotations

import socket
import struct

from .base import ToolResult
from ._probe import one_line, report, schema, summarize

_COMMUNITIES = ("public", "private", "community", "snmp", "monitor",
                "admin", "default", "read", "net", "cisco")

# SNMPv2c GET-REQUEST for sysDescr.0 (1.3.6.1.2.1.1.1.0)
# pre-built BER — the community string slot is replaced per probe.
_OID_SYSDESCR = bytes([
    0x30, 0x00,          # SEQUENCE (length patched)
    0x02, 0x01, 0x01,    # version: SNMPv2c (1)
    0x04, 0x00,          # community (length patched, then data inserted)
    0xa0, 0x1c,          # GET-REQUEST
    0x02, 0x04, 0x00, 0x00, 0x00, 0x01,  # request-id
    0x02, 0x01, 0x00,    # error-status
    0x02, 0x01, 0x00,    # error-index
    0x30, 0x0e,          # varbind list
    0x30, 0x0c,          # varbind
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,  # OID 1.3.6.1.2.1.1.1.0
    0x05, 0x00,          # NULL
])


def _build_packet(community: str) -> bytes:
    comm = community.encode("ascii")
    # rebuild: sequence header, version, community TLV, then the rest (GET-REQUEST onwards)
    rest = _OID_SYSDESCR[7:]  # from GET-REQUEST tag onward
    inner = bytes([0x02, 0x01, 0x01, 0x04, len(comm)]) + comm + rest
    return bytes([0x30, len(inner)]) + inner


def _parse_response(data: bytes) -> str | None:
    """Extract the sysDescr string value from an SNMP GET-RESPONSE, tolerantly."""
    try:
        text = data.decode("ascii", "replace")
        # the sysDescr value is the last long printable string in the packet
        # (after the OID); find it by scanning for the OCTET STRING tag (0x04)
        idx = data.rfind(b"\x04")
        if idx < 0 or idx + 2 > len(data):
            return None
        vlen = data[idx + 1]
        if vlen & 0x80:
            nb = vlen & 0x7f
            if nb == 1 and idx + 3 <= len(data):
                vlen = data[idx + 2]
                idx += 3
            elif nb == 2 and idx + 4 <= len(data):
                vlen = struct.unpack(">H", data[idx + 2:idx + 4])[0]
                idx += 4
            else:
                return None
        else:
            idx += 2
        val = data[idx:idx + vlen].decode("utf-8", "replace").strip()
        return val if val else None
    except Exception:
        return None


def run(target: str, timeout: int = 5) -> ToolResult:
    host = target.split("/")[0].split(":")[0]
    issues, facts = [], []
    found: dict[str, str] = {}

    for community in _COMMUNITIES:
        pkt = _build_packet(community)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(pkt, (host, 161))
                resp, _ = s.recvfrom(4096)
                desc = _parse_response(resp) or "(responded, sysDescr empty)"
                found[community] = desc
        except socket.timeout:
            continue
        except Exception:  # nosec B112 -- best-effort: a failure here means no data, not a fault
            continue

    if not found:
        return ToolResult("snmp", target, True, "no SNMP response (port 161 closed or filtered)",
                          data={"host": host, "found": {}})

    for community, desc in found.items():
        sev = "high" if community in ("public", "private") else "medium"
        issues.append((sev, f"SNMP community '{community}' accepted",
                       f"sysDescr: {one_line(desc, 200)}"))
        facts.append(f"community '{community}': {one_line(desc, 200)}")

    return ToolResult("snmp", target, True,
                      summarize(issues, "SNMP not responding"),
                      data={"host": host, "found": found},
                      raw=report(issues, facts))


SCHEMA = schema("snmp", "Probe SNMP (UDP 161) with well-known community strings (public, "
                "private, etc.) and read sysDescr. Detection only — no SNMP writes.",
                "Host or IP (in scope).")
