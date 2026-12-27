"""SMB null/guest session probe. Sends an SMB1 Negotiate + Session Setup
with empty credentials to check whether anonymous access is allowed.
Detection only — no files are read or written."""

from __future__ import annotations

import socket
import struct

from .base import ToolResult
from ._probe import one_line, report, schema, summarize

_SMB1_NEGOTIATE = (
    b"\x00\x00\x00\x55"             # session message + length placeholder
    b"\xffSMB"                      # protocol id
    b"\x72"                         # command: negotiate
    b"\x00\x00\x00\x00"             # status
    b"\x18"                         # flags
    b"\x01\x28"                     # flags2
    + b"\x00" * 12 +                # padding
    b"\x00\x00"                     # tid
    b"\x00\x00"                     # pid
    b"\x00\x00"                     # uid
    b"\x00\x00"                     # mid
    b"\x00"                         # word count
    b"\x0e\x00"                     # byte count
    b"\x02NT LM 0.12\x00"           # dialect
)

_SMB1_SESSION_SETUP = (
    b"\x00\x00\x00\x63"             # session message + length placeholder
    b"\xffSMB"
    b"\x73"                         # command: session setup
    b"\x00\x00\x00\x00"
    b"\x18"
    b"\x01\x28"
    + b"\x00" * 12 +                # padding
    b"\x00\x00"                     # tid
    b"\x00\x00"                     # pid
    b"\x00\x00"                     # uid
    b"\x00\x00"                     # mid
    b"\x0d"                         # word count = 13
    b"\xff"                         # andx command
    b"\x00"                         # reserved
    b"\x00\x00"                     # andx offset
    b"\xff\xff"                     # max buffer
    b"\x02\x00"                     # max mpx
    b"\x01\x00"                     # vc number
    b"\x00\x00\x00\x00"             # session key
    b"\x00\x00"                     # ANSI pw length (0 = null)
    b"\x00\x00"                     # Unicode pw length
    b"\x00\x00\x00\x00"             # reserved
    b"\x00\x00\x00\x00"             # capabilities
    b"\x00\x00"                     # byte count
)


def _fix_length(pkt: bytes) -> bytes:
    length = len(pkt) - 4
    return pkt[:1] + struct.pack(">I", length)[1:] + pkt[4:]


def run(target: str, port: int = 445, timeout: int = 10) -> ToolResult:
    host = target.split("/")[0].split(":")[0]
    issues, facts = [], []
    data: dict = {"host": host, "port": port}

    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)

            s.sendall(_fix_length(_SMB1_NEGOTIATE))
            resp = s.recv(4096)

            if len(resp) < 39 or resp[4:8] != b"\xffSMB":
                facts.append("port open but not SMB1")
                data["smb1"] = False
                return ToolResult("smb", target, True,
                                  f"port {port} open, not SMB1 (may be SMB2/3 only)",
                                  data=data, raw=report(issues, facts))

            status = struct.unpack("<I", resp[9:13])[0]
            facts.append(f"negotiate status: 0x{status:08x}")
            data["smb1"] = True

            s.sendall(_fix_length(_SMB1_SESSION_SETUP))
            resp2 = s.recv(4096)

            if len(resp2) >= 13:
                sess_status = struct.unpack("<I", resp2[9:13])[0]
                data["session_status"] = f"0x{sess_status:08x}"
                facts.append(f"null session status: 0x{sess_status:08x}")

                if sess_status == 0:
                    issues.append(("high", "SMB null session accepted",
                                   f"Anonymous session setup returned STATUS_SUCCESS on port {port}. "
                                   "May allow share enumeration and user listing."))
                elif sess_status == 0xc0000022:
                    issues.append(("medium", "SMB guest session allowed",
                                   "Session setup returned STATUS_ACCESS_DENIED but the connection "
                                   "stayed open — guest access may be enabled."))
            else:
                facts.append("session setup: response too short to parse")

    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        return ToolResult("smb", target, True,
                          f"port {port} closed or filtered ({e})",
                          data=data, raw=report(issues, facts))

    return ToolResult("smb", target, True,
                      summarize(issues, f"SMB on port {port}; null session denied"),
                      data=data, raw=report(issues, facts))


SCHEMA = schema("smb", "Probe SMB (port 445) for null/guest session access. Sends an SMB1 "
                "Negotiate and Session Setup with empty credentials. Detection only — "
                "no files are read or written.",
                "Host or IP (in scope).")
