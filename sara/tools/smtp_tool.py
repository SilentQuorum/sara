"""SMTP enumeration. Connects, reads the banner, sends EHLO, checks for
VRFY/EXPN support and open-relay indicators. Detection only — no email
is sent."""

from __future__ import annotations

import socket

from .base import ToolResult
from ._probe import one_line, report, schema, summarize


def _readline(s: socket.socket) -> str:
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(1)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 2048:
            break
    return buf.decode("utf-8", "replace").strip()


def _read_response(s: socket.socket) -> tuple[int, list[str]]:
    lines = []
    code = 0
    while True:
        line = _readline(s)
        if not line:
            break
        lines.append(line)
        if len(line) >= 3 and line[:3].isdigit():
            code = int(line[:3])
            if len(line) == 3 or line[3] == " ":
                break
    return code, lines


def _send(s: socket.socket, cmd: str) -> tuple[int, list[str]]:
    s.sendall((cmd + "\r\n").encode("ascii"))
    return _read_response(s)


def run(target: str, port: int = 25, timeout: int = 15) -> ToolResult:
    host = target.split("/")[0].split(":")[0]
    issues, facts = [], []
    data: dict = {"host": host, "port": port}

    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            code, banner_lines = _read_response(s)
            banner = " ".join(banner_lines)
            data["banner"] = banner
            facts.append(f"banner: {one_line(banner)}")

            if code != 220:
                return ToolResult("smtp", target, True,
                                  f"port {port}: unexpected greeting {code}",
                                  data=data, raw=report(issues, facts))

            ehlo_code, ehlo_lines = _send(s, "EHLO sara")
            extensions = [l[4:].strip() for l in ehlo_lines if l.startswith("250")]
            data["extensions"] = extensions
            facts.append(f"EHLO extensions: {', '.join(extensions[:20])}")

            if not any("STARTTLS" in e.upper() for e in extensions):
                issues.append(("medium", "SMTP does not advertise STARTTLS",
                               "Connections are unencrypted; credentials and email in transit are exposed."))

            # Check VRFY
            vrfy_code, vrfy_lines = _send(s, "VRFY root")
            data["vrfy_code"] = vrfy_code
            if vrfy_code in (250, 251, 252):
                issues.append(("medium", "SMTP VRFY enabled",
                               f"VRFY root returned {vrfy_code}: user enumeration is possible."))
                facts.append(f"VRFY root: {vrfy_code}")

            # Check EXPN
            expn_code, expn_lines = _send(s, "EXPN postmaster")
            data["expn_code"] = expn_code
            if expn_code in (250, 251, 252):
                issues.append(("medium", "SMTP EXPN enabled",
                               f"EXPN postmaster returned {expn_code}: mailing list enumeration is possible."))
                facts.append(f"EXPN postmaster: {expn_code}")

            # Open relay indicator: try MAIL FROM with a foreign domain
            _send(s, "MAIL FROM:<test@evil.example.com>")
            rcpt_code, rcpt_lines = _send(s, "RCPT TO:<test@evil.example.com>")
            data["relay_rcpt_code"] = rcpt_code
            if rcpt_code in (250, 251):
                issues.append(("high", "Possible open relay",
                               f"RCPT TO external address returned {rcpt_code}. "
                               "Server may relay mail for unauthenticated senders."))
                facts.append(f"open relay indicator: RCPT TO returned {rcpt_code}")

            _send(s, "RSET")
            _send(s, "QUIT")

    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        return ToolResult("smtp", target, True,
                          f"port {port} closed or filtered ({e})",
                          data=data, raw=report(issues, facts))

    return ToolResult("smtp", target, True,
                      summarize(issues, f"SMTP on port {port}; no issues detected"),
                      data=data, raw=report(issues, facts))


SCHEMA = schema("smtp", "SMTP enumeration: banner, EHLO extensions, STARTTLS, VRFY/EXPN "
                "user enumeration and open-relay indicators. Detection only — no email is sent.",
                "Host or IP (in scope).")
