"""SSH version and algorithm audit. Connects to the SSH port, reads the
server banner, then parses the key-exchange init to list algorithms.
Flags weak or deprecated ciphers, MACs and key exchange methods."""

from __future__ import annotations

import socket
import struct

from .base import ToolResult
from ._probe import one_line, report, summarize

_WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
             "diffie-hellman-group-exchange-sha1", "ecdh-sha2-nistp256"}
_WEAK_CIPHERS = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
                 "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128",
                 "arcfour256", "rijndael-cbc@lysator.liu.se", "none"}
_WEAK_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-ripemd160",
              "hmac-sha1-etm@openssh.com", "hmac-sha1", "none"}
_WEAK_HOSTKEYS = {"ssh-dss", "ssh-rsa"}


def _namelist(payload: bytes, offset: int) -> tuple[list[str], int]:
    if offset + 4 > len(payload):
        return [], offset
    length = struct.unpack(">I", payload[offset:offset + 4])[0]
    offset += 4
    names = payload[offset:offset + length].decode("ascii", "replace").split(",")
    return names, offset + length


def _parse_kexinit(data: bytes) -> dict:
    if len(data) < 17 or data[0] != 20:
        return {}
    off = 17  # skip type byte + 16 bytes cookie
    fields = {}
    for name in ("kex", "host_key", "cipher_c2s", "cipher_s2c",
                 "mac_c2s", "mac_s2c", "compress_c2s", "compress_s2c"):
        vals, off = _namelist(data, off)
        fields[name] = vals
    return fields


def run(target: str, port: int = 22, timeout: int = 10) -> ToolResult:
    host = target.split("/")[0].split(":")[0]
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = s.recv(256).decode("utf-8", "replace").strip()
            s.sendall(b"SSH-2.0-sara\r\n")
            # read the KEXINIT packet
            raw = b""
            for _ in range(10):
                chunk = s.recv(4096)
                if not chunk:
                    break
                raw += chunk
                if len(raw) >= 5:
                    pkt_len = struct.unpack(">I", raw[:4])[0]
                    if len(raw) >= 4 + pkt_len:
                        break
    except Exception as e:
        return ToolResult("sshaudit", target, False, f"cannot connect to {host}:{port}: {e}")

    if not banner.startswith("SSH-"):
        return ToolResult("sshaudit", target, False, f"port {port} is not SSH: {one_line(banner)}")

    issues, facts = [], []
    facts.append(f"banner: {one_line(banner)}")

    if "SSH-1" in banner and "SSH-2" not in banner:
        issues.append(("high", "SSH protocol version 1 only",
                       "SSHv1 has known cryptographic weaknesses."))
    if "SSH-1" in banner and "SSH-2" in banner:
        issues.append(("medium", "SSH protocol version 1 supported",
                       "SSHv1 is deprecated; disable it."))

    # parse KEXINIT
    if len(raw) > 5:
        pad_len = raw[4]
        payload = raw[5:4 + struct.unpack(">I", raw[:4])[0] - pad_len]
        algos = _parse_kexinit(payload)
    else:
        algos = {}

    data = {"banner": banner, "algorithms": algos}

    for label, field, weak_set in [
        ("key exchange", "kex", _WEAK_KEX),
        ("cipher", "cipher_s2c", _WEAK_CIPHERS),
        ("MAC", "mac_s2c", _WEAK_MACS),
        ("host key", "host_key", _WEAK_HOSTKEYS),
    ]:
        offered = set(algos.get(field, []))
        bad = sorted(offered & weak_set)
        if bad:
            sev = "high" if any(b in ("3des-cbc", "arcfour", "none", "ssh-dss",
                                       "diffie-hellman-group1-sha1") for b in bad) else "medium"
            issues.append((sev, f"Weak SSH {label}: {', '.join(bad)}",
                           f"Server offers deprecated {label} algorithm(s)."))
            facts.append(f"weak {label}: {', '.join(bad)}")
        if offered:
            facts.append(f"{label}: {', '.join(sorted(offered))}")

    return ToolResult("sshaudit", target, True,
                      summarize(issues, f"SSH {banner.split('-')[1] if '-' in banner else '?'}; "
                                f"no weak algorithms detected"),
                      data=data, raw=report(issues, facts))


SCHEMA = {
    "type": "function",
    "function": {
        "name": "sshaudit",
        "description": "Audit SSH version and algorithms: connects, reads the banner and "
                       "key-exchange init, flags weak ciphers, MACs, key exchange and host key "
                       "types. Detection only.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP (in scope)."},
                "port": {"type": "integer", "description": "SSH port (default 22)."},
            },
            "required": ["target"],
        },
    },
}
