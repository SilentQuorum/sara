"""TLS / certificate inspection (stdlib ssl).

Grabs the leaf certificate, SANs, issuer, validity window, negotiated TLS
version and cipher. One connection to the host; passive otherwise.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
from datetime import datetime, timezone


def _parse_name(seq) -> dict:
    out = {}
    for rdn in seq or ():
        for k, v in rdn:
            out[k] = v
    return out


def fingerprint(tls_version, cipher, subject_cn, issuer, sans) -> str:
    """A lightweight passive correlation fingerprint — NOT JARM (which needs
    several distinct ClientHello handshakes to the host); this hashes the
    single negotiated protocol/cipher plus the cert identity fields, so two
    hosts sharing it are very likely the same server config/cert."""
    basis = "|".join([
        str(tls_version), str(cipher), str(subject_cn),
        str(issuer), ",".join(sorted(sans or [])),
    ])
    return hashlib.sha256(basis.encode()).hexdigest()[:16]


def run(target: str, port: int = 443, timeout: int = 15):
    from .base import ToolResult
    # Accept scheme://host[:port] or host[:port]; an explicit port wins over
    # the default, and https:// implies 443 only when no port is given.
    host = target.strip()
    if "://" in host:
        from urllib.parse import urlparse
        u = urlparse(host)
        host = u.hostname or host
        if u.port:
            port = u.port
    elif host.count(":") == 1:  # host:port (not an IPv6 literal)
        h, _, p = host.partition(":")
        if p.isdigit():
            host, port = h, int(p)
    ctx = ssl.create_default_context()
    cert = None
    tls_version = cipher = None
    validated = True
    note = ""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher = ssock.cipher()[0] if ssock.cipher() else None
    except ssl.SSLCertVerificationError as e:
        validated = False
        note = f"certificate did NOT validate: {e.verify_message if hasattr(e, 'verify_message') else e}"
        # retry without verification just to read version/cipher
        ctx2 = ssl._create_unverified_context()  # nosec B323 — intentional: reads version/cipher after cert failure
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=host) as ssock:
                    tls_version = ssock.version()
                    cipher = ssock.cipher()[0] if ssock.cipher() else None
        except OSError:
            pass
    except (socket.timeout, ConnectionError, OSError) as e:
        return ToolResult("tls", target, False, f"no TLS on {host}:{port} ({e})")

    data: dict = {"validated": validated, "tls_version": tls_version, "cipher": cipher}
    if note:
        data["note"] = note
    if cert:
        subj = _parse_name(cert.get("subject"))
        issuer = _parse_name(cert.get("issuer"))
        sans = [v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"]
        data.update({
            "subject_cn": subj.get("commonName"),
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "sans": sans,
        })
        # expiry check
        try:
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            data["days_to_expiry"] = days
        except (KeyError, ValueError):
            pass
        data["fingerprint"] = fingerprint(
            tls_version, cipher, data.get("subject_cn"), data.get("issuer"), sans)

    weak = []
    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        weak.append(f"obsolete protocol {tls_version}")
    if data.get("days_to_expiry") is not None and data["days_to_expiry"] < 14:
        weak.append(f"cert expires in {data['days_to_expiry']}d")
    if not validated:
        weak.append("cert chain invalid")

    summary = (
        f"{tls_version}, cipher={cipher}, cn={data.get('subject_cn')}, "
        f"{len(data.get('sans', []))} SAN(s)"
        + (f", fp={data['fingerprint']}" if data.get("fingerprint") else "")
        + (f" | WEAK: {', '.join(weak)}" if weak else "")
    )
    return ToolResult("tls", target, True, summary, data=data)


SCHEMA = {
    "type": "function",
    "function": {
        "name": "tls",
        "description": "Inspect TLS cert and negotiated protocol for an in-scope host: issuer, SANs, expiry, weak-protocol flags.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host (in scope)."},
                "port": {"type": "integer", "description": "TLS port (default 443)."},
            },
            "required": ["target"],
        },
    },
}
