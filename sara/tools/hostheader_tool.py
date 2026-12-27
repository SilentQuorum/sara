"""Host-header injection detection. Sends crafted Host headers and checks
for reflection in the response body or Location header. Detection only."""

from __future__ import annotations

import http.client
import ssl
import time
from urllib.parse import urlparse

from ..netguard import note_request
from .base import ToolResult
from ._probe import origin, report, schema, summarize


def _raw_get(host: str, port: int, path: str, use_tls: bool,
             host_header: str, timeout: int) -> tuple[int, dict, str]:
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    started = time.monotonic()
    try:
        conn.request("GET", path, headers={"Host": host_header, "User-Agent": "sara"})
        r = conn.getresponse()
        body = r.read(100_000).decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        note_request(f"{'https' if use_tls else 'http'}://{host}:{port}{path}", r.status,
                     r.headers, started)
        return r.status, hdrs, body
    finally:
        conn.close()


def run(target: str, timeout: int = 15) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("hostheader", target, False, f"no HTTP response from {target}")

    p = urlparse(base)
    host = p.hostname or target.split("/")[0].split(":")[0]
    port = p.port or (443 if p.scheme == "https" else 80)
    use_tls = p.scheme == "https"
    path = "/"
    canary = "evil.example.com"

    issues, facts, results = [], [], []

    for label, host_hdr in [
        ("injected", canary),
        ("duplicate", f"{host}, {canary}"),
        ("port-prefixed", f"{host}:{canary}"),
    ]:
        try:
            status, hdrs, body = _raw_get(host, port, path, use_tls, host_hdr, timeout)
        except Exception:  # nosec B112 -- best-effort: a failure here means no data, not a fault
            continue
        reflected_in_body = canary in body
        location = hdrs.get("location", "")
        reflected_in_location = canary in location
        result = {"test": label, "host_header": host_hdr, "status": status,
                  "reflected_body": reflected_in_body, "reflected_location": reflected_in_location}
        results.append(result)
        if reflected_in_location:
            issues.append(("high", f"Host header reflected in Location ({label})",
                           f"Sent Host: {host_hdr}, Location contains {canary} — "
                           "enables cache poisoning and password-reset hijacking."))
        elif reflected_in_body:
            issues.append(("medium", f"Host header reflected in body ({label})",
                           f"Sent Host: {host_hdr}, response body contains {canary} — "
                           "may enable cache poisoning or phishing links."))

    for label, extra_hdr, extra_val in [
        ("X-Forwarded-Host", "X-Forwarded-Host", canary),
        ("X-Host", "X-Host", canary),
        ("X-Original-URL", "X-Original-URL", f"/{canary}"),
    ]:
        try:
            conn_cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
            kw = {}
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                kw["context"] = ctx
            conn = conn_cls(host, port, timeout=timeout, **kw)
            started = time.monotonic()
            conn.request("GET", path, headers={
                "Host": host, extra_hdr: extra_val, "User-Agent": "sara"})
            r = conn.getresponse()
            body = r.read(100_000).decode("utf-8", "replace")
            location = dict(r.getheaders()).get("Location", "")
            note_request(f"{'https' if use_tls else 'http'}://{host}:{port}{path}", r.status,
                         r.headers, started)
            conn.close()
        except Exception:  # nosec B112 -- best-effort: a failure here means no data, not a fault
            continue
        if canary in location:
            issues.append(("high", f"{extra_hdr} reflected in Location",
                           f"Sent {extra_hdr}: {extra_val}, Location contains {canary}."))
            results.append({"test": label, "reflected_location": True})
        elif canary in body:
            issues.append(("medium", f"{extra_hdr} reflected in body",
                           f"Sent {extra_hdr}: {extra_val}, body contains {canary}."))
            results.append({"test": label, "reflected_body": True})

    facts.append(f"tested {len(results)} injection vectors")
    return ToolResult("hostheader", target, True,
                      summarize(issues, "no host-header injection detected"),
                      data={"url": base, "results": results},
                      raw=report(issues, facts))


SCHEMA = schema("hostheader", "Test a target for host-header injection: sends crafted Host, "
                "X-Forwarded-Host and X-Host headers and checks for reflection in the response "
                "body or Location header. Detection only.",
                "URL or host (in scope).")
