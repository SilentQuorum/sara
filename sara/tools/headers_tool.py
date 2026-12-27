"""HTTP security-header inspection (stdlib urllib). Read-only GET."""

from __future__ import annotations

import urllib.request

from ..netguard import open_same_host
from .base import ToolResult

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "clickjacking protection",
    "x-content-type-options": "MIME-sniff protection",
    "referrer-policy": "referrer policy",
    "permissions-policy": "permissions policy",
}


def run(target: str, timeout: int = 20) -> ToolResult:
    url = target if "://" in target else "https://" + target
    headers_got = {}
    status = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sara"}, method="GET")
        with open_same_host(req, timeout) as r:
            status = r.status
            headers_got = {k.lower(): v for k, v in r.getheaders()}
    except urllib.error.HTTPError as e:
        status = e.code
        headers_got = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
    except Exception as e:
        return ToolResult("headers", target, False, f"could not fetch {url}: {e}")

    present = [h for h in SECURITY_HEADERS if h in headers_got]
    missing = [SECURITY_HEADERS[h] for h in SECURITY_HEADERS if h not in headers_got]
    interesting = {
        k: headers_got[k]
        for k in ("server", "x-powered-by", "set-cookie", "via")
        if k in headers_got
    }
    summary = (
        f"status={status}, {len(present)}/{len(SECURITY_HEADERS)} security headers; "
        f"missing: {', '.join(missing) or 'none'}"
        + (f"; leaks: {list(interesting)}" if interesting else "")
    )
    return ToolResult(
        "headers", target, status is not None, summary,
        data={"status": status, "present": present, "missing": missing,
              "interesting": interesting, "all": headers_got},
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "headers",
        "description": "Fetch an in-scope URL and audit HTTP security headers (HSTS, CSP, X-Frame-Options, etc.) and server-leak headers.",
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host/URL (in scope)."}},
            "required": ["target"],
        },
    },
}
