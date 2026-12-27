"""Open redirect detection. Tests common redirect parameters for unvalidated
redirects. Detection only — follows the redirect to see where it goes but
uses open_same_host so the actual fetch never leaves the target."""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlencode, urlparse

from ..netguard import open_same_host
from .base import ToolResult
from ._probe import origin, report, schema, summarize


_PARAMS = ("url", "redirect", "redirect_uri", "next", "return", "returnTo",
           "return_url", "goto", "continue", "dest", "destination", "rurl",
           "target", "out", "view", "login", "callback", "redir")

_CANARY = "https://evil.example.com/redir-test"


def _points_at_canary(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host == "evil.example.com" or host.endswith(".evil.example.com")


def _test_param(base_url: str, param: str, timeout: int) -> dict | None:
    test_url = f"{base_url}?{urlencode({param: _CANARY})}"
    req = urllib.request.Request(test_url, headers={"User-Agent": "sara"})
    try:
        with open_same_host(req, timeout) as r:
            location = dict(r.getheaders()).get("Location", "")
            if _CANARY in location or _points_at_canary(location):
                return {"param": param, "status": r.status, "location": location}
    except urllib.error.HTTPError as e:
        hdrs = dict(e.headers.items()) if e.headers else {}
        location = hdrs.get("Location", "")
        if e.code in (301, 302, 303, 307, 308) and _points_at_canary(location):
            return {"param": param, "status": e.code, "location": location}
    except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
        pass
    return None


def run(target: str, timeout: int = 15) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("openredirect", target, False, f"no HTTP response from {target}")

    login_paths = [front.url]
    for path in ("/login", "/signin", "/auth", "/sso", "/oauth", "/redirect"):
        login_paths.append(base + path)

    issues, facts, found = [], [], []
    tested = 0
    for page_url in login_paths:
        for param in _PARAMS:
            tested += 1
            hit = _test_param(page_url, param, timeout)
            if hit:
                path = urlparse(page_url).path or "/"
                issues.append(("medium", f"Open redirect via ?{param}",
                               f"{page_url} redirects to {hit['location']} (HTTP {hit['status']})"))
                found.append({**hit, "page": path})
                break

    facts.append(f"tested {tested} param/path combinations")
    return ToolResult("openredirect", target, True,
                      summarize(issues, f"no open redirects found ({tested} tests)"),
                      data={"url": base, "found": found, "tested": tested},
                      raw=report(issues, facts))


SCHEMA = schema("openredirect", "Test common redirect parameters (url, next, redirect_uri, etc.) "
                "on a target for unvalidated open redirects. Detection only.",
                "URL or host (in scope).")
