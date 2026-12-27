"""HTTP methods probe. Sends OPTIONS and tries PUT/DELETE/TRACE/PATCH to
find dangerous methods left enabled. Detection only — no body is sent."""

from __future__ import annotations

import urllib.error
import urllib.request

from ..netguard import open_same_host
from .base import ToolResult
from ._probe import origin, report, schema, summarize


_DANGEROUS = ("PUT", "DELETE", "TRACE", "PATCH", "CONNECT")


def _try(url: str, method: str, timeout: int) -> int | None:
    req = urllib.request.Request(url, headers={"User-Agent": "sara",
                                               "Content-Length": "0"}, method=method)
    try:
        with open_same_host(req, timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def run(target: str, timeout: int = 15) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("methods", target, False, f"no HTTP response from {target}")
    url = front.url
    issues, facts = [], []
    results: dict[str, int | None] = {}

    options_status = _try(url, "OPTIONS", timeout)
    results["OPTIONS"] = options_status
    if options_status and 200 <= options_status < 300:
        req = urllib.request.Request(url, headers={"User-Agent": "sara"}, method="OPTIONS")
        try:
            with open_same_host(req, timeout) as r:
                allow = dict(r.getheaders()).get("Allow", "")
        except urllib.error.HTTPError as e:
            allow = (dict(e.headers.items()).get("Allow", "") if e.headers else "")
        except Exception:
            allow = ""
        if allow:
            facts.append(f"OPTIONS Allow: {allow}")

    for method in _DANGEROUS:
        status = _try(url, method, timeout)
        results[method] = status
        if status is None:
            continue
        if method == "TRACE" and 200 <= status < 300:
            issues.append(("medium", "TRACE method enabled",
                           f"TRACE returned {status}; enables cross-site tracing (XST) attacks."))
        elif method in ("PUT", "DELETE") and 200 <= status < 300:
            issues.append(("high", f"{method} method returns {status}",
                           f"{method} on the root returned {status}; may allow unauthorized writes."))
        elif method == "PATCH" and 200 <= status < 300:
            issues.append(("medium", f"PATCH method returns {status}",
                           f"PATCH on the root returned {status}; may allow unauthorized modifications."))

    accepted = [m for m, s in results.items() if s and 200 <= s < 300]
    facts.append(f"methods returning 2xx: {', '.join(accepted) or 'none besides GET'}")

    return ToolResult("methods", target, True,
                      summarize(issues, f"only standard methods; {len(accepted)} returned 2xx"),
                      data={"url": url, "results": results},
                      raw=report(issues, facts))


SCHEMA = schema("methods", "Probe which HTTP methods a target accepts: OPTIONS, PUT, DELETE, "
                "TRACE, PATCH, CONNECT. Flags dangerous methods that return 2xx. No body is sent.",
                "URL or host (in scope).")
