"""Burp Suite (Professional) REST API wrapper — CRAWL-ONLY, detection only.

Burp's scanner can both *crawl* (map the site, passive issue detection) and
*audit* (send active attack payloads). This wrapper wires up ONLY the crawl
side: it submits a scan with a crawl configuration and NO audit configuration,
so Burp maps the application and reports the issues it can see passively. The
active audit scanner is deliberately never requested — that would be
exploitation, which this platform does not do.

Operator-gated, never model-reachable:
  * SARA_BURP_URL  — base URL of a running Burp REST API, e.g.
                        http://127.0.0.1:1337  (operator starts Burp + enables
                        the REST API; the agent cannot set this).
  * SARA_BURP_KEY  — API key Burp requires in the path (optional if the
                        instance has no key configured).
If SARA_BURP_URL is unset the tool degrades to a clear "not configured"
result instead of doing anything.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

# Crawl-only: a crawl configuration with NO audit configuration means Burp
# crawls without sending audit/attack payloads. This name is a Burp built-in.
_CRAWL_CONFIG = "Crawl strategy - fastest"
_POLL_SECONDS = 8
_MAX_WAIT = 150


def _api_base() -> tuple[str | None, str]:
    base = (os.environ.get("SARA_BURP_URL") or "").rstrip("/")
    key = os.environ.get("SARA_BURP_KEY", "").strip()
    if not base:
        return None, ""
    return (f"{base}/{key}/v0.1" if key else f"{base}/v0.1"), base


def _post(url: str, body: dict, timeout: int) -> tuple[int, dict, str]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (operator-set URL)  # nosec B310 -- URL comes from the operator's target or config, not from the model
        loc = r.headers.get("Location", "")
        raw = r.read().decode("utf-8", "replace")
        try:
            return r.status, (json.loads(raw) if raw else {}), loc
        except json.JSONDecodeError:
            return r.status, {}, loc


def _get(url: str, timeout: int) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310  # nosec B310 -- URL comes from the operator's target or config, not from the model
        return json.loads(r.read().decode("utf-8", "replace") or "{}")


def run(target: str, timeout: int = 180) -> ToolResult:  # type: ignore[name-defined]
    from .base import ToolResult  # local import keeps module import-safe
    api, base = _api_base()
    if api is None:
        return ToolResult(
            "burp", target, False,
            "Burp REST API not configured. The operator sets SARA_BURP_URL "
            "(and SARA_BURP_KEY) to a running Burp Suite Pro REST API. This "
            "integration is crawl-only (passive); active audit is never wired.",
        )
    url = target if "://" in target else "http://" + target
    # CRAWL-ONLY body: a crawl config and NO audit config -> no attack payloads.
    body = {"urls": [url],
            "scan_configurations": [{"type": "NamedConfiguration", "name": _CRAWL_CONFIG}]}
    try:
        status, _, loc = _post(f"{api}/scan", body, timeout=30)
    except (urllib.error.URLError, OSError) as e:
        return ToolResult("burp", target, False,
                          f"could not reach Burp REST API at {base}: {e}. "
                          f"Is Burp running with the REST API enabled?")
    task_url = loc if loc.startswith("http") else f"{api}/scan/{loc}" if loc else ""
    if not task_url:
        return ToolResult("burp", target, False,
                          f"Burp accepted no task (HTTP {status}). Check the crawl config name.")

    issues: list[dict] = []
    crawled = 0
    state = "unknown"
    waited = 0
    while waited < min(_MAX_WAIT, timeout):
        time.sleep(_POLL_SECONDS)
        waited += _POLL_SECONDS
        try:
            doc = _get(task_url, timeout=20)
        except (urllib.error.URLError, OSError):
            break
        state = doc.get("scan_status", state)
        metrics = doc.get("scan_metrics", {}) or {}
        crawled = metrics.get("crawl_requests_made", crawled)
        for ev in doc.get("issue_events", []) or []:
            iss = ev.get("issue", {}) or {}
            issues.append({"name": iss.get("name"), "severity": iss.get("severity"),
                           "confidence": iss.get("confidence"),
                           "path": iss.get("path") or (iss.get("origin", "") + iss.get("path", ""))})
        if state in ("succeeded", "failed", "paused"):
            break

    # de-dupe issues by (name, path)
    seen = set()
    uniq = []
    for i in issues:
        k = (i.get("name"), i.get("path"))
        if k not in seen:
            seen.add(k)
            uniq.append(i)
    return ToolResult(
        "burp", target, state in ("succeeded", "running", "unknown"),
        f"Burp crawl-only scan ({state}): {crawled} request(s) crawled, "
        f"{len(uniq)} passively-detected issue(s)",
        data={"state": state, "crawl_requests": crawled, "issues": uniq, "task_url": task_url},
        raw=json.dumps(uniq[:50], indent=2),
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "burp",
        "description": ("Run a Burp Suite Pro CRAWL-ONLY scan over an in-scope URL via its REST "
                        "API: maps the app and returns passively-detected issues. No active audit "
                        "payloads. Requires the operator to have configured a running Burp REST API."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Host or URL (in scope)."}},
            "required": ["target"],
        },
    },
}
