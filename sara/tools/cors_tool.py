"""CORS misconfiguration detection. Sends GET with crafted Origin headers
and checks whether the server reflects them with Access-Control-Allow-Credentials."""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlparse

from ..netguard import open_same_host
from .base import ToolResult
from ._probe import origin, report, schema, summarize


def _is_evil_host(host: str) -> bool:
    return host == "evil.com" or host.endswith(".evil.com")


def _check(url: str, test_origin: str, timeout: int) -> dict | None:
    req = urllib.request.Request(url, headers={
        "User-Agent": "sara", "Origin": test_origin})
    try:
        with open_same_host(req, timeout) as r:
            acao = (dict(r.getheaders()).get("Access-Control-Allow-Origin") or "").strip()
            creds = (dict(r.getheaders()).get("Access-Control-Allow-Credentials") or "").lower() == "true"
    except urllib.error.HTTPError as e:
        hdrs = dict(e.headers.items()) if e.headers else {}
        acao = (hdrs.get("Access-Control-Allow-Origin") or "").strip()
        creds = (hdrs.get("Access-Control-Allow-Credentials") or "").lower() == "true"
    except Exception:
        return None
    if acao and acao != "*":
        return {"origin_sent": test_origin, "acao": acao, "credentials": creds}
    if acao == "*":
        return {"origin_sent": test_origin, "acao": "*", "credentials": creds}
    return None


def run(target: str, timeout: int = 15) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("cors", target, False, f"no HTTP response from {target}")
    url = front.url
    issues, facts, results = [], [], []

    evil = "https://evil.example.com"
    r = _check(url, evil, timeout)
    if r and r["acao"] == evil:
        sev = "high" if r["credentials"] else "medium"
        issues.append((sev, "CORS reflects arbitrary origins",
                       f"Sent Origin: {evil}, got ACAO: {r['acao']}, credentials: {r['credentials']}"))
        results.append(r)

    r = _check(url, "null", timeout)
    if r and r["acao"] == "null":
        sev = "medium" if r["credentials"] else "low"
        issues.append((sev, "CORS allows null origin",
                       f"Sent Origin: null, got ACAO: null, credentials: {r['credentials']}"))
        results.append(r)

    r = _check(url, base.replace("://", "://sub.") + ".evil.com", timeout)
    if r and _is_evil_host(urlparse(r["acao"]).hostname or ""):
        sev = "high" if r["credentials"] else "medium"
        issues.append((sev, "CORS reflects subdomain-prefixed origin",
                       f"Sent Origin with evil.com suffix, got ACAO: {r['acao']}"))
        results.append(r)

    r = _check(url, "*", timeout)
    if r and r["acao"] == "*" and r["credentials"]:
        issues.append(("medium", "CORS wildcard with credentials",
                       "ACAO: * with Access-Control-Allow-Credentials: true is a spec violation "
                       "but some browsers have shipped it."))
        results.append(r)
    elif r and r["acao"] == "*":
        facts.append("CORS allows any origin (wildcard), no credentials")

    return ToolResult("cors", target, True,
                      summarize(issues, "no CORS misconfiguration detected"),
                      data={"url": url, "tests": results},
                      raw=report(issues, facts))


SCHEMA = schema("cors", "Test a web target for CORS misconfigurations: reflected origins, "
                "null origin, subdomain-prefix tricks, wildcard with credentials. Detection only.",
                "URL or host (in scope).")
