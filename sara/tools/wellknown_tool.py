"""Files a site publishes on purpose: robots.txt, security.txt, sitemap, OIDC
metadata and mobile-app links. Paths are reported, never followed."""

from __future__ import annotations

import json
import re

from .base import ToolResult
from ._probe import get, origin, report, schema, summarize


def _json(page):
    try:
        return json.loads(page.body) if page and page.status == 200 else None
    except ValueError:
        return None


def run(target: str, timeout: int = 10) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("wellknown", target, False, f"no HTTP response from {target}")
    data, issues = {}, []

    robots = get(f"{base}/robots.txt", timeout)
    if robots and robots.status == 200 and re.search(r"(?im)^\s*user-agent\s*:", robots.body):
        data["robots_disallow"] = sorted({m.strip() for m in re.findall(
            r"(?im)^\s*disallow\s*:[ \t]*(/[^\s#]+)", robots.body)})[:100]
        data["sitemaps"] = re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", robots.body)[:20]

    security = get(f"{base}/.well-known/security.txt", timeout)
    contacts = (re.findall(r"(?im)^contact\s*:\s*(\S+)", security.body)
                if security and security.status == 200 else [])
    data["security_contacts"] = contacts[:10]
    if not contacts:
        issues.append(("info", "No security.txt", "Researchers have no published way to report a vulnerability."))

    oidc = _json(get(f"{base}/.well-known/openid-configuration", timeout))
    if isinstance(oidc, dict) and oidc.get("issuer"):
        data["oidc"] = {k: oidc.get(k) for k in ("issuer", "authorization_endpoint", "token_endpoint",
                                                 "grant_types_supported", "code_challenge_methods_supported")}
        if "implicit" in (oidc.get("grant_types_supported") or []):
            issues.append(("info", "Identity provider advertises the implicit grant",
                           "OAuth 2.1 removes it because tokens leak through URLs."))

    links = _json(get(f"{base}/.well-known/assetlinks.json", timeout))
    if isinstance(links, list):
        data["android_apps"] = sorted({str((x.get("target") or {}).get("package_name")) for x in links
                                       if isinstance(x, dict) and isinstance(x.get("target"), dict)
                                       and x["target"].get("package_name")})[:20]
    facts = [f"{k}: {json.dumps(v)}" for k, v in data.items()]
    n = len(data.get("robots_disallow", []))
    return ToolResult("wellknown", target, True,
                      f"{n} robots.txt path(s), {len(contacts)} security contact(s)"
                      + (", OIDC provider" if "oidc" in data else "")
                      + (f"; {summarize(issues, '')}" if issues else ""),
                      data=data, raw=report(issues, facts))


SCHEMA = schema("wellknown", "Read the files a site publishes about itself: robots.txt paths, security.txt "
                "contacts, OpenID Connect metadata, linked Android apps. Cheap first step on any web target.",
                "URL or host (in scope).")
