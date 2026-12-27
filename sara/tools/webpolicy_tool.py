"""Quality of a page's cookies and Content-Security-Policy. The `headers` tool
says whether a header exists; this says whether its value protects anything."""

from __future__ import annotations

import re

from .base import ToolResult
from ._probe import get, origin, report, schema, summarize

_SESSION = re.compile(r"sess|sid|auth|token|jwt|login", re.IGNORECASE)


def check_cookies(set_cookie: list[str], https: bool) -> tuple[list[tuple], list[dict]]:
    issues, cookies = [], []
    for raw in set_cookie:
        first, *rest = raw.split(";")
        name = first.partition("=")[0].strip()
        attrs = {k.strip().lower(): v.strip() for k, _, v in (a.partition("=") for a in rest)}
        missing = [label for key, label in (("httponly", "HttpOnly"), ("samesite", "SameSite")) if key not in attrs]
        if https and "secure" not in attrs:
            missing.insert(0, "Secure")
        # the value is a live credential, so it is never recorded
        cookies.append({"name": name, "missing": missing})
        if missing:
            sensitive = bool(_SESSION.search(name)) and bool({"Secure", "HttpOnly"} & set(missing))
            issues.append(("medium" if sensitive else "low", f"Cookie {name} lacks {', '.join(missing)}",
                           "Looks like a session cookie." if sensitive else "Set the missing attributes."))
    return issues, cookies


def check_csp(csp: str) -> list[tuple]:
    if not csp:
        return []           # absence is already reported by the headers tool
    rules = {}
    for part in csp.split(";"):
        words = part.lower().split()
        if words:
            rules.setdefault(words[0], words[1:])
    issues = []
    scripts = rules.get("script-src", rules.get("default-src"))
    if scripts is None:
        issues.append(("low", "CSP does not restrict scripts", "Neither script-src nor default-src is set."))
    else:
        strict = any(s.startswith(("'nonce-", "'sha")) for s in scripts)
        if "'unsafe-inline'" in scripts and not strict:
            issues.append(("low", "CSP allows inline scripts", "'unsafe-inline' defeats most XSS protection."))
        if "'strict-dynamic'" not in scripts and {"*", "http:", "https:", "data:"} & set(scripts):
            issues.append(("low", "CSP allows scripts from any origin", "script-src has a wildcard source."))
    if "object-src" not in rules and "default-src" not in rules:
        issues.append(("info", "CSP does not restrict plugins", "Set object-src 'none'."))
    if "base-uri" not in rules:
        issues.append(("info", "CSP does not set base-uri", "An injected <base> tag can redirect relative scripts."))
    return issues


def run(target: str, timeout: int = 15) -> ToolResult:
    page = get(target, timeout) if "://" in target else origin(target, timeout)[1]
    if page is None:
        return ToolResult("webpolicy", target, False, f"no HTTP response from {target}")
    cookie_issues, cookies = check_cookies(page.all("set-cookie"), page.url.startswith("https://"))
    csp = page.header("content-security-policy")
    issues = cookie_issues + check_csp(csp)
    facts = [f"csp: {csp or 'not sent'}"] + [f"cookie {c['name']}: missing {', '.join(c['missing']) or 'nothing'}"
                                              for c in cookies]
    return ToolResult("webpolicy", target, True,
                      summarize(issues, f"{len(cookies)} cookie(s), CSP {'present' if csp else 'not sent'}; no weak values"),
                      data={"url": page.url, "cookies": cookies, "csp": csp}, raw=report(issues, facts))


SCHEMA = schema("webpolicy", "Evaluate the QUALITY of a page's cookie attributes (Secure/HttpOnly/SameSite) "
                "and Content-Security-Policy (unsafe-inline, wildcards). One GET; cookie values are never recorded.",
                "URL or host (in scope).")
