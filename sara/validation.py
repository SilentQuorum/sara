"""Operator-gated, read-only CONFIRMATION of recon findings.

Every check here is a single benign HTTP GET that confirms a finding is real
(or shows it isn't), never a step toward exploiting it:

  - exposed files are re-fetched and checked for the SHAPE their claimed
    content should have (so a custom 404 page that happens to return 200
    isn't reported as a leaked .git repo);
  - reflected-parameter and open-redirect checks send one inert canary value
    (random text, no script tag, no SQL) and only observe whether it comes
    back unescaped — that is the same thing a browser-based scanner's passive
    pass does, not an attack.

This module never sends exploit payloads, executes modules, brute-forces
credentials, modifies state, or performs active vulnerability exploitation.
"""

from __future__ import annotations

import re
import secrets
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

from .netguard import open_same_host

DISCLOSURE_PATHS = (
    "/.git/HEAD",
    "/.env",
    "/robots.txt",
    "/sitemap.xml",
)

# query-parameter names commonly used for client-controlled redirects
_REDIRECT_PARAMS = ("redirect", "redirect_uri", "return", "returnurl", "next",
                    "url", "dest", "destination", "continue", "callback")


def _safe_url(target: str) -> str:
    target = (target or "").strip()
    return target if "://" in target else "https://" + target


def _http_check(url: str, timeout: int = 8) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "sqrtech-validation/1.0"})
    try:
        with open_same_host(req, timeout) as res:
            body = res.read(65536)
            return {
                "url": url,
                "status": res.status,
                "content_type": res.headers.get("Content-Type", ""),
                "bytes": len(body),
                "body": body,
                "headers": {k.lower(): v for k, v in res.headers.items()},
            }
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "bytes": 0, "body": e.read(65536),
                "headers": {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}}
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return {"url": url, "status": None, "bytes": 0, "body": b"", "error": str(e)}


# -- structural confirmation: is the content really what the path claims? ----

def _confirms_git(check: dict) -> str | None:
    body = (check.get("body") or b"").decode("utf-8", "replace")
    if check["url"].endswith("/.git/HEAD"):
        return "ref" if re.match(r"^(ref:\s*refs/|[0-9a-f]{40}\b)", body.strip()) else None
    if check["url"].endswith("/.git/config"):
        return "config" if "[core]" in body or "[remote" in body else None
    return None


def _confirms_env(check: dict) -> bool:
    body = (check.get("body") or b"").decode("utf-8", "replace")
    lines = [l for l in body.splitlines() if l.strip() and not l.startswith("#")]
    hits = sum(1 for l in lines if re.match(r"^[A-Z][A-Z0-9_]*=", l))
    return bool(lines) and hits / len(lines) > 0.6


def _confirms_backup(check: dict) -> str | None:
    body = check.get("body") or b""
    if body[:2] == b"PK":
        return "zip archive"
    if b"<?php" in body[:4000]:
        return "PHP source"
    if b"DROP TABLE" in body[:8000] or b"INSERT INTO" in body[:8000]:
        return "SQL dump"
    return None


def _confirms_phpinfo(check: dict) -> bool:
    body = (check.get("body") or b"")[:8000].lower()
    return b"phpinfo()" in body or b"php version" in body


def _exposure_checks(base: str, text: str, timeout: int) -> list[dict]:
    out = []
    if not re.search(r"git|env|backup|sensitive|disclosure|config\.php|phpinfo", text):
        return out
    for path in DISCLOSURE_PATHS + ("/config.php.bak", "/backup.zip", "/phpinfo.php"):
        check = _http_check(urljoin(base.rstrip("/") + "/", path.lstrip("/")), timeout)
        if check.get("status") != 200:
            out.append(check)
            continue
        if path in ("/.git/HEAD", "/.git/config"):
            shape = _confirms_git(check)
            check["confirmed"] = shape is not None
            check["note"] = (f"content matches git {shape} format" if shape
                             else "HTTP 200 but content does not look like git data — likely a soft-404")
        elif path == "/.env":
            ok = _confirms_env(check)
            check["confirmed"] = ok
            check["note"] = ("content looks like KEY=VALUE env data" if ok
                             else "HTTP 200 but content is not shaped like an env file")
        elif path in ("/config.php.bak", "/backup.zip"):
            shape = _confirms_backup(check)
            check["confirmed"] = shape is not None
            check["note"] = (f"content matches {shape}" if shape
                             else "HTTP 200 but content does not match the expected file type")
        elif path == "/phpinfo.php":
            ok = _confirms_phpinfo(check)
            check["confirmed"] = ok
            check["note"] = ("content matches a phpinfo() page" if ok
                             else "HTTP 200 but content is not a phpinfo() page")
        # robots.txt / sitemap.xml have no leak to confirm — report plainly
        out.append(check)
    return out


# -- reflection confirmation: does an inert canary value come back raw? ------

def _forms_from_text(text: str) -> list[tuple[str, str]]:
    """(url_path, param_name) pairs named in the app tool's crawl data."""
    pairs = []
    for m in re.finditer(r'"action":\s*"([^"]*)".{0,400}?"inputs":\s*\[(.*?)\]', text, re.DOTALL):
        action = m.group(1) or "/"
        for name in re.findall(r'"name":\s*"([^"]+)"', m.group(2)):
            pairs.append((action, name))
    return pairs[:6]


def _reflection_checks(base: str, text: str, timeout: int) -> list[dict]:
    canary = "vck" + secrets.token_hex(4)
    marker = canary + "\"'<x>"
    checks = []
    seen = set()
    candidates = _forms_from_text(text)
    for name in re.findall(r'"name":\s*"([^"]+)"', text):
        if name.lower() in _REDIRECT_PARAMS:
            candidates.append((urlparse(base).path or "/", name))
    for path, name in candidates:
        if (path, name) in seen or len(seen) >= 5:
            continue
        seen.add((path, name))
        url = urljoin(base, path)
        parts = urlparse(url)
        q = parse_qs(parts.query)
        value = ("https://canary.invalid/" + canary) if name.lower() in _REDIRECT_PARAMS else marker
        q[name] = [value]
        probe = parts._replace(query=urlencode(q, doseq=True)).geturl()
        check = _http_check(probe, timeout)
        body = (check.get("body") or b"").decode("utf-8", "replace")
        if name.lower() in _REDIRECT_PARAMS:
            loc = check.get("headers", {}).get("location", "")
            check["kind"] = "open_redirect"
            check["param"] = name
            check["confirmed"] = canary in loc and "canary.invalid" in loc
            check["note"] = (f"Location header reflects the given URL unmodified: {loc!r}"
                             if check["confirmed"] else "redirect target is not attacker-controlled")
        else:
            raw = marker in body
            escaped = canary in body and not raw
            check["kind"] = "reflection"
            check["param"] = name
            check["confirmed"] = raw
            check["note"] = ("value is reflected UNESCAPED — a likely injection point into the page"
                             if raw else "value is HTML-escaped on output" if escaped
                             else "value was not reflected in the response")
        checks.append(check)
    return checks


def validate(target: str, observations: list[dict] | None = None,
             timeout: int = 8) -> tuple[str, list[dict]]:
    """Confirm low-risk web exposure and injection-point observations. Every
    probe is one inert GET; nothing here submits a real payload or credential."""
    base = _safe_url(target)
    parsed = urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "_Validation skipped: target is not a valid HTTP(S) URL._", []

    text = " ".join(f"{o.get('summary', '')} {o.get('detail', '')}" for o in (observations or []))

    checks: list[dict] = [_http_check(base, timeout)]
    checks += _exposure_checks(base, text.lower(), timeout)
    checks += _reflection_checks(base, text, timeout)

    root = checks[0]
    headers = root.get("headers", {})
    for name in ("strict-transport-security", "content-security-policy",
                 "x-frame-options", "x-content-type-options"):
        status = "present" if headers.get(name) else "missing"
        checks.append({"url": base, "header": name, "status": status})

    lines = [
        "## Finding Validation — read-only confirmation",
        "",
        "_Operator-approved validation only. No exploit, payload, credential attack, "
        "state change, or active vulnerability exploitation was attempted — each check "
        "below is a single inert HTTP request._",
        "",
    ]
    for check in checks:
        if "header" in check:
            lines.append(f"- `{check['header']}`: **{check['status']}**")
        elif "kind" in check:
            mark = "CONFIRMED" if check["confirmed"] else "not confirmed"
            lines.append(f"- {check['kind']} on param `{check['param']}` at `{check['url'].split('?')[0]}`: "
                         f"**{mark}** — {check['note']}")
        elif "confirmed" in check:
            mark = "CONFIRMED" if check["confirmed"] else "unconfirmed"
            lines.append(f"- `{check['url']}`: HTTP {check.get('status')}, **{mark}** — {check['note']}")
        else:
            status = check.get("status")
            detail = f"HTTP {status}" if status is not None else f"error: {check.get('error', 'unknown')}"
            lines.append(f"- `{check['url']}`: {detail}; {check.get('bytes', 0)} bytes received")
    # Evidence shouldn't balloon with full bodies; strip them before returning.
    for c in checks:
        c.pop("body", None)
    return "\n".join(lines), checks
