"""Application inspection — deep, read-only HTTP enumeration (stdlib).

Gathers as much information about a running web application as possible
WITHOUT attacking it: shallow crawl, forms/inputs/endpoints, JS references,
HTML comments, framework fingerprint, and checks for common
information-disclosure paths. Every request is a plain GET; nothing is
submitted, injected, or brute-forced.
"""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from ..netguard import open_same_host
from .base import ToolResult

UA = "sara/0.1 (authorized assessment)"

# Dangerous methods to flag if a server actually advertises them — we never
# invoke them, only read what OPTIONS/Allow headers say is accepted.
_RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}
# An Origin that cannot possibly be legitimate for the target, used only to
# see whether the server reflects an arbitrary Origin back (CORS misconfig
# detection) — no request body, no state change, same as any GET.
_PROBE_ORIGIN = "https://sara-cors-probe.invalid"


def _mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-stdlib MurmurHash3 x86:32 — matches Shodan's http.favicon.hash,
    which is mmh3.hash() of the favicon's base64-encoded bytes. Implemented
    locally so this stays dependency-free (no third-party mmh3 package)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h = seed & 0xFFFFFFFF
    nblocks = length // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:i * 4 + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4:]
    k = 0
    for i, b in enumerate(reversed(tail)):
        k = (k << 8) | b
    if tail:
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h  # Shodan reports signed int32

# Common info-disclosure / interesting paths. Requesting a known path and
# noting the status is standard recon, not exploitation.
SENSITIVE_PATHS = [
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
    ".git/HEAD", ".env", ".svn/entries", ".DS_Store",
    "server-status", "server-info", "phpinfo.php",
    "actuator/health", "actuator/env", "swagger.json", "openapi.json",
    "api/", "admin/", "login", "wp-login.php", "config.php.bak", "backup.zip",
]


class _Extractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: set[str] = set()
        self.scripts: set[str] = set()
        self.forms: list[dict] = []
        self.generator: str | None = None
        self._cur_form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.add(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.add(a["src"])
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content")
        elif tag == "form":
            self._cur_form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": []}
        elif tag in ("input", "select", "textarea") and self._cur_form is not None:
            self._cur_form["inputs"].append({"name": a.get("name"), "type": a.get("type", tag)})

    def handle_endtag(self, tag):
        if tag == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None


def _get(url: str, timeout: int = 15, method: str = "GET", extra_headers: dict | None = None):
    headers = {"User-Agent": UA, **(extra_headers or {})}
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with open_same_host(req, timeout) as r:
            body = r.read(400_000)  # cap body
            return r.status, {k.lower(): v for k, v in r.getheaders()}, body
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}, b""
    except Exception:
        return None, {}, b""


# Quoted strings shaped like a backend API route. Deliberately conservative
# (a handful of common prefixes/suffixes) so this reports real candidates,
# not every relative path a bundler emits for its own chunks/assets.
_API_PATH_RE = re.compile(
    r"""["'](/(?:api|v[0-9]+|rest|graphql|internal|admin)[a-zA-Z0-9_\-/{}:.]{0,120})["']""")
# fetch("url"[, {method:"POST"}]) / fetch(`url`)
_FETCH_RE = re.compile(r"""fetch\(\s*[`"']([^`"']{1,200})[`"'](?:\s*,\s*\{[^}]*?method\s*:\s*[`"'](\w+)[`"'])?""", re.DOTALL)
# axios.get/post/put/delete/patch("url")  and  axios({method:"post", url:"..."})
_AXIOS_METHOD_RE = re.compile(r"""axios\.(get|post|put|delete|patch)\(\s*[`"']([^`"']{1,200})[`"']""")
_AXIOS_CONFIG_RE = re.compile(
    r"""axios\(\s*\{[^}]*?method\s*:\s*[`"'](\w+)[`"'][^}]*?url\s*:\s*[`"']([^`"']{1,200})[`"']""", re.DOTALL)
_AJAX_RE = re.compile(
    r"""\$\.ajax\(\s*\{[^}]*?url\s*:\s*[`"']([^`"']{1,200})[`"'][^}]*?(?:method|type)\s*:\s*[`"'](\w+)[`"']""", re.DOTALL)
# named GraphQL operations in template-literal documents: `query GetUser(...`
_GRAPHQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[({]")


def _mine_js(text: str) -> dict:
    """Pull API-path candidates, (method,url) HTTP-client call sites, and
    named GraphQL operations out of one JS file's text. Static analysis only
    — nothing here makes a request; it just reads strings already present in
    code the browser already downloaded as part of the normal page load."""
    paths = {m.group(1) for m in _API_PATH_RE.finditer(text)}
    calls: set[tuple[str, str]] = set()
    for m in _FETCH_RE.finditer(text):
        url, method = m.group(1), (m.group(2) or "GET").upper()
        if url.startswith("/") or "://" in url:
            calls.add((method, url))
    for m in _AXIOS_METHOD_RE.finditer(text):
        calls.add((m.group(1).upper(), m.group(2)))
    for m in _AXIOS_CONFIG_RE.finditer(text):
        calls.add((m.group(1).upper(), m.group(2)))
    for m in _AJAX_RE.finditer(text):
        calls.add((m.group(2).upper(), m.group(1)))
    ops = sorted(set(_GRAPHQL_OP_RE.findall(text)))
    return {"paths": paths, "calls": calls, "graphql_ops": ops}


def _favicon(origin: str, timeout: int) -> dict | None:
    status, _h, body = _get(origin + "/favicon.ico", timeout)
    if not status or status >= 400 or not body:
        return None
    b64 = base64.encodebytes(body)  # matches Shodan's http.favicon.hash input
    return {"md5": hashlib.md5(body, usedforsecurity=False).hexdigest(), "mmh3": _mmh3_32(b64), "size": len(body)}


def _cors_and_methods(base: str, timeout: int) -> dict:
    """Read-only checks: does the server reflect an arbitrary Origin (with
    credentials allowed, that's a real cross-origin data-theft risk), and
    which HTTP methods does it say it accepts (OPTIONS is itself a safe,
    idempotent method — this never calls PUT/DELETE/etc., only asks)."""
    out: dict = {}
    status, headers, _b = _get(base, timeout, extra_headers={"Origin": _PROBE_ORIGIN})
    acao = headers.get("access-control-allow-origin")
    acac = (headers.get("access-control-allow-credentials") or "").lower() == "true"
    if acao:
        out["cors_allow_origin"] = acao
        out["cors_allow_credentials"] = acac
        out["cors_reflects_arbitrary_origin"] = (acao == _PROBE_ORIGIN or acao == "*")
        if (acao == _PROBE_ORIGIN) and acac:
            out["cors_misconfig"] = "reflects any Origin AND allows credentials — cross-origin reads of authenticated data"
    _status, opt_headers, _b2 = _get(base, timeout, method="OPTIONS")
    allow = opt_headers.get("allow") or opt_headers.get("access-control-allow-methods") or ""
    methods = sorted({m.strip().upper() for m in allow.split(",") if m.strip()})
    if methods:
        out["methods_advertised"] = methods
        risky = sorted(set(methods) & _RISKY_METHODS)
        if risky:
            out["risky_methods_advertised"] = risky
    return out


def _fingerprint(headers: dict, generator: str | None, body: bytes) -> list[str]:
    fp = []
    if generator:
        fp.append(f"generator: {generator}")
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if h in headers:
            fp.append(f"{h}: {headers[h]}")
    sc = headers.get("set-cookie", "")
    for marker, tech in (("PHPSESSID", "PHP"), ("JSESSIONID", "Java"),
                         ("csrftoken", "Django"), ("laravel_session", "Laravel"),
                         ("wordpress", "WordPress"), ("ci_session", "CodeIgniter")):
        if marker.lower() in sc.lower():
            fp.append(f"cookie→{tech}")
    if b"wp-content" in body:
        fp.append("WordPress (wp-content)")
    return fp


def run(target: str, max_pages: int = 12, timeout: int = 15) -> ToolResult:
    base = target if "://" in target else "https://" + target
    parsed = urllib.parse.urlparse(base)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.netloc

    status, headers, body = _get(base, timeout)
    if status is None:
        return ToolResult("app", target, False, f"no HTTP response from {base}")

    ex = _Extractor()
    try:
        ex.feed(body.decode("utf-8", "replace"))
    except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
        pass

    # shallow same-host crawl for more forms/endpoints
    seen = {base}
    queue = [urllib.parse.urljoin(base, l) for l in list(ex.links)[:max_pages]]
    for url in queue:
        if len(seen) >= max_pages:
            break
        p = urllib.parse.urlparse(url)
        if p.netloc != host or p.scheme not in ("http", "https") or url in seen:
            continue
        seen.add(url)
        s, _h, b = _get(url, timeout)
        if b:
            try:
                ex.feed(b.decode("utf-8", "replace"))
            except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass

    # comments & emails from the root body
    text = body.decode("utf-8", "replace")
    comments = re.findall(r"<!--(.*?)-->", text, re.DOTALL)[:20]
    emails = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)))[:20]

    # static JS-bundle mining: fetch a bounded number of the page's own linked
    # .js files and pull out API-path candidates, HTTP-client call sites, and
    # named GraphQL operations. Still read-only — nothing here is requested
    # beyond the bundles the page already told the browser to load.
    api_paths: set[str] = set()
    api_calls: set[tuple[str, str]] = set()
    graphql_ops: set[str] = set()
    js_urls = sorted({urllib.parse.urljoin(base, s) for s in ex.scripts})
    for js_url in js_urls[:10]:
        p = urllib.parse.urlparse(js_url)
        if p.netloc != host or p.scheme not in ("http", "https"):
            continue
        s, _h, b = _get(js_url, timeout)
        if not b:
            continue
        mined = _mine_js(b.decode("utf-8", "replace"))
        api_paths |= mined["paths"]
        api_calls |= mined["calls"]
        graphql_ops |= set(mined["graphql_ops"])
    # the root HTML itself may inline a <script> with API calls too
    mined_inline = _mine_js(text)
    api_paths |= mined_inline["paths"]
    api_calls |= mined_inline["calls"]
    graphql_ops |= set(mined_inline["graphql_ops"])

    # sensitive path checks
    disclosures = []
    for path in SENSITIVE_PATHS:
        s, h, b = _get(origin + "/" + path, timeout)
        if s and s < 400:
            disclosures.append({"path": "/" + path, "status": s,
                                "len": len(b), "type": h.get("content-type", "")})

    fp = _fingerprint(headers, ex.generator, body)
    endpoints = sorted({urllib.parse.urljoin(base, l) for l in ex.links})[:100]
    favicon = _favicon(origin, timeout)
    cors = _cors_and_methods(base, timeout)
    data = {
        "base": base, "root_status": status,
        "info_disclosure": disclosures,
        "fingerprint": fp,
        "pages_crawled": len(seen),
        "forms": ex.forms[:30],
        "endpoints": endpoints,
        "scripts": sorted(ex.scripts)[:50],
        "html_comments": [c.strip()[:200] for c in comments if c.strip()],
        "emails": emails,
        "favicon": favicon,
        "api_paths": sorted(api_paths)[:100],
        "js_api_calls": sorted(f"{m} {u}" for m, u in api_calls)[:100],
        "graphql_operations": sorted(graphql_ops)[:50],
        **cors,
    }
    extra = []
    if favicon:
        extra.append(f"favicon mmh3={favicon['mmh3']}")
    if cors.get("cors_misconfig"):
        extra.append("CORS MISCONFIG")
    if cors.get("risky_methods_advertised"):
        extra.append(f"methods: {', '.join(cors['risky_methods_advertised'])}")
    if api_paths or api_calls:
        extra.append(f"{len(api_paths)} JS API path(s), {len(api_calls)} call site(s)")
    if graphql_ops:
        extra.append(f"GraphQL ops: {', '.join(sorted(graphql_ops)[:5])}")
    summary = (
        f"status={status}, {len(seen)} page(s), {len(ex.forms)} form(s), "
        f"{len(endpoints)} endpoint(s), {len(disclosures)} interesting path(s); "
        f"fp=[{', '.join(fp) or 'none'}]"
        + ("; " + "; ".join(extra) if extra else "")
    )
    return ToolResult("app", target, True, summary, data=data)


SCHEMA = {
    "type": "function",
    "function": {
        "name": "app",
        "description": (
            "Deeply inspect a running web application on an in-scope host (read-only): "
            "crawl pages, list forms/inputs/endpoints/scripts, fingerprint the framework, "
            "check common information-disclosure paths, hash the favicon (md5 + Shodan-"
            "compatible mmh3, for cross-host correlation), check for CORS "
            "misconfiguration and risky HTTP methods via a safe OPTIONS request, and mine "
            "the page's own linked .js bundles for API-path candidates, fetch/axios/ajax "
            "call sites (method+url), and named GraphQL operations. Does not attack or "
            "submit anything — purely reads what's already downloaded."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host/URL (in scope)."},
                "max_pages": {"type": "integer", "description": "Crawl page cap (default 12)."},
            },
            "required": ["target"],
        },
    },
}
