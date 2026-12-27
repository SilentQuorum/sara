"""Internet research (read-only OSINT).

Fetches a public web page's text, or runs a web search, so the agent can look
up advisories, CVE detail, vendor docs, default-credential lists, etc. This is
information retrieval only — a plain GET of public web content. It does not and
must not be used to interact with the assessment target (that is what the
scanning tools, with scope enforcement, are for).
"""

from __future__ import annotations

import re
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from ..netguard import open_public
from .base import ToolResult

UA = "sara-research/0.1"
SEARCH_URL = "https://html.duckduckgo.com/html/?q="


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.skip = 0
        self.buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            t = data.strip()
            if t:
                self.buf.append(t)


def _get(url: str, timeout: int = 20) -> tuple[int | None, bytes, str | None]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with open_public(req, timeout) as r:
            return r.status, r.read(600_000), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(600_000), None
    except urllib.error.URLError as e:
        return None, b"", str(e.reason)
    except (TimeoutError, OSError, ValueError) as e:
        return None, b"", str(e)


def _fetch_page(url: str, timeout: int = 20) -> ToolResult:
    status, body, error = _get(url, timeout=timeout)
    if status is None:
        return ToolResult("research", url, False,
                          f"could not fetch {url}: {error or 'unknown network error'}")
    p = _Text()
    try:
        p.feed(body.decode("utf-8", "replace"))
    except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
        pass
    text = re.sub(r"\s+\n", "\n", " ".join(p.buf))
    ok = 200 <= status < 300
    return ToolResult("research", url, ok,
                      f"fetched {url} (HTTP {status}), {len(text)} chars text",
                      data={"url": url, "status": status}, raw=text[:6000])


def _search(query: str, timeout: int = 20) -> ToolResult:
    status, body, error = _get(SEARCH_URL + urllib.parse.quote(query), timeout=timeout)
    if status is None:
        return ToolResult("research", query, False,
                          f"search failed for {query!r}: {error or 'unknown network error'}")
    if not 200 <= status < 300:
        return ToolResult("research", query, False,
                          f"search returned HTTP {status} for {query!r}")
    html = body.decode("utf-8", "replace")
    results = []
    for m in re.finditer(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html, re.DOTALL):
        href, title = m.group(1), re.sub(r"<[^>]+>", "", m.group(2)).strip()
        # DDG wraps real URL in uddg param
        q = urllib.parse.urlparse(href)
        real = urllib.parse.parse_qs(q.query).get("uddg", [href])[0]
        results.append({"title": title, "url": real})
        if len(results) >= 8:
            break
    lines = [f"{i+1}. {r['title']}\n   {r['url']}" for i, r in enumerate(results)]
    return ToolResult("research", query, bool(results),
                      f"{len(results)} search result(s) for {query!r}",
                      data={"results": results}, raw="\n".join(lines))


def run(query: str, timeout: int = 20) -> ToolResult:
    q = (query or "").strip()
    if not q:
        return ToolResult("research", "", False, "empty research query")
    if q.startswith("http://") or q.startswith("https://"):
        return _fetch_page(q, timeout=timeout)
    return _search(q, timeout=timeout)


SCHEMA = {
    "type": "function",
    "function": {
        "name": "research",
        "description": (
            "Read-only internet research (OSINT): pass a URL to fetch that page's text, "
            "or a search phrase to get top web results. Use it to look up CVE/advisory "
            "detail, vendor docs, or background. It only reads public web content; it does "
            "not touch the assessment target."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "A URL to fetch, or a search phrase."},
            },
            "required": ["query"],
        },
    },
}
