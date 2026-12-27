"""Katana wrapper (ProjectDiscovery) — web crawler / endpoint mapper.

Crawls an authorized web app to enumerate reachable URLs, endpoints and
JavaScript-referenced paths. This is reconnaissance: it follows links and
parses responses, the same traffic a browser makes. It does not fuzz or
attack anything it finds.
"""

from __future__ import annotations

from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "katana"
INSTALL = "brew install katana  (or: go install github.com/projectdiscovery/katana/cmd/katana@latest)"


def run(target: str, depth: int = 2, timeout: int = 180) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("katana", target, BINARY, INSTALL)
    url = target if "://" in target else "http://" + target
    depth = max(1, min(int(depth or 2), 4))
    # -jc: parse JS for endpoints; -nc: no colour; -silent: urls only; -kf: known files.
    argv = [BINARY, "-u", url, "-silent", "-nc", "-jc", "-d", str(depth)]
    rc, out, err = run_cmd(argv, timeout=timeout)
    urls = sorted({l.strip() for l in out.splitlines() if l.strip().startswith("http")})
    host = urlparse(url).netloc
    paths = sorted({urlparse(u).path for u in urls if urlparse(u).netloc == host and urlparse(u).path})
    return ToolResult(
        "katana", target, rc == 0,
        f"katana crawled depth={depth}: {len(urls)} URL(s), {len(paths)} unique path(s)",
        data={"depth": depth, "urls": urls[:400], "paths": paths[:400]}, raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "katana",
        "description": ("Crawl an in-scope web app to enumerate reachable URLs, endpoints and "
                        "JS-referenced paths (recon only — follows links, does not fuzz/attack)."),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or URL (in scope)."},
                "depth": {"type": "integer", "description": "Crawl depth 1-4 (default 2)."},
            },
            "required": ["target"],
        },
    },
}
