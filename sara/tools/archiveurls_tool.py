"""Archive URL discovery (gau / waybackurls) — passive OSINT.

Pulls historically-known URLs for an authorized domain from public archives
(Wayback Machine, Common Crawl, URLScan, etc.). This is fully passive with
respect to the target: the requests go to the archive services, not to the
target host. Great for surfacing old endpoints, parameters and files.
"""

from __future__ import annotations

from urllib.parse import urlparse

from .base import ToolResult, binary_available, not_installed, run_cmd

# order of preference
CANDIDATES = ["gau", "waybackurls"]
INSTALL = ("go install github.com/lc/gau/v2/cmd/gau@latest  "
           "(or: go install github.com/tomnomnom/waybackurls@latest)")


def _domain(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = urlparse(t).netloc or t
    return t.split("/")[0].lstrip("*.").lower()


def run(target: str, timeout: int = 180) -> ToolResult:
    tool = next((c for c in CANDIDATES if binary_available(c)), None)
    if tool is None:
        return not_installed("urls", target, "gau/waybackurls", INSTALL)
    domain = _domain(target)
    if tool == "gau":
        rc, out, err = run_cmd(["gau", "--subs", domain], timeout=timeout)
    else:  # waybackurls reads the domain on stdin
        rc, out, err = run_cmd(["waybackurls"], timeout=timeout, input_text=domain + "\n")
    urls = sorted({l.strip() for l in out.splitlines() if l.strip().startswith("http")})
    exts: dict[str, int] = {}
    for u in urls:
        p = urlparse(u).path
        if "." in p.rsplit("/", 1)[-1]:
            e = p.rsplit(".", 1)[-1].lower()[:8]
            exts[e] = exts.get(e, 0) + 1
    top = ", ".join(f"{e}×{n}" for e, n in sorted(exts.items(), key=lambda x: -x[1])[:8])
    return ToolResult(
        "urls", domain, rc == 0,
        f"{tool}: {len(urls)} archived URL(s) for {domain}" + (f"; file types: {top}" if top else ""),
        data={"tool": tool, "urls": urls[:1000], "extensions": exts}, raw=(out or err)[:8000],
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "urls",
        "description": ("Passively discover historically-known URLs/endpoints for an in-scope "
                        "domain from public archives (Wayback/Common Crawl via gau/waybackurls). "
                        "Queries archive services, not the target."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "Domain (in scope)."}},
            "required": ["target"],
        },
    },
}
