"""Shared helpers for the pure-Python probes: a bounded same-host GET, DNS
lookups through `dig`, and the ISSUE lines that become derived findings."""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..netguard import open_same_host
from .base import run_cmd

MAX_BODY = 1_000_000


@dataclass
class Page:
    url: str
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name), "")

    def all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name]


def get(url: str, timeout: int = 15) -> Page | None:
    """GET that never leaves the requested host. None when nothing answered."""
    req = urllib.request.Request(url, headers={"User-Agent": "sara"})
    try:
        with open_same_host(req, timeout) as r:
            return Page(r.geturl(), r.status, r.getheaders(),
                        r.read(MAX_BODY).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        with e:
            return Page(url, e.code, list(e.headers.items()) if e.headers else [],
                        e.read(MAX_BODY).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 — refused, timed out, TLS failure, not HTTP
        return None


def origin(target: str, timeout: int = 15) -> tuple[str, Page | None]:
    """(scheme://host[:port], front page), preferring https for a bare host."""
    if "://" in target:
        p = urlparse(target)
        base = f"{p.scheme}://{p.netloc}"
        return base, get(base + "/", timeout)
    host = target.split("/")[0]
    for scheme in ("https", "http"):
        page = get(f"{scheme}://{host}/", timeout)
        if page:
            return f"{scheme}://{host}", page
    return f"https://{host}", None


def dig(name: str, rtype: str) -> tuple[str, list[str]]:
    """(status, values) for one lookup, e.g. ("NXDOMAIN", []). Status is
    "ERROR" when no resolver answered, which must not be read as "no record"."""
    rc, out, _ = run_cmd(["dig", "+time=3", "+tries=2", "+noall", "+comments", "+answer",
                          "-q", name, "-t", rtype], timeout=20)
    status = "ERROR"
    values = []
    for line in out.splitlines():
        if line.startswith(";") and "status:" in line:
            status = line.split("status:", 1)[1].split(",")[0].strip()
        elif line and not line.startswith(";"):
            parts = line.split(None, 4)
            if len(parts) == 5 and parts[3].upper() == rtype.upper():
                values.append(parts[4].strip())
    return (status if rc == 0 else "ERROR"), values


def txt(values: list[str]) -> list[str]:
    """Join the quoted 255-byte chunks a TXT record is split into."""
    return ["".join(v.split('"')[1::2]) if '"' in v else v for v in values]


def one_line(value, limit: int = 200) -> str:
    """Target-supplied text made safe to embed in a line-based report."""
    return " ".join(str(value).split())[:limit]


def report(issues: list[tuple[str, str, str]], facts: list[str]) -> str:
    lines = [f"ISSUE [{sev}] {one_line(title)}: {one_line(why, 400)}" for sev, title, why in issues]
    # facts carry target text; the prefix stops one from posing as an ISSUE line
    return "\n".join(lines + [f"- {one_line(f, 400)}" for f in facts])


def summarize(issues: list[tuple[str, str, str]], clean: str) -> str:
    if not issues:
        return clean
    return f"{len(issues)} issue(s): " + "; ".join(f"{t} [{s}]" for s, t, _ in issues)


def schema(name: str, description: str, target: str) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object",
                       "properties": {"target": {"type": "string", "description": target}},
                       "required": ["target"]}}}
