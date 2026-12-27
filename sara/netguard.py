"""HTTP helpers that keep in-process requests inside their intended boundary.

`urllib` follows redirects by default, so an in-scope target could bounce a
probe to an out-of-scope (or internal) host. Every stdlib request the framework
makes goes through one of these openers instead.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when it stays on the same host; otherwise the 3xx
    is surfaced to the caller as an HTTPError with that status code."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if (urlparse(newurl).hostname or "").lower() != (urlparse(req.full_url).hostname or "").lower():
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _PublicOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        ok, reason = is_public_url(newurl)
        if not ok:
            raise urllib.error.URLError(f"redirect refused: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SCOPED = urllib.request.build_opener(_SameHostRedirects)
_PUBLIC = urllib.request.build_opener(_PublicOnlyRedirects)


_http = threading.local()


def start_http_capture() -> None:
    """Start logging this thread's target requests (method, URL, status, timing)."""
    _http.log = []


def drain_http_capture() -> list[dict]:
    log = getattr(_http, "log", None) or []
    _http.log = None
    return log


def note_request(req, status: int, headers, started: float, method: str = "") -> None:
    log = getattr(_http, "log", None)
    if log is None:
        return
    url = getattr(req, "full_url", req)
    log.append({"method": method or (req.get_method() if hasattr(req, "get_method") else "GET"),
                "url": url, "host": urlparse(url).hostname or "", "status_code": status,
                "content_type": (headers.get("Content-Type", "") if headers else ""),
                "duration_ms": int((time.monotonic() - started) * 1000)})


def _recorded(opener, req, timeout: float):
    started = time.monotonic()
    try:
        res = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        note_request(req, e.code, e.headers, started)
        raise
    note_request(req, res.status, res.headers, started)
    return res


def open_same_host(req, timeout: float):
    """urlopen for target probes: never leaves the requested host."""
    return _recorded(_SCOPED, req, timeout)


def is_public_url(url: str) -> tuple[bool, str]:
    """True only for http(s) URLs whose every resolved address is public."""
    try:
        p = urlparse(url)
        host, port = p.hostname, p.port
    except ValueError as e:
        return False, f"unparseable URL ({e})"
    if p.scheme not in ("http", "https") or not host:
        return False, "only http(s) URLs are allowed"
    try:
        infos = socket.getaddrinfo(host, port or 443)
    except (socket.gaierror, UnicodeError) as e:
        return False, f"cannot resolve {host} ({e})"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            return False, f"{host} resolves to a non-public address ({ip})"
    return True, "public"


def open_public(req, timeout: float):
    """urlopen for OSINT research: refuses internal, loopback and metadata hosts."""
    ok, reason = is_public_url(req.full_url)
    if not ok:
        raise urllib.error.URLError(reason)
    return _recorded(_PUBLIC, req, timeout)
