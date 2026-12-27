"""Scope enforcement — the core guardrail.

Default-deny: a target is allowed ONLY if it matches an entry in the loaded
scope file. Everything else is refused before any tool runs. This is what
keeps an autonomous agent from wandering off your authorized targets.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


# A plain DNS label sequence. No leading dash (argv injection) and none of the
# characters that different URL parsers disagree about (? # @ , \\ spaces).
_HOSTNAME = re.compile(r"[a-z0-9_]([a-z0-9_-]*)(\.[a-z0-9_-]+)*")


class ScopeError(Exception):
    """Raised when a target is out of scope or scope config is invalid."""


@dataclass
class Scope:
    allow_hosts: set[str] = field(default_factory=set)
    allow_cidrs: list[ipaddress._BaseNetwork] = field(default_factory=list)
    resolve_dns: bool = True
    _raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Scope":
        p = Path(path)
        if not p.exists():
            raise ScopeError(
                f"Scope file not found: {p}. Copy config/scope.example.json "
                f"to config/scope.json and list only targets you are "
                f"authorized to test."
            )
        data = json.loads(p.read_text())
        hosts = {h.strip().lower() for h in data.get("allow_hosts", []) if h.strip()}
        cidrs = []
        for c in data.get("allow_cidrs", []):
            try:
                cidrs.append(ipaddress.ip_network(c, strict=False))
            except ValueError as e:
                raise ScopeError(f"Invalid CIDR in scope file: {c!r} ({e})")
        if not hosts and not cidrs:
            raise ScopeError(
                "Scope file defines no targets. Refusing to run with an empty "
                "scope (that would mean 'audit anything')."
            )
        return cls(
            allow_hosts=hosts,
            allow_cidrs=cidrs,
            resolve_dns=bool(data.get("resolve_dns", True)),
            _raw=data,
        )

    # -- normalization -----------------------------------------------------

    @staticmethod
    def normalize(target: str) -> str:
        """Strip scheme, path, port, credentials -> bare host or IP."""
        t = target.strip()
        if "://" in t:
            try:
                t = urlparse(t).hostname or ""
            except ValueError:
                return ""
        else:
            # strip any path
            t = t.split("/")[0]
            # strip :port (but keep bracketed IPv6)
            if t.startswith("["):
                t = t.split("]")[0].lstrip("[")
            elif t.count(":") == 1:
                t = t.split(":")[0]
        return t.strip().lower().rstrip(".")

    # -- the check ---------------------------------------------------------

    def check(self, target: str) -> tuple[bool, str]:
        """Return (allowed, reason). Never raises; used as a gate."""
        problem = self._malformed(target)
        if problem:
            return False, problem
        host = self.normalize(target)
        if not host:
            return False, f"could not parse a host from {target!r}"
        if self._as_ip(host) is None and not _HOSTNAME.fullmatch(host):
            return False, f"{host!r} is not a valid hostname or IP"

        # A bare "a.b.c.d/nn" is a whole network to tools like masscan, so the
        # entire range must be allowed, not just its first address.
        if "://" not in target:
            head, _, tail = target.strip().partition("/")
            if tail.isdigit() and self._as_ip(head) is not None:
                try:
                    wanted = ipaddress.ip_network(target.strip(), strict=False)
                except ValueError:
                    return False, f"invalid network {target!r}"
                if wanted.num_addresses > 1:
                    for net in self.allow_cidrs:
                        if wanted.version == net.version and wanted.subnet_of(net):
                            return True, f"{wanted} within allowed CIDR {net}"
                    return False, f"{wanted} is not contained in any allowed CIDR"

        # Direct IP?
        ip = self._as_ip(host)
        if ip is not None:
            for net in self.allow_cidrs:
                if ip in net:
                    return True, f"{ip} in allowed CIDR {net}"
            if host in self.allow_hosts:
                return True, f"{host} in allow_hosts"
            return False, f"{ip} not in any allowed CIDR or host entry"

        # Hostname: exact or dot-suffix match (sub.example.com matches example.com)
        for allowed in self.allow_hosts:
            if host == allowed or host.endswith("." + allowed):
                return True, f"{host} matches allow_hosts entry {allowed!r}"

        # Hostname not explicitly listed: optionally resolve and test CIDRs.
        if self.resolve_dns and self.allow_cidrs:
            ips = self._resolve(host)
            # every address must be allowed: the scanner may connect to any of them
            if ips and all(any(ip in net for net in self.allow_cidrs) for ip in ips):
                return True, f"{host} resolves only into allowed CIDRs"
            return False, (
                f"{host} is not in allow_hosts and resolves to no allowed CIDR"
            )

        return False, f"{host} is not in allow_hosts"

    def require(self, target: str) -> str:
        allowed, reason = self.check(target)
        if not allowed:
            raise ScopeError(f"OUT OF SCOPE: {target!r} refused — {reason}")
        return self.normalize(target)

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _malformed(target: str) -> str:
        t = (target or "").strip()
        if not t:
            return "empty target"
        if t.startswith("-"):
            return f"target {t!r} looks like a command-line option"
        if "\\" in t or any(c.isspace() or not c.isprintable() for c in t):
            return f"target {t!r} contains illegal characters"
        try:
            if "://" in t:
                u = urlparse(t)
                if u.scheme.lower() not in ("http", "https"):
                    return f"unsupported scheme {u.scheme!r}"
                if "@" in u.netloc:
                    return "credentials in a target URL are not allowed"
                u.port  # raises ValueError on a junk port
            else:
                head = t.split("/")[0]
                if "@" in head:
                    return "credentials in a target are not allowed"
                if head.count(":") == 1 and not head.rsplit(":", 1)[1].isdigit():
                    return f"invalid port in {t!r}"
        except ValueError as e:
            return f"unparseable target {t!r} ({e})"
        return ""

    @staticmethod
    def _as_ip(host: str):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    @staticmethod
    def _resolve(host: str) -> list:
        out = []
        try:
            for res in socket.getaddrinfo(host, None):
                try:
                    out.append(ipaddress.ip_address(res[4][0]))
                except ValueError:
                    pass
        except socket.gaierror:
            pass
        # de-dup, preserve order
        seen, uniq = set(), []
        for ip in out:
            if ip not in seen:
                seen.add(ip)
                uniq.append(ip)
        return uniq


# -- kill switch -----------------------------------------------------------

def kill_switch_engaged(workspace_root: str | os.PathLike) -> bool:
    """A file named STOP anywhere obvious halts the run immediately."""
    root = Path(workspace_root)
    for candidate in (root / "STOP", root / "config" / "STOP"):
        if candidate.exists():
            return True
    return False
