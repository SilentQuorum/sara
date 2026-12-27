"""CMS and technology fingerprinting via known version-file paths, meta tags,
response headers and generator strings. Pure-Python, no external binary."""

from __future__ import annotations

import json
import re

from .base import ToolResult
from ._probe import get, origin, one_line, report, schema, summarize

_GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_POWERED = re.compile(r'Powered by\s+([A-Za-z][\w. ]{1,40})', re.I)

_VERSION_PATHS: list[tuple[str, str, re.Pattern]] = [
    ("/wp-login.php", "WordPress", re.compile(r'ver=([\d.]+)')),
    ("/wp-includes/js/wp-embed.min.js", "WordPress", re.compile(r'ver=([\d.]+)')),
    ("/CHANGELOG.txt", "Drupal", re.compile(r'Drupal ([\d.]+)')),
    ("/core/CHANGELOG.txt", "Drupal", re.compile(r'Drupal ([\d.]+)')),
    ("/administrator/manifests/files/joomla.xml", "Joomla", re.compile(r'<version>([\d.]+)</version>')),
    ("/language/en-GB/install.xml", "Joomla", re.compile(r'<version>([\d.]+)</version>')),
    ("/sites/all/modules/README.txt", "Drupal", re.compile(r'Drupal ([\d.]+)')),
    ("/feed/", "WordPress", re.compile(r'generator>https?://wordpress\.org/\?v=([\d.]+)<')),
    ("/misc/drupal.js", "Drupal", re.compile(r'Drupal[\s.]([\d.]+)')),
]

_TECH_HEADERS = {
    "x-powered-by": None,
    "server": None,
    "x-aspnet-version": "ASP.NET",
    "x-drupal-cache": "Drupal",
    "x-generator": None,
    "x-shopify-stage": "Shopify",
    "x-varnish": "Varnish",
    "x-cache": None,
    "via": None,
}

_JS_PATHS: list[tuple[str, str]] = [
    ("/assets/application-", "Ruby on Rails"),
    ("/static/js/main.", "React (CRA)"),
    ("/_next/", "Next.js"),
    ("/__nuxt/", "Nuxt.js"),
    ("/sites/default/files/", "Drupal"),
]


def run(target: str, timeout: int = 15) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("fingerprint", target, False, f"no HTTP response from {target}")

    techs: dict[str, str] = {}
    issues, facts = [], []

    for name, label in _TECH_HEADERS.items():
        val = front.header(name)
        if val:
            key = label or val.split("/")[0].split()[0]
            version = re.search(r'([\d]+\.[\d]+[\d.]*)', val)
            techs[key] = version.group(1) if version else ""
            facts.append(f"header {name}: {one_line(val)}")

    m = _GENERATOR.search(front.body[:50_000])
    if m:
        gen = m.group(1).strip()
        parts = gen.rsplit(" ", 1)
        name = parts[0]
        ver = parts[1] if len(parts) == 2 and re.match(r'[\d.]+', parts[1]) else ""
        techs[name] = ver or techs.get(name, "")
        facts.append(f"meta generator: {one_line(gen)}")

    m = _POWERED.search(front.body[:50_000])
    if m and m.group(1) not in techs:
        techs[m.group(1).strip()] = ""

    for src, framework in _JS_PATHS:
        if src in front.body[:100_000]:
            techs.setdefault(framework, "")

    for path, cms, pattern in _VERSION_PATHS:
        if cms in techs and techs[cms]:
            continue
        page = get(f"{base}{path}", timeout)
        if page and page.status == 200 and page.body:
            vm = pattern.search(page.body[:20_000])
            if vm:
                techs[cms] = vm.group(1)
                facts.append(f"{path}: {cms} {vm.group(1)}")

    for name, ver in techs.items():
        if ver:
            issues.append(("info", f"{name} {ver} detected",
                           f"Version {ver} is exposed; check for known CVEs."))
        else:
            facts.append(f"technology: {name}")

    return ToolResult("fingerprint", target, True,
                      summarize(issues, f"{len(techs)} technologies detected, no versions exposed")
                      if issues else f"{len(techs)} technologies detected, no versions exposed",
                      data={"url": base, "technologies": techs},
                      raw=report(issues, facts))


SCHEMA = schema("fingerprint", "Identify the CMS, framework and server stack of a target from "
                "meta tags, response headers, generator strings and known version-file paths. "
                "Pure Python, no binary needed.",
                "URL or host (in scope).")
