"""WPScan wrapper — WordPress enumeration (detection only).

Enumerates a WordPress site's version, plugins, themes, timthumbs, config
backups and usernames, and flags known-vulnerable components. This is the
ENUMERATION side of WPScan only — password/brute-force attacks (`--passwords`)
are never wired, by design.

Vulnerability data is richer with a WPScan API token; set WPSCAN_API_TOKEN in
the environment (operator-provided) and it is passed through. Enumeration works
without one.
"""

from __future__ import annotations

import json
import os

from .base import ToolResult, binary_available, not_installed, run_cmd


def _extract_json(out: str) -> dict:
    """Pull the scan JSON object out of wpscan stdout, tolerating a non-JSON
    preamble or a leading db-update object. Returns {} if none parses."""
    s = (out or "").strip()
    if not s:
        return {}
    dec = json.JSONDecoder()
    best = {}
    i = 0
    while i < len(s):
        brace = s.find("{", i)
        if brace < 0:
            break
        try:
            obj, end = dec.raw_decode(s, brace)
            if isinstance(obj, dict):
                # prefer the object that looks like the scan result
                if obj.get("version") or obj.get("main_theme") or obj.get("target_url") or obj.get("scan_aborted"):
                    best = obj
                elif not best:
                    best = obj
            i = end
        except json.JSONDecodeError:
            i = brace + 1
    return best

BINARY = "wpscan"
INSTALL = "gem install wpscan  (installed self-contained by tools/install.sh)"


def run(target: str, timeout: int = 300) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("wpscan", target, BINARY, INSTALL)
    url = target if "://" in target else "http://" + target
    token = os.environ.get("WPSCAN_API_TOKEN", "").strip()
    # vp/vt (VULNERABLE plugin/theme enumeration) require a WPScan API token;
    # without one wpscan ABORTS the whole scan. Fall back to the token-free
    # categories so version/plugin/theme/user DETECTION still works.
    enum = "vp,vt,tt,cb,dbe,u" if token else "p,t,tt,cb,dbe,u"
    argv = [BINARY, "--url", url, "--no-banner", "--format", "json",
            "--random-user-agent", "--enumerate", enum,
            "--detection-mode", "passive"]
    if token:
        argv += ["--api-token", token]
    rc, out, err = run_cmd(argv, timeout=timeout)
    doc = _extract_json(out)
    if doc.get("scan_aborted"):
        return ToolResult("wpscan", target, False,
                          f"wpscan aborted: {str(doc['scan_aborted'])[:160]}",
                          raw=(out or err)[:4000])
    if not doc.get("version") and not doc.get("main_theme") and "wordpress" not in (out + err).lower():
        return ToolResult("wpscan", target, False,
                          "target does not appear to be WordPress (nothing enumerated)",
                          raw=(out or err)[:4000])
    ver = (doc.get("version") or {}).get("number")
    plugins = list((doc.get("plugins") or {}).keys())
    themes = list((doc.get("themes") or {}).keys())
    users = list((doc.get("users") or {}).keys())
    vulns = 0
    for sec in ("version", "main_theme"):
        vulns += len(((doc.get(sec) or {}) or {}).get("vulnerabilities", []) or [])
    for grp in ("plugins", "themes"):
        for comp in (doc.get(grp) or {}).values():
            vulns += len((comp or {}).get("vulnerabilities", []) or [])
    return ToolResult(
        "wpscan", target, True,
        f"WordPress {ver or '?'}: {len(plugins)} plugin(s), {len(themes)} theme(s), "
        f"{len(users)} user(s), {vulns} known vuln(s) flagged",
        data={"version": ver, "plugins": plugins, "themes": themes,
              "users": users, "vulnerabilities": vulns},
        raw=(out or err)[:8000],
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "wpscan",
        "description": ("Enumerate an in-scope WordPress site: version, plugins, themes, users, "
                        "config backups, and known-vulnerable components (WPScan). Enumeration "
                        "only — no password/brute-force attacks."),
        "parameters": {
            "type": "object",
            "properties": {"target": {"type": "string", "description": "WordPress site URL (in scope)."}},
            "required": ["target"],
        },
    },
}
