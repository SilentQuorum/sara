"""Capability knowledge base: the tools the agent HAS and the techniques it KNOWS.

Two halves of the agent's "platform knowledge":

- **Tool set** — derived live from the tool registry (name, what it does,
  whether its binary is installed). Read-only; it reflects what is wired in.
- **Technique set** — reusable DETECTION / ENUMERATION playbooks (tactics): when
  to use them, the steps, and which tools they lean on. Seeded with recon
  tradecraft and **expandable, exportable and importable** so an operator can
  grow the agent's know-how over time.

The agent pulls the techniques relevant to its current goal into its planning
context, so it reuses known tactics to gather information accurately instead of
improvising each run.

Safety: techniques are enumeration/detection know-how only. This store does not
execute anything and is not a channel for injecting runnable exploit scripts —
new executable capability goes through a reviewed tool wrapper or the existing
sandboxed `analyze` path.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .fsutil import atomic_write

from . import tools as toolpkg

_WORD = re.compile(r"[a-z0-9]+")


def _toks(s: str) -> set[str]:
    return set(_WORD.findall((s or "").lower()))


# Seed tactics — detection/enumeration only.
SEED_TECHNIQUES = [
    {"name": "Web server & app fingerprinting",
     "when": "Target speaks HTTP/HTTPS and the stack is unknown.",
     "steps": ["Run httpx and headers to capture the Server header, status and title",
               "Run app to read the generator/meta, X-Powered-By and framework hints",
               "Record every product name with a version — it drives CVE lookup"],
     "tools": ["httpx", "headers", "app"], "tags": ["web", "fingerprint", "http", "version"]},
    {"name": "Information-disclosure sweep",
     "when": "A web app is reachable and you want low-noise, high-signal exposure.",
     "steps": ["Check /robots.txt and sitemap for referenced paths",
               "Probe /.git/HEAD, /.env, /.well-known, backup and config files via app/content",
               "Note any file that leaks source, secrets, versions or internal paths"],
     "tools": ["app", "content"], "tags": ["web", "disclosure", "paths", "secrets"]},
    {"name": "Version-to-CVE mapping",
     "when": "You have a product name with a concrete version.",
     "steps": ["Extract 'Product X.Y.Z' from banners/fingerprints",
               "Look it up (NVD + CISA KEV); flag KEV and exploit-referenced CVEs",
               "Use research to read the advisory for context — never fetch exploits"],
     "tools": ["research", "analyze"], "tags": ["cve", "version", "exploit", "kev"]},
    {"name": "Subdomain & DNS enumeration",
     "when": "Target is a domain and you want the wider attack surface.",
     "steps": ["Run subfinder/subdomains for passive + CT discovery",
               "Resolve each with dns; note A/AAAA/CNAME/MX and PTR",
               "Feed live hosts back into fingerprinting"],
     "tools": ["subfinder", "subdomains", "dns"], "tags": ["dns", "subdomain", "surface", "osint"]},
    {"name": "TLS / certificate inspection",
     "when": "An HTTPS service is present.",
     "steps": ["Run tls to read the certificate",
               "Harvest SAN entries — they often reveal sibling hostnames",
               "Note weak protocol/expiry issues"],
     "tools": ["tls"], "tags": ["tls", "cert", "https", "san"]},
    {"name": "Port & service discovery",
     "when": "You need the non-web surface or service versions.",
     "steps": ["Run nmap with service/version detection",
               "Record 'service product version' lines for CVE mapping",
               "Prioritise admin/db/remote-access services"],
     "tools": ["nmap"], "tags": ["ports", "services", "nmap", "version"]},
    {"name": "Security-header assessment",
     "when": "Any HTTP response is available.",
     "steps": ["Run headers and score HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Referrer/Permissions",
               "Flag server/version leakage",
               "Map each gap to a concrete remediation"],
     "tools": ["headers"], "tags": ["web", "headers", "hardening", "config"]},
    {"name": "Correlate, recall & derive",
     "when": "You have several observations and want accurate, non-duplicated findings.",
     "steps": ["Call recall to reuse facts already known about this target",
               "Call analyze (sandboxed) to parse banners, correlate versions and score risk",
               "Only assert what the observations support"],
     "tools": ["recall", "analyze"], "tags": ["correlate", "memory", "analysis", "accuracy"]},
]


class Playbook:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.techniques: list[dict] = []
        try:
            self.techniques = json.loads(self.path.read_text())
        except Exception:
            self._seed()
        if not self.techniques:
            self._seed()

    def _seed(self):
        self.techniques = []
        for t in SEED_TECHNIQUES:
            self.add_technique(origin="builtin", save=False, **t)
        self.save()

    def _names(self) -> set[str]:
        return {t["name"].strip().lower() for t in self.techniques}

    def add_technique(self, name, when="", steps=None, tools=None, tags=None,
                      origin="user", save=True) -> bool:
        name = (name or "").strip()
        if not name or name.lower() in self._names():
            return False
        self.techniques.append({
            "id": len(self.techniques) + 1,
            "name": name,
            "when": (when or "").strip(),
            "steps": [str(s).strip() for s in (steps or []) if str(s).strip()],
            "tools": [str(x).strip() for x in (tools or []) if str(x).strip()],
            "tags": [str(x).strip().lower() for x in (tags or []) if str(x).strip()],
            "kind": "detection",
            "origin": origin,
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        if save:
            self.save()
        return True

    def search(self, goal: str, k: int = 4) -> list[dict]:
        gt = _toks(goal)
        if not gt:
            return self.techniques[:k]
        scored = []
        for t in self.techniques:
            hay = _toks(" ".join([t["name"], t["when"], " ".join(t["tags"]), " ".join(t["tools"])]))
            score = len(gt & hay) + sum(1 for tag in t["tags"] if tag in gt)
            scored.append((score, t))
        scored.sort(key=lambda x: (-x[0], x[1]["id"]))
        hits = [t for s, t in scored if s > 0][:k]
        return hits or self.techniques[:k]

    def render_for_goal(self, goal: str, k: int = 4) -> str:
        hits = self.search(goal, k)
        if not hits:
            return ""
        lines = ["KNOWN TACTICS you have used before (reuse the relevant ones):"]
        for t in hits:
            steps = "; ".join(t["steps"])
            lines.append(f"- {t['name']} — when {t['when']} Tools: {', '.join(t['tools'])}. Steps: {steps}")
        return "\n".join(lines)

    def export(self) -> dict:
        return {"version": 1, "kind": "sara-playbook",
                "exported": datetime.now(timezone.utc).isoformat(),
                "techniques": self.techniques}

    def import_(self, data, merge: bool = True) -> int:
        items = data.get("techniques", data) if isinstance(data, dict) else data
        if not isinstance(items, list):
            return 0
        if not merge:
            self.techniques = []
        added = 0
        for t in items:
            if isinstance(t, dict) and self.add_technique(
                    name=t.get("name", ""), when=t.get("when", ""),
                    steps=t.get("steps", []), tools=t.get("tools", []),
                    tags=t.get("tags", []), origin=t.get("origin", "imported"), save=False):
                added += 1
        self.save()
        return added

    def save(self):
        atomic_write(self.path, json.dumps(self.techniques, indent=2, default=str))


# Short, curated descriptions of what each tool is for (the "tool set").
TOOL_DESC = {
    "subdomains": "Passive + CT subdomain discovery for a domain.",
    "subfinder": "Fast passive subdomain enumeration (subfinder).",
    "dns": "Resolve DNS records (A/AAAA/CNAME/MX/TXT/PTR).",
    "tls": "Inspect the TLS certificate (issuer, SANs, validity).",
    "headers": "Fetch and score HTTP security headers; flag leaks.",
    "app": "Read-only web-app crawl: forms, endpoints, fingerprint, disclosure paths, favicon hash, CORS/method checks, and JS-bundle API-path/GraphQL mining.",
    "httpx": "HTTP fingerprint: status, title, server, tech.",
    "nmap": "Port + service/version discovery.",
    "content": "Content/path discovery (feroxbuster/ffuf/gobuster) — brute a wordlist to find hidden endpoints.",
    "nuclei": "Template-based vulnerability detection (nuclei) — thousands of community signatures for known CVEs/misconfigs.",
    "whatweb": "Passive web tech fingerprint (whatweb -a1): server, CMS, frameworks, JS libs — reads the normal response, no URL guessing.",
    "wafw00f": "WAF/CDN detection: identifies whether a host sits behind Cloudflare/Akamai/etc. using benign discriminator requests.",
    "nikto": "Web-server misconfig & known-file detection (nikto). Tuning pinned to detection-only categories — no injection/DoS/cmd-exec/SQLi probes.",
    "katana": "Web crawler (katana): enumerates reachable URLs, endpoints and JS-referenced paths by following links (recon, no fuzzing).",
    "urls": "Passive archive URL discovery (gau/waybackurls): pulls historically-known URLs from Wayback/Common Crawl — queries the archives, not the target.",
    "naabu": "Fast TCP port discovery (naabu): reports which ports are open. Enumeration only; pair with nmap for service/version depth.",
    "masscan": "High-speed TCP port sweep (masscan) over a host/range. Enumeration only; needs root for raw sockets (else use naabu/nmap).",
    "amass": "Subdomain / attack-surface enumeration (OWASP Amass) in passive mode: OSINT sources only, no DNS brute-force of the target.",
    "arjun": "HTTP parameter discovery (arjun): finds hidden query/body params an endpoint accepts. Enumeration of the param surface; no value fuzzing/injection.",
    "dnsx": "DNS resolution & record toolkit (dnsx): A/AAAA/CNAME/MX/NS/TXT at speed. Passive — queries DNS, not the target host.",
    "tlsx": "TLS grabber (tlsx): certificate CN/SANs/issuer, negotiated version, and expired/self-signed/mismatched flags. Read-only handshake inspection.",
    "wpscan": "WordPress enumeration (WPScan): version, plugins, themes, users, config backups and known-vulnerable components. No password/brute-force attacks.",
    "theHarvester": "Passive OSINT (theHarvester): public emails, hosts and subdomains for a domain from open sources. Queries OSINT services, not the target.",
    "dnstwist": "Look-alike/typosquat domain detection (dnstwist): finds registered permutations of a domain for phishing/brand-impersonation recon. Never touches the target.",
    "burp": "Burp Suite Pro CRAWL-ONLY scan via REST API: maps the app and reports passively-detected issues. Active audit is never wired. Operator-gated.",
    "rustscan": "Fast bounded TCP port discovery for an in-scope host.",
    "zap": "OWASP ZAP passive baseline web scan; active audit mode is not enabled.",
    "shodan": "Passive Shodan host lookup for internet-facing exposure data.",
    "screenshot": "Capture a PNG of one in-scope URL with a local headless Chrome/Chromium — read-only, nothing clicked or submitted.",
    "webpolicy": "Judge cookie attributes and Content-Security-Policy quality, not just presence. One GET.",
    "wellknown": "Read robots.txt, security.txt, OpenID metadata and app links a site publishes about itself.",
    "cors": "Test for CORS misconfigurations: reflected origins, null origin, subdomain-prefix tricks, wildcard with credentials.",
    "methods": "Probe which HTTP methods a target accepts (PUT, DELETE, TRACE, PATCH, CONNECT). Flags dangerous 2xx responses.",
    "openredirect": "Test common redirect parameters (url, next, redirect_uri, etc.) for unvalidated open redirects.",
    "hostheader": "Test for host-header injection: crafted Host, X-Forwarded-Host and X-Host headers, checks for reflection.",
    "fingerprint": "Identify CMS, framework and server stack from meta tags, headers, generator strings and known version-file paths. Pure Python.",
    "banner": "Raw TCP banner grab on open ports — reads SSH versions, FTP greetings, SMTP banners, database identifiers. Nothing sent beyond the TCP handshake.",
    "sshaudit": "SSH version and algorithm audit: flags weak key exchange, ciphers, MACs and host key types. One connection.",
    "smb": "SMB null/guest session probe on port 445. Sends SMB1 Negotiate + Session Setup with empty credentials. Detection only.",
    "snmp": "SNMP community string probe (UDP 161): tries well-known read-only strings and reads sysDescr. No SNMP writes.",
    "smtp": "SMTP enumeration: banner, EHLO extensions, STARTTLS, VRFY/EXPN user enumeration and open-relay indicators. No email sent.",
    "apispec": "Find a public OpenAPI/Swagger document and list its operations and undeclared auth. Calls none of them.",
    "mailsec": "Email-spoofing posture from DNS: SPF, DMARC, MTA-STS, TLS reporting.",
    "dnsaudit": "DNS hygiene: DNSSEC, CAA, nameserver redundancy, wildcard answers.",
    "takeover": "Detect dangling CNAMEs that point at deleted cloud/SaaS resources. Detection only.",
    "analyze": "Run sandboxed offline Python over collected findings (no network) — derive/correlate results, build custom checks.",
    "research": "Read-only internet OSINT: fetch a URL or web-search advisories/CVEs for enrichment.",
    "recall": "Search the agent's own knowledge base of prior findings before re-enumerating.",
    "skill": "Load a detection-only playbook (deep JS/API recon, WordPress checklist, infra correlation) for guidance on a specific recon task.",
    "ask": "Ask the human operator a question and wait for the answer.",
    "save_tool": "Persist a reusable analysis snippet the agent invented; it reruns in the network-denied sandbox over findings.",
    "playwright": "Headless browser automation: screenshot, DOM extract, JS evaluate, SPA crawl. For dynamic content that static probes miss.",
    "scopesentry": "Scope management: validate targets against scope, track tested assets, detect scope creep, generate coverage reports.",
}


def tool_catalog() -> list[dict]:
    avail = toolpkg.availability()
    out = []
    for name in toolpkg.REGISTRY:
        out.append({
            "name": name,
            "description": TOOL_DESC.get(name, ""),
            "available": avail.get(name, True),
        })
    return out


# Tools grouped by the KIND OF TARGET they need. The agent/orchestrator uses
# this to pick the right toolset for what it actually has (a URL vs a bare IP vs
# a domain) instead of firing everything. (title, applies-to, [tool names]).
TOOL_GROUPS = [
    ("Ports & services", "a host or IP",
     ["nmap", "naabu", "rustscan", "masscan"]),
    ("HTTP web surface", "a URL (http/https)",
     ["httpx", "headers", "webpolicy", "wellknown", "apispec", "whatweb", "app", "wafw00f", "katana", "content", "arjun", "nikto", "nuclei"]),
    ("TLS / certificate", "a host:443 or https:// URL",
     ["tlsx", "tls"]),
    ("DNS records", "a domain name",
     ["dnsx", "dns", "dnsaudit", "mailsec"]),
    ("Dangling records", "each discovered subdomain",
     ["takeover"]),
    ("Subdomain enumeration", "a registrable domain",
     ["subfinder", "subdomains", "amass"]),
    ("OSINT (passive)", "a domain / org / internet-facing host",
     ["theHarvester", "dnstwist", "urls", "shodan"]),
    ("WordPress", "a URL that looks like WordPress",
     ["wpscan"]),
    ("Proxy scanners (operator-gated)", "a URL, when configured",
     ["burp", "zap"]),
    ("Analysis & meta", "data you already collected",
     ["analyze", "research", "recall", "save_tool", "skill", "ask"]),
]


def selection_guide(available: dict | None = None) -> str:
    """A compact, availability-aware map of which tools fit which target type.

    Injected into the planner and worker prompts so tool selection matches the
    target actually in hand — no DNS/subdomain/OSINT tools against a bare IP, no
    TLS tools against plain HTTP, no wpscan unless the site looks like WordPress.
    """
    if available is None:
        available = toolpkg.availability()
    lines = ["TOOL SELECTION — pick tools by the target you have; skip a group if "
             "you don't have its input, and don't run unavailable tools:"]
    for title, applies, names in TOOL_GROUPS:
        ready = [n for n in names if available.get(n, True)]
        missing = [n for n in names if not available.get(n, True)]
        if not ready and not missing:
            continue
        shown = ", ".join(ready)
        if missing:
            shown += f"  (unavailable: {', '.join(missing)})"
        lines.append(f"  • {title} — needs {applies}: {shown}")
    lines.append("Match the tool to the target: a URL → HTTP/TLS/WordPress tools; "
                 "a domain → DNS/subdomain/OSINT; a host/IP → port scans. Fingerprint "
                 "first (httpx/whatweb), then go deep only where a signal warrants it.")
    return "\n".join(lines)
