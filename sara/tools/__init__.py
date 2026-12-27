"""Tool registry. Add a new wrapper module and register it here."""

from __future__ import annotations

from . import (
    amass_tool, apispec_tool, archiveurls_tool, arjun_tool, banner_tool, burp_tool,
    content_tool, cors_tool, dns_tool, dnsaudit_tool, dnstwist_tool, dnsx_tool,
    fingerprint_tool, headers_tool, hostheader_tool, httpx_tool, katana_tool,
    mailsec_tool, masscan_tool, methods_tool, naabu_tool, nikto_tool, nmap_tool, nuclei_tool,
    openredirect_tool, playwright_tool, pyanalyze_tool, research_tool, screenshot_tool,
    scopesentry_tool, smb_tool,
    smtp_tool, snmp_tool, sshaudit_tool, subdomains_tool, subfinder_tool, rustscan_tool,
    shodan_tool, takeover_tool, theharvester_tool, tls_tool, tlsx_tool, wafw00f_tool,
    webpolicy_tool, webrecon_tool, wellknown_tool, whatweb_tool, wpscan_tool, zap_tool,
)
from .base import ToolResult, binary_available

# recall + ask are handled specially by the agent (need KB / operator context)
_RECALL_SCHEMA = {
    "type": "function",
    "function": {
        "name": "recall",
        "description": "Search the agent's own knowledge base (this run and previous ones) for a keyword/phrase before re-enumerating something.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    },
}
_ASK_SCHEMA = {
    "type": "function",
    "function": {
        "name": "ask",
        "description": "Ask the human operator a question and wait for their answer (e.g. to confirm direction or get missing info). Use sparingly.",
        "parameters": {"type": "object", "properties": {"question": {"type": "string"}}, "required": ["question"]},
    },
}
_SKILL_SCHEMA = {
    "type": "function",
    "function": {
        "name": "skill",
        "description": ("Load a detection-only playbook of deeper guidance for a specific "
                        "recon task (e.g. deep JS/API-bundle mapping, a WordPress checklist, "
                        "correlating infrastructure across many hosts). Call this before "
                        "improvising a multi-step procedure by hand for a task one already "
                        "covers."),
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
    },
}
_SAVE_TOOL_SCHEMA = {
    "type": "function",
    "function": {
        "name": "save_tool",
        "description": ("Save a reusable analysis tool you invented: a Python snippet that reads the "
                        "`findings` variable and prints derived results. It will run network-denied in "
                        "the sandbox whenever called. Use this to persist a clever check for later."),
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string", "description": "lowercase name [a-z0-9_], 3-31 chars"},
            "description": {"type": "string"},
            "code": {"type": "string", "description": "Python using `findings`; print the output."},
        }, "required": ["name", "code"]},
    },
}

# name -> (callable(**args) -> ToolResult, json schema, binary name or None)
# 'analyze' is special: offline, no target — the agent injects `findings`.
REGISTRY = {
    "subdomains": (subdomains_tool.run, subdomains_tool.SCHEMA, None),
    "subfinder":  (subfinder_tool.run,  subfinder_tool.SCHEMA,  "subfinder"),
    "dns":        (dns_tool.run,        dns_tool.SCHEMA,        None),
    "tls":        (tls_tool.run,        tls_tool.SCHEMA,        None),
    "headers":    (headers_tool.run,    headers_tool.SCHEMA,    None),
    "app":        (webrecon_tool.run,   webrecon_tool.SCHEMA,   None),
    "httpx":      (httpx_tool.run,      httpx_tool.SCHEMA,      "httpx"),
    "nmap":       (nmap_tool.run,       nmap_tool.SCHEMA,       "nmap"),
    "content":    (content_tool.run,    content_tool.SCHEMA,    "feroxbuster"),
    "nuclei":     (nuclei_tool.run,     nuclei_tool.SCHEMA,     "nuclei"),
    "whatweb":    (whatweb_tool.run,    whatweb_tool.SCHEMA,    "whatweb"),
    "wafw00f":    (wafw00f_tool.run,    wafw00f_tool.SCHEMA,    "wafw00f"),
    "nikto":      (nikto_tool.run,      nikto_tool.SCHEMA,      "nikto"),
    "katana":     (katana_tool.run,     katana_tool.SCHEMA,     "katana"),
    "urls":       (archiveurls_tool.run, archiveurls_tool.SCHEMA, None),
    "naabu":      (naabu_tool.run,      naabu_tool.SCHEMA,      "naabu"),
    "masscan":    (masscan_tool.run,    masscan_tool.SCHEMA,    "masscan"),
    "amass":      (amass_tool.run,      amass_tool.SCHEMA,      "amass"),
    "arjun":      (arjun_tool.run,      arjun_tool.SCHEMA,      "arjun"),
    "dnsx":       (dnsx_tool.run,       dnsx_tool.SCHEMA,       "dnsx"),
    "tlsx":       (tlsx_tool.run,       tlsx_tool.SCHEMA,       "tlsx"),
    "wpscan":     (wpscan_tool.run,     wpscan_tool.SCHEMA,     "wpscan"),
    "theHarvester": (theharvester_tool.run, theharvester_tool.SCHEMA, "theHarvester"),
    "dnstwist":   (dnstwist_tool.run,   dnstwist_tool.SCHEMA,   "dnstwist"),
    "burp":       (burp_tool.run,       burp_tool.SCHEMA,       None),
    "rustscan":   (rustscan_tool.run,   rustscan_tool.SCHEMA,   "rustscan"),
    "zap":        (zap_tool.run,        zap_tool.SCHEMA,        "zap-baseline.py"),
    "shodan":     (shodan_tool.run,     shodan_tool.SCHEMA,     "shodan"),
    "screenshot": (screenshot_tool.run, screenshot_tool.SCHEMA, screenshot_tool.available),
    "webpolicy":  (webpolicy_tool.run,  webpolicy_tool.SCHEMA,  None),
    "wellknown":  (wellknown_tool.run,  wellknown_tool.SCHEMA,  None),
    "cors":       (cors_tool.run,       cors_tool.SCHEMA,       None),
    "methods":    (methods_tool.run,    methods_tool.SCHEMA,    None),
    "openredirect": (openredirect_tool.run, openredirect_tool.SCHEMA, None),
    "hostheader": (hostheader_tool.run, hostheader_tool.SCHEMA, None),
    "fingerprint": (fingerprint_tool.run, fingerprint_tool.SCHEMA, None),
    "banner":     (banner_tool.run,     banner_tool.SCHEMA,     None),
    "sshaudit":   (sshaudit_tool.run,   sshaudit_tool.SCHEMA,   None),
    "smb":        (smb_tool.run,        smb_tool.SCHEMA,        None),
    "snmp":       (snmp_tool.run,       snmp_tool.SCHEMA,       None),
    "smtp":       (smtp_tool.run,       smtp_tool.SCHEMA,       None),
    "apispec":    (apispec_tool.run,    apispec_tool.SCHEMA,    None),
    "mailsec":    (mailsec_tool.run,    mailsec_tool.SCHEMA,    "dig"),
    "dnsaudit":   (dnsaudit_tool.run,   dnsaudit_tool.SCHEMA,   "dig"),
    "takeover":   (takeover_tool.run,   takeover_tool.SCHEMA,   "dig"),
    "analyze":    (pyanalyze_tool.run,  pyanalyze_tool.SCHEMA,  pyanalyze_tool.sandbox_available),
    "research":   (research_tool.run,   research_tool.SCHEMA,   None),
    "playwright": (playwright_tool.run, playwright_tool.SCHEMA, playwright_tool.available),
    "scopesentry": (scopesentry_tool.run, scopesentry_tool.SCHEMA, None),
    # handled specially by the agent (need KB / operator context); run=None
    "recall":     (None,               _RECALL_SCHEMA,         None),
    "ask":        (None,               _ASK_SCHEMA,            None),
    "skill":      (None,               _SKILL_SCHEMA,          None),
    "save_tool":  (None,               _SAVE_TOOL_SCHEMA,      None),
}


# Upper bounds for numeric knobs the model may set.
_LIMITS = {"port": 65535, "depth": 4, "max_pages": 50, "rate": 1000, "top_ports": 1000}
# Never model-controlled even if a schema lists it: a model-chosen wordlist path
# would let file-based tools send any local file to the target.
_OPERATOR_ONLY = {"wordlist", "timeout"}


def safe_args(name: str, args: dict) -> dict:
    """Keep only the arguments the tool's schema declares, with numbers clamped."""
    entry = REGISTRY.get(name)
    if not entry or not isinstance(args, dict):
        return {}
    declared = entry[1]["function"]["parameters"].get("properties", {})
    out = {}
    for key, value in args.items():
        if key not in declared or key in _OPERATOR_ONLY:
            continue
        if key in _LIMITS:
            try:
                value = max(1, min(int(value), _LIMITS[key]))
            except (TypeError, ValueError):
                continue
        elif not isinstance(value, (str, bool, int)):
            continue
        out[key] = value
    return out


def schemas() -> list[dict]:
    return [schema for (_, schema, _) in REGISTRY.values()]


def availability() -> dict[str, bool]:
    # tools with binary=None are pure-stdlib and always available; a callable
    # lets a tool report its own multi-candidate check (e.g. screenshot, which
    # accepts several possible browser binaries, not one fixed name).
    out = {}
    for name, (_, _, binary) in REGISTRY.items():
        if binary is None:
            out[name] = True
        elif callable(binary):
            out[name] = bool(binary())
        else:
            out[name] = binary_available(binary)
    return out
