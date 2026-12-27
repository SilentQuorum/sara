"""Deferred tool loading — withhold tool schemas until needed.

Keeps the LLM context window small by not sending all 48+ tool schemas at
once. Tools are grouped by category; only the tool names and descriptions
are sent initially. When the agent requests a tool, the full schema is
"unlocked" and injected.

Operator-only configuration.
"""

from __future__ import annotations

import logging
from typing import Any

_log = logging.getLogger("sara.deferredtools")


TOOL_GROUPS = {
    "discovery": ["subdomains", "subfinder", "amass", "dns", "dnsx", "dnstwist", "dnsaudit"],
    "scanning": ["nmap", "naabu", "masscan", "rustscan"],
    "web_basic": ["httpx", "headers", "tls", "tlsx", "fingerprint", "whatweb"],
    "web_deep": ["nuclei", "nikto", "wpscan", "wafw00f", "katana", "content"],
    "web_misconfig": ["cors", "methods", "hostheader", "openredirect", "webpolicy", "wellknown"],
    "exposure": ["app", "urls", "screenshot", "playwright"],
    "network": ["banner", "sshaudit", "smb", "snmp", "smtp", "mailsec"],
    "api": ["apispec", "arjun"],
    "osint": ["shodan", "theHarvester"],
    "analysis": ["analyze", "research", "scopesentry"],
    "scanning_advanced": ["burp", "zap", "takeover"],
}

DEFAULT_LOADED = {"httpx", "headers", "nmap", "dns", "app", "nuclei", "fingerprint"}


class DeferredToolManager:
    """Manages deferred tool loading to conserve context window."""

    def __init__(self, tool_registry: dict[str, Any] | None = None):
        self._registry: dict[str, Any] = tool_registry or {}
        self._loaded: set[str] = set(DEFAULT_LOADED)
        self._deferred: set[str] = set()
        self._unlock_history: list[dict] = []

    def register_tool(self, name: str, schema: dict) -> None:
        self._registry[name] = schema
        if name not in self._loaded:
            self._deferred.add(name)

    def register_all(self, tools: dict[str, Any]) -> None:
        for name, schema in tools.items():
            self.register_tool(name, schema)

    def unlock(self, name: str) -> dict | None:
        """Unlock a deferred tool, returning its full schema."""
        if name not in self._registry:
            return None
        self._deferred.discard(name)
        self._loaded.add(name)
        self._unlock_history.append({"tool": name})
        _log.info("unlocked tool: %s", name)
        return self._registry[name]

    def unlock_group(self, group: str) -> list[str]:
        """Unlock all tools in a named group."""
        tools = TOOL_GROUPS.get(group, [])
        unlocked = []
        for name in tools:
            if name in self._registry:
                self.unlock(name)
                unlocked.append(name)
        return unlocked

    def loaded_schemas(self) -> dict[str, Any]:
        """Return schemas only for loaded (not deferred) tools."""
        return {k: v for k, v in self._registry.items() if k in self._loaded}

    def deferred_summary(self) -> list[dict]:
        """Return short summaries of deferred tools for the system prompt."""
        summaries = []
        for name in sorted(self._deferred):
            schema = self._registry.get(name, {})
            desc = schema.get("description", "")[:100] if isinstance(schema, dict) else ""
            summaries.append({"name": name, "description": desc})
        return summaries

    def deferred_prompt_block(self) -> str:
        """Generate the <available-deferred-tools> block for the system prompt."""
        summaries = self.deferred_summary()
        if not summaries:
            return ""
        lines = ["<available-deferred-tools>",
                 "The following tools are available but not loaded. "
                 "Request one by name to unlock its full schema:"]
        for s in summaries:
            lines.append(f"  - {s['name']}: {s['description']}")
        lines.append("</available-deferred-tools>")
        return "\n".join(lines)

    def is_loaded(self, name: str) -> bool:
        return name in self._loaded

    def is_deferred(self, name: str) -> bool:
        return name in self._deferred

    def set_default_loaded(self, names: set[str]) -> None:
        """Override which tools are loaded by default."""
        self._loaded = set(names)
        self._deferred = set(self._registry.keys()) - self._loaded

    def status(self) -> dict:
        return {
            "loaded_count": len(self._loaded),
            "deferred_count": len(self._deferred),
            "loaded": sorted(self._loaded),
            "deferred": sorted(self._deferred),
            "groups": {k: v for k, v in TOOL_GROUPS.items()},
            "unlock_history": self._unlock_history[-20:],
        }
