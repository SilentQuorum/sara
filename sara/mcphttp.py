"""MCP client for external tool servers (JSON-RPC over streamable HTTP).

Operator-only: the agent cannot add, remove or enable a server. A server's tools
reach the agent only when the operator turns on `agent_access` for it.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.request
from pathlib import Path
from typing import Any

from .fsutil import atomic_write

_log = logging.getLogger("sara.mcphttp")

PROTOCOL_VERSION = "2025-06-18"
MAX_REPLY = 1_000_000
_NAME = re.compile(r"[^A-Za-z0-9_-]+")


class MCPError(Exception):
    pass


class MCPServer:
    """One registered server."""

    def __init__(self, name: str, url: str, *, auth_token: str = "", token_env: str = "",
                 timeout: int = 30, enabled: bool = True, agent_access: bool = False):
        self.name = name
        self.url = url.rstrip("/")
        self.auth_token = auth_token
        self.token_env = token_env
        self.timeout = timeout
        self.enabled = enabled
        self.agent_access = agent_access
        self.tools: dict[str, dict] = {}
        self.last_discovery: float = 0
        self.healthy: bool = True
        self.error: str = ""
        self._session = ""
        self._seq = 0

    def _post(self, message: dict) -> dict:
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION}
        token = self.auth_token or os.environ.get(self.token_env or "", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if self._session:
            headers["Mcp-Session-Id"] = self._session
        req = urllib.request.Request(self.url, data=json.dumps(message).encode(),
                                     headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310 -- URL comes from the operator's target or config, not from the model
            self._session = resp.headers.get("Mcp-Session-Id") or self._session
            if "id" not in message:          # a notification has no reply
                return {}
            if "text/event-stream" in resp.headers.get("Content-Type", ""):
                for line in resp:
                    if line.startswith(b"data:"):
                        reply = json.loads(line[5:])
                        if reply.get("id") == message["id"]:
                            return reply
                raise MCPError("the stream ended without a reply")
            return json.loads(resp.read(MAX_REPLY))

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        self._seq += 1
        reply = self._post({"jsonrpc": "2.0", "id": self._seq, "method": method,
                            "params": params or {}})
        if "error" in reply:
            raise MCPError(str(reply["error"].get("message", reply["error"])))
        return reply.get("result", {})

    def connect(self) -> None:
        self._session = ""
        self._rpc("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                 "clientInfo": {"name": "sara", "version": "2"}})
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _failed(self, error: Exception) -> None:
        self.healthy = False
        self.error = str(error)[:300]

    def discover(self) -> list[dict]:
        try:
            self.connect()
            tools = self._rpc("tools/list").get("tools", [])
        except Exception as e:  # noqa: BLE001 — an unreachable server is a state, not a crash
            self._failed(e)
            return []
        self.tools = {t["name"]: t for t in tools if t.get("name")}
        self.last_discovery, self.healthy, self.error = time.time(), True, ""
        return tools

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict:
        if tool_name not in self.tools:
            return {"error": f"tool {tool_name} not found on {self.name}"}
        try:
            return self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
        except Exception as e:  # noqa: BLE001
            self._failed(e)
            return {"error": str(e)}

    def health_check(self) -> bool:
        try:
            self.connect()
        except Exception as e:  # noqa: BLE001
            self._failed(e)
            return False
        self.healthy, self.error = True, ""
        return True

    def to_dict(self) -> dict:
        return {"name": self.name, "url": self.url, "enabled": self.enabled,
                "agent_access": self.agent_access, "token_env": self.token_env,
                "healthy": self.healthy, "error": self.error, "tool_count": len(self.tools),
                "tools": list(self.tools), "last_discovery": self.last_discovery}


class MCPHTTPClient:
    """The registered servers. Saved without any token value."""

    def __init__(self, path: str | Path | None = None):
        self._path = Path(path) if path else None
        self._servers: dict[str, MCPServer] = {}
        if self._path and self._path.exists():
            try:
                for s in json.loads(self._path.read_text()):
                    self._servers[s["name"]] = MCPServer(**s)
            except (ValueError, TypeError, KeyError) as e:
                _log.warning("ignoring unreadable %s: %s", self._path, e)

    def _save(self) -> None:
        if self._path:
            keys = ("name", "url", "token_env", "timeout", "enabled", "agent_access")
            atomic_write(self._path, json.dumps(
                [{k: getattr(s, k) for k in keys} for s in self._servers.values()], indent=2))

    def add_server(self, name: str, url: str, *, auth_token: str = "", token_env: str = "",
                   timeout: int = 30, agent_access: bool = False) -> dict:
        name = _NAME.sub("-", name).strip("-_")[:24]
        if not name:
            raise MCPError("a server needs a name")
        if not url.lower().startswith(("http://", "https://")):
            raise MCPError("a server URL must start with http:// or https://")
        server = MCPServer(name, url, auth_token=auth_token, token_env=token_env,
                           timeout=timeout, agent_access=agent_access)
        self._servers[name] = server
        self._save()
        return server.to_dict()

    def remove_server(self, name: str) -> bool:
        found = self._servers.pop(name, None) is not None
        self._save()
        return found

    def _set(self, name: str, field: str, value: bool) -> bool:
        server = self._servers.get(name)
        if server:
            setattr(server, field, value)
            self._save()
        return server is not None

    def enable(self, name: str) -> bool:
        return self._set(name, "enabled", True)

    def disable(self, name: str) -> bool:
        return self._set(name, "enabled", False)

    def set_agent_access(self, name: str, allowed: bool) -> bool:
        return self._set(name, "agent_access", allowed)

    def discover_all(self) -> dict[str, list[dict]]:
        return {n: s.discover() for n, s in self._servers.items() if s.enabled}

    def call_tool(self, server_name: str, tool_name: str, arguments: dict[str, Any]) -> dict:
        server = self._servers.get(server_name)
        if not server:
            return {"error": f"server {server_name} not found"}
        if not server.enabled:
            return {"error": f"server {server_name} is disabled"}
        return server.call_tool(tool_name, arguments)

    def call_any(self, tool_name: str, arguments: dict[str, Any]) -> dict:
        for server in self._servers.values():
            if server.enabled and tool_name in server.tools:
                return server.call_tool(tool_name, arguments)
        return {"error": f"tool {tool_name} not found on any server"}

    def _agent_map(self) -> dict[str, tuple[MCPServer, str]]:
        """Model-facing name -> (server, its tool), for tools the agent may use."""
        return {f"mcp__{s.name}__{_NAME.sub('_', t)}"[:64]: (s, t)
                for s in self._servers.values() if s.enabled and s.agent_access
                for t in s.tools}

    def agent_schemas(self) -> list[dict]:
        out = []
        for name, (server, tool) in self._agent_map().items():
            spec = server.tools[tool]
            params = spec.get("inputSchema") or {"type": "object", "properties": {}}
            out.append({"type": "function", "function": {
                "name": name, "description": str(spec.get("description", ""))[:500],
                "parameters": params}})
        return out

    def agent_call(self, name: str, arguments: dict) -> tuple[bool, str]:
        entry = self._agent_map().get(name)
        if not entry:
            return False, f"{name} is not available to the agent"
        result = entry[0].call_tool(entry[1], arguments)
        if "error" in result:
            return False, str(result["error"])
        text = "\n".join(c.get("text", "") for c in result.get("content", [])
                         if c.get("type") == "text") or json.dumps(result)
        return not result.get("isError"), text[:8000]

    def all_tools(self) -> dict[str, dict]:
        return {f"{s.name}/{n}": {"server": s.name, "tool": t}
                for s in self._servers.values() if s.enabled for n, t in s.tools.items()}

    def health_check_all(self) -> dict[str, bool]:
        return {n: s.health_check() for n, s in self._servers.items()}

    def list_servers(self) -> list[dict]:
        return [s.to_dict() for s in self._servers.values()]

    def get_server(self, name: str) -> dict | None:
        server = self._servers.get(name)
        return server.to_dict() if server else None
