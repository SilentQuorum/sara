"""Operator-defined custom tools (drop-in scripts) — run in the sandbox.

A custom tool is a named Python snippet the OPERATOR adds through the dashboard.
At runtime the agent may invoke it by name; the stored code then runs in the
SAME network-denied sandbox as `analyze` (sandbox-exec deny network* + import
blocklist, isolated interpreter, temp-dir writes only), with the collected
`findings` available to it. So a custom tool can parse, correlate, extract and
score what was already gathered — but it cannot reach the network, touch the
target, or modify the system.

Why this is safe to expose:
- the model only chooses WHICH custom tool to call; it never supplies the code,
  so it cannot inject arbitrary behaviour — the operator authored it;
- the code is confined by the existing sandbox, the same envelope that already
  governs `analyze`;
- the operator sandbox toggle still applies (default on, operator-only to lift),
  with the standard loud warning when lifted.

Stored as JSON; expandable, exportable and importable like the playbook.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from . import tools as toolpkg
from .fsutil import atomic_write

_NAME = re.compile(r"[a-z][a-z0-9_]{2,30}")


def valid_name(name: str) -> bool:
    name = (name or "").strip()
    return bool(_NAME.fullmatch(name)) and name not in toolpkg.REGISTRY


class CustomToolStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.tools: list[dict] = json.loads(self.path.read_text())
        except Exception:
            self.tools = []

    def names(self) -> set[str]:
        return {t["name"] for t in self.tools}

    def get(self, name: str) -> dict | None:
        for t in self.tools:
            if t["name"] == name:
                return t
        return None

    def add(self, name: str, description: str, code: str, origin: str = "user") -> tuple[bool, str]:
        name = (name or "").strip()
        if not valid_name(name):
            return False, ("name must be lowercase [a-z0-9_], 3-31 chars, and not "
                           "clash with a built-in tool")
        if not (code or "").strip():
            return False, "code is empty"
        if name in self.names():
            # update in place
            t = self.get(name)
            t.update(description=description.strip(), code=code, origin=origin,
                     ts=datetime.now(timezone.utc).isoformat())
        else:
            self.tools.append({
                "name": name, "description": (description or "").strip(),
                "code": code, "origin": origin,
                "ts": datetime.now(timezone.utc).isoformat(),
            })
        self.save()
        return True, "ok"

    def schemas(self) -> list[dict]:
        out = []
        for t in self.tools:
            out.append({
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": ("[custom, sandboxed — runs offline over collected "
                                    "findings] " + (t["description"] or "custom analysis")),
                    "parameters": {"type": "object", "properties": {}},
                },
            })
        return out

    def catalog(self) -> list[dict]:
        return [{"name": t["name"], "description": t["description"],
                 "origin": t.get("origin", "user"), "code": t["code"]} for t in self.tools]

    def export(self) -> dict:
        return {"version": 1, "kind": "sara-custom-tools",
                "exported": datetime.now(timezone.utc).isoformat(), "tools": self.tools}

    def import_(self, data, merge: bool = True) -> int:
        items = data.get("tools", data) if isinstance(data, dict) else data
        if not isinstance(items, list):
            return 0
        if not merge:
            self.tools = []
        n = 0
        for t in items:
            if isinstance(t, dict):
                ok, _ = self.add(t.get("name", ""), t.get("description", ""),
                                 t.get("code", ""), origin=t.get("origin", "imported"))
                n += 1 if ok else 0
        return n

    def save(self):
        atomic_write(self.path, json.dumps(self.tools, indent=2, default=str))
