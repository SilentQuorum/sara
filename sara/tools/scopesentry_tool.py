"""ScopeSentry — report the engagement scope and how much of it has been probed.

Reads the operator's real scope, which the agent hands in. The model cannot
define or change it.
"""

from __future__ import annotations

from .base import ToolResult

ACTIONS = ("check", "coverage", "boundaries")

SCHEMA = {
    "type": "function",
    "function": {
        "name": "scopesentry",
        "description": ("Check whether a target is in the engagement scope, list the scope "
                        "boundaries, or show which scoped hosts have been probed."),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "An in-scope URL or host"},
                "action": {"type": "string", "description": "check|coverage|boundaries"},
            },
            "required": ["target"],
        },
    },
}


def run(target: str, action: str = "check", _scope=None, _tested=(), **_kw) -> ToolResult:
    def result(ok: bool, summary: str, data: dict | None = None) -> ToolResult:
        return ToolResult("scopesentry", target, ok, summary, data=data)

    action = action or "check"
    if _scope is None:
        return result(False, "no scope is loaded")
    if action == "check":
        allowed, reason = _scope.check(target)
        return result(True, f"{'IN SCOPE' if allowed else 'OUT OF SCOPE'}: {reason}",
                      {"in_scope": allowed})
    hosts = sorted(_scope.allow_hosts)
    cidrs = [str(c) for c in _scope.allow_cidrs]
    if action == "boundaries":
        return result(True, f"Scope: {len(hosts)} host(s), {len(cidrs)} network(s)",
                      {"hosts": hosts, "networks": cidrs})
    if action == "coverage":
        tested = sorted(_tested)
        untested = [h for h in hosts if not any(t == h or t.endswith("." + h) for t in tested)]
        return result(True, f"{len(hosts) - len(untested)}/{len(hosts)} scoped host(s) probed by "
                      "this worker", {"probed": tested, "unprobed": untested, "networks": cidrs})
    return result(False, f"unknown action: {action}. Use one of: {', '.join(ACTIONS)}")
