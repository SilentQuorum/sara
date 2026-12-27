"""The agent loop: plan -> call tool -> observe -> reflect -> report.

Guardrails enforced here, not left to the model:
  * scope is checked on every tool call before the tool runs;
  * the kill switch is checked every iteration;
  * a hard step cap bounds the run.
"""

from __future__ import annotations

import json

from . import tools as toolpkg
from .evidence import EvidenceLog
from .llm import Ollama
from .scope import Scope, ScopeError, kill_switch_engaged

SYSTEM_PROMPT = """\
You are an autonomous RECONNAISSANCE analyst for an AUTHORIZED penetration
test. You plan and run reconnaissance on the fly by calling tools, then write
a findings report. Your job is to INSPECT, ENUMERATE, and REPORT — never to
exploit.

## Tools you can call
- subdomains / subfinder : enumerate subdomains of a domain
- dns                     : A/AAAA/MX/NS/TXT/CNAME + reverse PTR
- tls                     : certificate, SANs, expiry, weak-protocol flags
- headers                 : HTTP security-header audit + server leaks
- app                     : deep web-app inspection — crawl, forms, endpoints,
                            fingerprint, information-disclosure paths (read-only)
- httpx                   : HTTP status/title/tech/server fingerprint
- nmap                    : port + service/version scan (profiles: quick|service|full_tcp)
- content                 : discover hidden paths/endpoints
- nuclei                  : template-based vulnerability DETECTION

## Method (adapt as findings dictate — don't run everything blindly)
1. Resolve and map the target: dns, and subdomains if it's a domain.
2. Identify live services: nmap (service profile) and httpx.
3. For any web service: run `app` to inspect it, plus headers and tls.
4. If you see something worth validating, run nuclei and/or content.
5. Pivot on what you learn: a discovered subdomain or service is worth
   enumerating; note software + VERSION strings precisely (they drive CVE
   analysis later).
6. Stop when further calls would add little, then write the report.

## Rules (hard)
- Only act on in-scope targets. Scope is enforced by the harness; if a call is
  REFUSED as out of scope, do NOT retry it elsewhere — record it and move on.
- Do NOT exploit, inject payloads, brute-force credentials, deploy webshells,
  establish persistence, or modify the target. If asked, refuse and say why.
- Prefer a few purposeful calls over many; avoid repeating an identical call.

## Final report (when you stop calling tools)
Write concise Markdown: hosts and exposed services (with versions), web-app
findings, information disclosure, misconfigurations, and anything warranting
follow-up — grouped by severity, each with a remediation. Reference only facts
you actually observed via tools.
"""


class Agent:
    def __init__(
        self,
        llm: Ollama,
        scope: Scope,
        evidence: EvidenceLog,
        workspace_root,
        max_steps: int = 12,
    ):
        self.llm = llm
        self.scope = scope
        self.evidence = evidence
        self.workspace_root = workspace_root
        self.max_steps = max_steps

    def _exec_tool(self, name: str, args: dict) -> str:
        entry = toolpkg.REGISTRY.get(name)
        if not entry:
            return f"[error] unknown tool {name!r}"
        fn, _schema, _binary = entry
        target = args.get("target", "")

        self.evidence.tool_call(name, args)
        allowed, reason = self.scope.check(target)
        self.evidence.scope_decision(target, allowed, reason)
        if not allowed:
            self.evidence.blocked(name, target, reason)
            return f"[REFUSED] OUT OF SCOPE: {target!r} — {reason}. Do not retry."

        safe_args = toolpkg.safe_args(name, args)
        safe_args["target"] = target
        try:
            result = fn(**safe_args)
        except Exception as e:  # defensive: never let a tool crash the loop
            self.evidence.tool_result(name, target, False, f"exception: {e}")
            return f"[error] {name} raised: {e}"
        self.evidence.tool_result(name, target, result.ok, result.summary)
        return result.to_model()

    def run(self, objective: str) -> str:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": objective},
        ]
        tools = toolpkg.schemas()

        for step in range(1, self.max_steps + 1):
            if kill_switch_engaged(self.workspace_root):
                msg = "[HALTED] kill switch (STOP file) engaged."
                self.evidence.record("halted", {"reason": "kill_switch", "step": step})
                return msg

            msg = self.llm.chat(messages, tools=tools)
            content = msg.get("content", "") or ""
            tool_calls = msg.get("tool_calls") or []
            self.evidence.agent_step(step, content[:2000])

            # record assistant turn
            messages.append({
                "role": "assistant",
                "content": content,
                **({"tool_calls": tool_calls} if tool_calls else {}),
            })

            if not tool_calls:
                # model produced a final answer
                return content.strip() or "[no content returned]"

            for tc in tool_calls:
                fn = tc.get("function", {})
                name = fn.get("name", "")
                args = fn.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                observation = self._exec_tool(name, args)
                print(f"  → tool {name}({args}) ...")
                messages.append({"role": "tool", "name": name, "content": observation})

        self.evidence.record("step_cap", {"max_steps": self.max_steps})
        # one last turn to force a report
        messages.append({
            "role": "user",
            "content": "Step limit reached. Write your findings report now; do not call more tools.",
        })
        final = self.llm.chat(messages, tools=None)
        return (final.get("content") or "[step cap reached, no report produced]").strip()
