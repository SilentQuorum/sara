"""ReAct agent: Plan -> (Thought -> Action -> Observation)* -> Reflect -> Report.

An explicit reason-and-act loop over the recon toolchain so a small local model
can plan and pursue a goal:

  1. PLAN      - the model drafts a numbered recon plan for the objective.
  2. REACT     - each step it states a Thought (chain-of-thought), then takes
                 one Action (a scope-gated tool call), then sees the
                 Observation. Repeat.
  3. REFLECT   - every few steps it reviews progress and revises the plan.
  4. REPORT    - the report is GROUNDED in the observations that actually
                 happened, never in what the model claims it did.

Because small local models drift (repeating a tool, concluding too early,
inventing results), the loop is enforced in CODE, not just the prompt:
  * duplicate (tool,target) calls are skipped with a corrective nudge;
  * a FINAL REPORT is rejected until enough distinct tools have really run;
  * the final report is regenerated from the recorded observations only.

Guardrails: scope checked before every tool, kill switch honoured each
iteration, hard step cap. Reconnaissance and assessment only — no exploitation.
"""

from __future__ import annotations

import json
import re
import logging
import time

from . import tools as toolpkg
from .evidence import EvidenceLog
from .llm import Ollama
from .metrics import METRICS
from .netguard import drain_http_capture, start_http_capture
from .scope import Scope, kill_switch_engaged
from .tools.base import TIMED_OUT, drain_capture, start_capture

log = logging.getLogger("sara.agent")

PLANNER_SYSTEM = """\
You are planning an AUTHORIZED reconnaissance engagement. Given the goal, the
tool-selection guide, and known tactics, output a SHORT numbered plan (3-7
steps) of what to enumerate and in what order. Be concrete and tool-oriented:
name the specific tool for each step, and choose tools that fit the target type
you were given (a URL, a domain, or a host/IP). No preamble, just the numbered
plan. Reconnaissance and assessment only — never exploitation.
"""

REACT_SYSTEM = """\
You are an autonomous RECONNAISSANCE agent on an AUTHORIZED penetration test,
running a ReAct loop. Pursue the GOAL by chaining tools.

Always call tools with the EXACT target given in the GOAL — keep its scheme,
host AND port (e.g. http://host:8000), never shorten it to the bare host.

On EVERY turn until done:
  - Put brief reasoning in the message text: a THOUGHT — what the last
    observation told you and what to do next and why (1-3 sentences).
  - Then take ONE action: call exactly one tool.

Rules:
  - Do NOT describe what you will do — actually CALL the tool. Every turn
    before the report ends in exactly one tool call.
  - Follow your plan but adapt to findings. For a WEB target, you MUST use the
    'app' tool (forms, endpoints, information disclosure), plus 'httpx' and
    'headers', before concluding.
  - Never call the same tool on the same target twice.
  - BE INVENTIVE. After gathering data, call 'analyze' to run ANY Python you
    write over your findings — correlate versions, parse banners, score risk,
    extract structure, spot patterns, derive new leads. Invent your own checks;
    you are not limited to a fixed list. The code runs offline in a sandbox (no
    network), reading only what you already collected. If a bit of analysis is
    worth reusing, call 'save_tool' to store it as a named tool you can call
    again. (Innovate freely in code; the sandbox — not your creativity — is what
    keeps it safe.)
  - You MAY call 'research' with a CVE id, product+version, or URL to look up
    advisories/CVE detail on the public web (read-only; it never touches the
    target). Call 'recall' to search what you already learned before redoing
    work. Call 'ask' only if you genuinely need the operator to decide.
  - Only act on in-scope targets; if a call is REFUSED, don't retry it
    elsewhere.
  - Do NOT exploit, inject, brute-force, deploy, or modify anything.

Only when you have really gathered the evidence, reply with a line beginning
'FINAL REPORT:'. Do not claim results from tools you did not call.
"""

GROUNDED_SYSTEM = """\
You are writing the findings report for an AUTHORIZED reconnaissance run. You
are given the GOAL and the exact OBSERVATIONS that the tools returned. Write
concise Markdown grouped by severity, each item with a remediation.

Rules: use ONLY the observations provided. Do not invent services, versions,
CVEs, or results from tools that were not run; if something was not checked,
say so under "Not assessed". No exploit code or attack steps.
"""


_LOOKS_LIKE_HOST = re.compile(r"(\d{1,3}(\.\d{1,3}){3}|[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}|localhost)")


def _strings(value):
    if isinstance(value, str):
        yield value.strip()
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


class ReActAgent:
    def __init__(self, llm: Ollama, scope: Scope, evidence: EvidenceLog,
                 workspace_root, max_steps: int = 16, reflect_every: int = 5,
                 budget_seconds: int | None = None,
                 min_tools_before_report: int = 2, prior_knowledge: str = "",
                 max_analyze: int = 3, allow_unsandboxed_analysis: bool = False,
                 kb=None, live=None, playbook=None, custom_tools=None,
                 worker: bool = False, preseen=None, tag: str = "",
                 shared_seen=None, shared_lock=None, policy=None, tool_cache=None,
                 skills=None, control=None, deferred=None, prompt_overrides=None,
                 prompt_mode: str = "react", on_http=None, mcp=None, hooks=None):
        self.hooks = hooks                # RunHooks: constraints, judge, audit, triggers
        self.mcp = mcp                    # MCPHTTPClient: operator-allowed external tools
        self.control = control            # WorkControl: operator steer/pause/cancel
        self.deferred = deferred          # DeferredToolManager: withhold rarely used schemas
        self.prompt_overrides = prompt_overrides
        self.prompt_mode = prompt_mode
        self.on_http = on_http            # called with (tool, request) for each target request
        self.policy = policy  # operator tool modes + rules of engagement (optional)
        self.tool_cache = tool_cache  # short-TTL cache for idempotent read-only tools (optional)
        self.llm = llm
        self.scope = scope
        self.evidence = evidence
        self.root = workspace_root
        self.max_steps = max_steps
        self.reflect_every = reflect_every
        self.budget_seconds = budget_seconds
        self.min_tools = min_tools_before_report
        self.prior_knowledge = prior_knowledge.strip()
        self.max_analyze = max_analyze
        # operator-only; the model cannot set this (no schema field for it)
        self.allow_unsandboxed_analysis = allow_unsandboxed_analysis
        self.kb = kb          # searchable knowledge base (optional)
        self.live = live      # LiveSession for dashboard events/control (optional)
        self.playbook = playbook   # capability KB: techniques to reuse (optional)
        self.custom_tools = custom_tools   # operator-defined sandboxed scripts (optional)
        self.skills = skills   # SkillStore: on-demand detection-only playbooks (optional)
        # when driven as a sub-agent by the Orchestrator: don't emit the terminal
        # status/report events (the orchestrator owns those), and start with the
        # tool calls earlier workers already made so phases don't rescan.
        self.worker = worker
        self._preseen = set(preseen) if preseen else set()
        self.tag = tag        # sub-objective label, for the interleaved parallel feed
        # Parallel workers in one wave share a seen-set + lock so they don't each
        # re-run the same (tool,target) — real-time cross-worker de-duplication.
        self._shared_seen = shared_seen
        self._shared_lock = shared_lock

    def _emit(self, kind: str, **data) -> None:
        if self.live is not None:
            if self.tag and "worker" not in data:
                data = {**data, "worker": self.tag}
            self.live.emit(kind, **data)

    def _emit_tool_log(self, tool: str, step: int, entries: list[dict]) -> None:
        """Surface the real command(s) + raw stdout/stderr a tool produced, so the
        operator sees exactly what ran. Capped so the SSE feed stays usable."""
        MAX_OUT, MAX_ENTRIES = 12000, 12
        clean = []
        for e in (entries or [])[:MAX_ENTRIES]:
            out = (e.get("out") or "")
            err = (e.get("err") or "")
            if err.strip():
                out = (out + "\n" if out else "") + "[stderr] " + err
            if len(out) > MAX_OUT:
                out = out[:MAX_OUT] + f"\n…[truncated {len(out) - MAX_OUT} more bytes]…"
            clean.append({"cmd": e.get("cmd", ""), "rc": e.get("rc"),
                          "ms": e.get("ms"), "out": out})
        if clean:
            self._emit("tool_log", tool=tool, step=step, entries=clean)

    def _sandbox_on(self) -> bool:
        # Sandbox is ON unless the operator opted out — via CLI flag or the
        # dashboard toggle. The model has no way to turn it off itself.
        if self.allow_unsandboxed_analysis:
            return False
        if self.live is not None and not self.live.sandbox_enabled:
            return False
        return True

    def _kb_add(self, text: str, kind: str, target: str) -> None:
        if self.kb is not None:
            self.kb.add(text, kind=kind, target=target, source="agent")

    def _run_custom(self, name: str, step: int = 0) -> str:
        """Run an operator- or agent-authored custom tool in the analyze sandbox."""
        if self._custom_count >= self.max_analyze:
            return "[skipped] custom-tool budget reached; use a scanning tool or conclude."
        self._custom_count += 1
        script = self.custom_tools.get(name) or {}
        sandbox = self._sandbox_on()
        self.evidence.record("custom_tool", {"name": name, "sandboxed": sandbox})
        if not sandbox:
            print(f"      ⚠ UNSANDBOXED custom tool {name} (operator-enabled): full net/fs access.")
            self._emit("warning", text=f"Unsandboxed custom tool '{name}' (operator-enabled).")
            self.evidence.record("custom_tool_unsandboxed", {"name": name})
        from .tools import pyanalyze_tool
        res = pyanalyze_tool.run(code=script.get("code", ""), findings=self._obs, sandbox=sandbox)
        self.evidence.tool_result(name, "(custom)", res.ok, res.summary)
        self._emit("observation", tool=name, target="(custom)", ok=res.ok,
                   summary=res.summary, detail=res.to_model()[:1500])
        self._emit_tool_log(name, step, [
            {"cmd": f"{name} → output ({'sandboxed' if sandbox else 'UNSANDBOXED, full access'})",
             "rc": 0 if res.ok else 1, "out": (res.raw or res.summary or "(no output)")},
            {"cmd": f"{name} · python source", "rc": None, "out": script.get("code", "").strip()}])
        if res.ok and (res.raw or "").strip():
            self._obs.append({"tool": name, "target": "(custom)",
                              "summary": res.summary, "detail": res.to_model()[:1500]})
            self._kb_add(f"{name} (custom): {res.summary}", "custom", self.goal)
        return res.to_model()

    # -- tool execution (scope-gated, de-duplicated) -----------------------

    def _record_decision(self, name: str, target: str, action: str, reason: str = "") -> None:
        if self.hooks is not None:
            self.hooks.record(name, target, action, reason)

    def _out_of_scope(self, name: str, args: dict) -> bool:
        """True when the scope gate further down will refuse this call."""
        if args.get("target") and name not in ("research", "recall", "ask"):
            if not self.scope.check(args["target"])[0]:
                return True
        if name.startswith("mcp__"):
            return any(self._names_outside_scope(v) for v in _strings(args))
        return False

    def _names_outside_scope(self, value: str) -> bool:
        host = self.scope.normalize(value)
        return bool(("://" in value or _LOOKS_LIKE_HOST.fullmatch(host))
                    and not self.scope.check(value)[0])

    def _blocked_by_policy(self, name: str, args: dict) -> str:
        """Refusal text if policy or the judge stops this call, else ''."""
        if self._out_of_scope(name, args):
            return ""       # the scope gate refuses it; don't ask anyone first
        target = str(args.get("target") or args.get("query") or "")[:300]
        if self.policy is not None:
            mode, reason, rule_id = self.policy.evaluate(name, target)
        else:
            mode, reason, rule_id = "allow", "", None
        source = "operator policy"
        if mode == "allow" and rule_id is None and self.hooks is not None:
            # the judge only looks at calls no intercept rule has decided
            mode, reason = self.hooks.judge_call(name, args, target)
            source = "the intercept judge"
        if mode == "allow":
            self._allowed(name, target)
            return ""
        timeout = self.policy.timeout if self.policy is not None else 180
        if mode == "ask" and self.live is not None and self.live.request_approval(
                name, target, timeout):
            self._allowed(name, target, "approved by the operator")
            return ""
        why = "blocked by" if mode == "deny" else "not approved under"
        detail = f"{why} {source}" + (f" (reason: {reason})" if reason else "")
        self._record_decision(name, target, "block", detail)
        self.evidence.blocked(name, target, detail)
        METRICS.inc("sara_tool_refused_total", reason="policy")
        self._emit("warning", text=f"{name} {detail}")
        return f"[REFUSED] {name} was {detail}. Do not retry it; use another tool."

    def _allowed(self, name: str, target: str, reason: str = "") -> None:
        self._record_decision(name, target, "allow", reason)
        if self.hooks is not None:
            self.hooks.tool_allowed(name)

    @staticmethod
    def _tool_done(name: str, outcome: str, started: float) -> None:
        seconds = time.monotonic() - started
        METRICS.observe("sara_tool_seconds", seconds, tool=name, outcome=outcome)
        log.info("tool %s %s in %.1fs", name, outcome, seconds,
                 extra={"tool": name, "outcome": outcome, "ms": round(seconds * 1000)})

    def _exec(self, name: str, args: dict, step: int = 0) -> str:
        refusal = self._blocked_by_policy(name, args)
        if refusal:
            return refusal
        # operator-defined custom tool: stored code, run in the analyze sandbox
        if self.custom_tools is not None and name in self.custom_tools.names():
            return self._run_custom(name, step=step)

        if name.startswith("mcp__") and self.mcp is not None:
            return self._run_mcp(name, args)

        entry = toolpkg.REGISTRY.get(name)
        if not entry:
            return f"[error] unknown tool {name!r}. Pick one of: {', '.join(toolpkg.REGISTRY)}."
        fn, _schema, _bin = entry

        # 'analyze' is offline, has no target, and operates on collected findings.
        if name == "analyze":
            if self._analyze_count >= self.max_analyze:
                return "[skipped] analysis budget reached; use a scanning tool or conclude."
            self._analyze_count += 1
            code = args.get("code", "")
            sandbox = self._sandbox_on()
            self.evidence.record("analyze", {"code_len": len(code or ""), "sandboxed": sandbox})
            if not sandbox:
                print("      ⚠ UNSANDBOXED analysis (operator-enabled): code has full network/fs access.")
                self.evidence.record("analyze_unsandboxed", {"code_len": len(code or "")})
                self._emit("warning", text="Unsandboxed analysis run (operator-enabled): full network/fs access.")
            from .tools import pyanalyze_tool
            res = pyanalyze_tool.run(code=code, findings=self._obs, sandbox=sandbox)
            self.evidence.tool_result("analyze", "(offline)", res.ok, res.summary)
            self._emit("observation", tool="analyze", target="(derived)", ok=res.ok,
                       summary=res.summary, detail=res.to_model()[:1500])
            self._emit_tool_log("analyze", step, [
                {"cmd": f"analyze → output ({'sandboxed' if sandbox else 'UNSANDBOXED, full access'})",
                 "rc": 0 if res.ok else 1, "out": (res.raw or res.summary or "(no output)")},
                {"cmd": "analyze · python source", "rc": None, "out": code.strip()}])
            if res.ok and (res.raw or "").strip():
                self._obs.append({"tool": "analyze", "target": "(derived)",
                                  "summary": res.summary, "detail": res.to_model()[:1500]})
                self._kb_add(f"analysis: {res.summary}", "analysis", self.goal)
            return res.to_model()

        # 'research' is read-only OSINT over the public web (no target, no scope).
        if name == "research":
            from .tools import research_tool
            res = research_tool.run(query=args.get("query", ""))
            self.evidence.tool_result("research", args.get("query", ""), res.ok, res.summary)
            self._emit("observation", tool="research", target=args.get("query", ""),
                       ok=res.ok, summary=res.summary, detail=res.to_model()[:1500])
            self._emit_tool_log("research", step, [{
                "cmd": f"research: {args.get('query', '')}",
                "rc": 0 if res.ok else 1, "out": res.raw or res.summary}])
            if res.ok:
                self._obs.append({"tool": "research", "target": args.get("query", "")[:80],
                                  "summary": res.summary, "detail": res.to_model()[:1500]})
                self._kb_add(f"research [{args.get('query','')[:60]}]: {res.summary}", "research", self.goal)
            return res.to_model()

        # 'recall' searches the agent's own knowledge base (no target, no scope).
        if name == "recall":
            q = args.get("query", "")
            hits = self.kb.search(q) if self.kb is not None else []
            self._emit("recall", query=q, hits=[h["text"] for h in hits])
            if not hits:
                return f"[recall] nothing in the knowledge base matches {q!r}."
            return "KNOWLEDGE BASE MATCHES:\n" + "\n".join(f"- {h['text']}" for h in hits)

        # 'skill' loads a detection-only playbook's full body on demand.
        if name == "skill":
            skill_name = (args.get("name") or "").strip()
            body = self.skills.load(skill_name) if self.skills is not None else None
            if body is None:
                available = ", ".join(self.skills.names()) if self.skills is not None else "none"
                return f"[no such skill {skill_name!r}] available: {available}"
            self._emit("skill_loaded", name=skill_name)
            return f"SKILL '{skill_name}':\n{body}"

        # 'ask' pauses for the human operator (dashboard) to answer.
        if name == "ask":
            question = args.get("question", "")
            self.evidence.record("ask_operator", {"question": question})
            if self.live is None:
                return "[no operator available] Proceed using your best judgement."
            ans = self.live.ask(question)
            return f"[operator answered] {ans}" if ans else "[operator did not answer; proceed]"

        # 'save_tool' lets the agent persist a script it invented as a reusable,
        # sandboxed custom tool. It still runs network-denied when later invoked.
        if name == "save_tool":
            if self.custom_tools is None:
                return "[unavailable] no custom-tool store in this run."
            ok, msg = self.custom_tools.add(
                args.get("name", ""), args.get("description", ""),
                args.get("code", ""), origin="agent")
            self.evidence.record("save_tool", {"name": args.get("name", ""), "ok": ok})
            if ok:
                self._emit("tool_saved", name=args.get("name", ""),
                           description=args.get("description", ""), origin="agent")
                return (f"[saved] custom tool '{args.get('name','')}'. You can call it by name; "
                        f"it runs sandboxed over your findings.")
            return f"[not saved] {msg}"

        target = args.get("target", "")
        self.evidence.tool_call(name, args)

        allowed, reason = self.scope.check(target)
        self.evidence.scope_decision(target, allowed, reason)
        if not allowed:
            self._record_decision(name, target, "block", f"out of scope: {reason}")
            self.evidence.blocked(name, target, reason)
            METRICS.inc("sara_tool_refused_total", reason="scope")
            return f"[REFUSED] OUT OF SCOPE: {target!r} — {reason}. Do not retry."

        norm = self.scope.normalize(target) if target else ""
        key = (name, norm)
        # Atomic check-and-claim so two parallel workers can't both run the same
        # (tool,target). Falls back to a plain check when not sharing a set.
        if self._shared_lock is not None:
            with self._shared_lock:
                dup = key in self._seen
                if not dup:
                    self._seen.add(key)
        else:
            dup = key in self._seen
            if not dup:
                self._seen.add(key)
        if dup:
            return (f"[skipped] {name} was already run on {norm} (by this or a parallel "
                    f"sub-objective). Choose a DIFFERENT tool next.")

        safe = toolpkg.safe_args(name, args)
        safe["target"] = norm if name in ("nmap", "dns", "tls") else target
        cached = self.tool_cache.get(name, norm or target, safe) if self.tool_cache else None
        if cached is not None:
            METRICS.inc("sara_tool_cache_hits_total", tool=name)
            self.evidence.record("cache_hit", {"tool": name, "target": norm or target})
            self._emit("observation", tool=name, target=norm or target, address=target, ok=cached.ok,
                       summary=f"(cached) {cached.summary}", detail=cached.to_model()[:4500])
            if cached.ok:
                self._obs.append({"tool": name, "target": norm or target, "summary": cached.summary,
                                  "detail": cached.to_model()[:4500]})
            return cached.to_model()
        if name == "scopesentry":
            safe["_scope"] = self.scope      # the real scope; the model can't supply one
            safe["_tested"] = sorted({k[1] for k in self._seen if k[1]})
        start_capture()
        start_http_capture()
        started = time.monotonic()
        try:
            result = fn(**safe)
        except Exception as e:
            drain_capture()
            self._note_http(name)
            self._tool_done(name, "error", started)
            self.evidence.tool_result(name, target, False, f"exception: {e}")
            return f"[error] {name} raised: {e}"
        cmds = drain_capture()
        self._note_http(name)
        self._record_commands(name, norm or target, cmds)
        partial = not result.ok and any(c["rc"] == TIMED_OUT for c in cmds)
        if partial:   # never let a cut-short scan read as a clean one
            result.summary = f"INCOMPLETE, stopped at the time limit: {result.summary}"
        self._tool_done(name, "ok" if result.ok else "failed", started)
        if self.tool_cache is not None and not partial:
            self.tool_cache.set(name, norm or target, safe, result)
        self.evidence.tool_result(name, target, result.ok, result.summary)
        self._emit("observation", tool=name, target=norm or target, address=target, ok=result.ok,
                   summary=result.summary, detail=result.to_model()[:4500])
        # Full observability: the exact command(s) + raw output the tool produced.
        # Pure-Python tools run no subprocess, so fall back to their raw output,
        # then their structured data, then the summary — the operator always sees
        # what the tool actually generated.
        if not cmds:
            body = (getattr(result, "raw", "") or "").strip()
            if not body and getattr(result, "data", None):
                try:
                    body = json.dumps(result.data, indent=2, default=str)
                except (TypeError, ValueError):
                    body = str(result.data)
            cmds = [{"cmd": f"{name}(target={norm or target})",
                     "rc": 0 if result.ok else 1, "out": body or result.summary}]
        self._emit_tool_log(name, step, cmds)
        if result.ok or (partial and result.data):
            self._obs.append({"tool": name, "target": norm or target, "summary": result.summary,
                              "detail": result.to_model()[:4500]})
            self._kb_add(f"{name} [{norm or target}]: {result.summary}", "fact", norm or target)
        return result.to_model()

    def _note_http(self, tool: str) -> None:
        for request in drain_http_capture():
            if self.on_http:
                try:
                    self.on_http(tool, request)
                except Exception as e:  # noqa: BLE001 — recording must not fail a tool
                    self.evidence.record("traffic_error", {"tool": tool, "error": str(e)})

    def _visible_tools(self, goal: str) -> tuple[list[dict], list[str]]:
        """(schemas to send, names held back). Tools the goal names are sent."""
        schemas = toolpkg.schemas()
        if self.deferred is None:
            return schemas, []
        always = {"recall", "ask", "skill", "save_tool", "analyze", "research"}
        shown, held = [], []
        for s in schemas:
            name = s["function"]["name"]
            if (name in always or self.deferred.is_loaded(name)
                    or re.search(rf"\b{re.escape(name)}\b", goal)):
                shown.append(s)
            else:
                held.append(name)
        if held:
            shown.append({"type": "function", "function": {
                "name": "load_tool",
                "description": "Load one more tool before using it. Available: " + ", ".join(held),
                "parameters": {"type": "object", "required": ["name"],
                               "properties": {"name": {"type": "string"}}}}})
        return shown, held

    def _load_tool(self, name: str, tools: list[dict]) -> str:
        schema = next((s for s in toolpkg.schemas() if s["function"]["name"] == name), None)
        if schema is None:
            return f"[error] unknown tool {name!r}"
        if schema not in tools:
            tools.append(schema)
        return f"[loaded] {name} is now available."

    def _operator_control(self, messages: list[dict]) -> tuple[bool, float]:
        """Apply steer/pause/cancel. Returns (cancelled, seconds spent paused)."""
        if self.control is None:
            return False, 0.0
        started = time.monotonic()
        cmd = self.control.check(self.tag)
        paused = cmd["action"] == "pause"
        while cmd["action"] == "pause" and not kill_switch_engaged(self.root):
            time.sleep(0.3)
            cmd = self.control.check(self.tag)
        if cmd["action"] == "steer":
            self.evidence.record("steer", {"worker": self.tag, "text": cmd["steer_text"]})
            messages.append({"role": "user", "content":
                             f"OPERATOR STEER (follow this now): {cmd['steer_text']}"})
        return cmd["action"] == "cancel", (time.monotonic() - started) if paused else 0.0

    def _wrapup_text(self, goal: str, step: int, elapsed: float) -> str:
        """The operator's wrap-up prompt, once the last turns or time are near."""
        if self.prompt_overrides is None:
            return ""
        turns = self.prompt_overrides.wrapup_max_turns(self.prompt_mode)
        near = (turns > 0 and self.max_steps - step < turns) or bool(
            self.budget_seconds and elapsed >= 0.85 * self.budget_seconds)
        if not near:
            return ""
        return self.prompt_overrides.render_wrapup(
            self.prompt_mode, {"target": goal, "worker_tag": self.tag})

    def _run_mcp(self, name: str, args: dict) -> str:
        """An external tool call. Anything that names a host must be in scope."""
        for value in _strings(args):
            if self._names_outside_scope(value):
                self._record_decision(name, value, "block", "out of scope")
                self.evidence.blocked(name, value, "out of scope")
                METRICS.inc("sara_tool_refused_total", reason="scope")
                return f"[REFUSED] OUT OF SCOPE: {value!r}. Do not retry."
        self.evidence.tool_call(name, args)
        ok, text = self.mcp.agent_call(name, args)
        summary = " ".join(text.split())[:200]
        target = str(args.get("target") or args.get("url") or "(external)")
        self.evidence.tool_result(name, target, ok, summary)
        self._emit("observation", tool=name, target=target, address=target, ok=ok,
                   summary=summary, detail=text[:4500])
        if ok:
            self._obs.append({"tool": name, "target": target, "summary": summary,
                              "detail": text[:4500]})
        return text

    def _record_commands(self, tool: str, target: str, commands: list[dict]) -> None:
        """Keep the output of external programs, whose own requests can't be seen."""
        if not self.on_http:
            return
        for c in commands:
            try:
                self.on_http(tool, {"method": "EXEC", "url": target,
                                    "host": self.scope.normalize(target),
                                    "content_type": "text/x-command",
                                    "request_body": str(c.get("cmd", ""))[:4000],
                                    "response_body": str(c.get("out", ""))[:100_000]})
            except Exception as e:  # noqa: BLE001
                self.evidence.record("traffic_error", {"tool": tool, "error": str(e)})

    # -- phases ------------------------------------------------------------

    def _plan(self, goal: str) -> str:
        tactics = self.playbook.render_for_goal(goal) if self.playbook else ""
        if tactics:
            names = [t["name"] for t in self.playbook.search(goal)]
            self._emit("tactics", names=names)
            self.evidence.record("tactics", {"names": names})
        guide = f"\n\n{tactics}\n" if tactics else ""
        if self.skills is not None and self.skills.list():
            skill_lines = "\n".join(f"- {s['name']}: {s['description']}" for s in self.skills.list())
            guide += (f"\n\nAVAILABLE SKILLS (call skill(name=...) to load the full playbook "
                      f"when a task needs this depth):\n{skill_lines}\n")
        try:
            from .playbook import selection_guide
            toolmap = selection_guide(toolpkg.availability())
        except Exception:
            toolmap = ""
        msg = self.llm.chat(
            [{"role": "system", "content": PLANNER_SYSTEM},
             {"role": "user", "content": f"GOAL: {goal}\n\n{toolmap}{guide}\n\n"
                                          f"Write the plan: pick tools from the selection guide that fit "
                                          f"this target, drawing on the known tactics above."}],
            tools=None)
        plan = (msg.get("content") or "").strip() or "1. Enumerate the target with available tools."
        self.evidence.record("plan", {"goal": goal, "plan": plan})
        self._emit("plan", goal=goal, plan=plan)
        print("── PLAN ──\n" + plan + "\n──────────")
        return plan

    def _reflect(self, messages: list[dict]) -> None:
        tools_used = sorted({o["tool"] for o in self._obs})
        messages.append({"role": "user", "content": (
            f"REFLECT: tools used so far = {tools_used or 'none'}. What is still "
            f"unknown, and what single tool should you call next? Then continue "
            f"with a Thought + one tool call.")})
        msg = self.llm.chat(messages, tools=None)
        reflection = (msg.get("content") or "").strip()
        self.evidence.record("reflection", {"text": reflection[:1500]})
        self._emit("reflection", text=reflection[:1500])
        if reflection:
            print(f"\n🤔 REFLECT: {reflection[:400]}")
        messages.append({"role": "assistant", "content": reflection})

    # -- run ---------------------------------------------------------------

    def run(self, goal: str) -> str:
        self.goal = goal
        # Use the shared wave-wide seen-set when the orchestrator provides one,
        # so parallel workers de-duplicate against each other in real time.
        self._seen: set = self._shared_seen if self._shared_seen is not None else set(self._preseen)
        self._obs: list[dict] = []
        self._analyze_count = 0
        self._custom_count = 0
        self._incomplete = ""

        # A sub-agent's goal already names its tools, and the lead writes the
        # report, so it skips planning, reflection and report writing. Each of
        # those is a slow model call whose output nothing reads.
        rules = self.policy.prompt_block() if self.policy else ""
        if self.hooks is not None:
            rules += self.hooks.prompt_block()
        plan = goal if self.worker else self._plan(goal + rules)
        is_web = "http://" in goal.lower() or "https://" in goal.lower()
        tools, _held = self._visible_tools(goal)
        if self.mcp is not None:
            tools = tools + self.mcp.agent_schemas()
        if self.custom_tools is not None:
            tools = tools + self.custom_tools.schemas()
        prior = (f"\n\nKNOWN FROM PRIOR ITERATIONS (build on this, don't redo it):\n{self.prior_knowledge}\n"
                 if self.prior_knowledge else "")
        tactics = self.playbook.render_for_goal(goal) if self.playbook else ""
        tactics = f"\n\n{tactics}\n" if tactics else ""
        try:
            from .playbook import selection_guide
            toolmap = "\n\n" + selection_guide(toolpkg.availability()) + "\n"
        except Exception:
            toolmap = ""
        system = REACT_SYSTEM
        if self.prompt_overrides is not None:
            system = self.prompt_overrides.render_system(
                self.prompt_mode, {"target": goal, "worker_tag": self.tag}, fallback=REACT_SYSTEM)
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": f"GOAL: {goal}\n\nYOUR PLAN:\n{plan}{toolmap}{tactics}{prior}\n\nBegin. Thought, then one tool call."},
        ]
        if self.worker:
            messages[1]["content"] += (
                "\n\nYou are one sub-agent; the lead writes the report. When your tools have run, "
                "reply only 'FINAL REPORT: done' and write no report.")
        messages[1]["content"] += rules
        nudges = 0
        no_action = 0
        wrapped_up = False

        def _ready() -> bool:
            used = {o["tool"] for o in self._obs}
            if is_web:
                return "app" in used and bool(used & {"httpx", "headers"})
            return len(used) >= self.min_tools

        self._emit("status", status="running")
        run_start = time.monotonic()
        for step in range(1, self.max_steps + 1):
            if kill_switch_engaged(self.root):
                self.evidence.record("halted", {"reason": "kill_switch", "step": step})
                self._emit("status", status="halted")
                return "[HALTED] kill switch (STOP file) engaged."

            cancelled, paused_for = self._operator_control(messages)
            run_start += paused_for
            if cancelled:
                self.evidence.record("cancelled", {"worker": self.tag, "step": step})
                self._incomplete = "cancelled by the operator"
                return self._finalize()

            if not wrapped_up:
                text = self._wrapup_text(goal, step, time.monotonic() - run_start)
                if text:
                    wrapped_up = True
                    self.evidence.record("wrapup", {"worker": self.tag, "step": step})
                    messages.append({"role": "user", "content": text})

            # A soft wall-clock budget: one slow tool call (nuclei/nikto/content
            # discovery can each run minutes) shouldn't let a single worker stall
            # an entire orchestrated wave. Stop cleanly and write up what's known
            # rather than hitting max_steps anyway, much later.
            if self.budget_seconds and time.monotonic() - run_start > self.budget_seconds:
                self.evidence.record("budget_exceeded", {"step": step, "budget_seconds": self.budget_seconds})
                if self.hooks is not None:
                    self.hooks.timed_out()
                self._incomplete = (self._incomplete or
                                    f"stopped after its {self.budget_seconds}s time budget, before max_steps")
                self._emit("warning", text=f"Time budget ({self.budget_seconds}s) reached; wrapping up with what's known.")
                return self._finalize()

            if self.hooks is not None:
                for m in self.hooks.messages(self.tag):
                    self.evidence.record("intervention", {"worker": self.tag, "from": m["sender"],
                                                          "text": m["text"]})
                    self._emit("warning", text=f"Message delivered ({m['sender']}): {m['text'][:200]}")
                    messages.append({"role": "user", "content":
                                     f"OPERATOR MESSAGE (follow this now): {m['text']}"})

            # operator steering from the dashboard, injected as guidance
            if self.live is not None:
                for s in self.live.drain_steer():
                    self.evidence.record("steer", {"text": s})
                    messages.append({"role": "user", "content": (
                        f"OPERATOR STEER (follow this now): {s}")})

            if not self.worker and step > 1 and (step - 1) % self.reflect_every == 0:
                self._reflect(messages)

            msg = self.llm.chat(messages, tools=tools)
            thought = (msg.get("content") or "").strip()
            tool_calls = msg.get("tool_calls") or []
            self.evidence.agent_step(step, thought[:1500])
            if thought:
                print(f"\n[{step}] 💭 {thought[:360]}")
                self._emit("thought", step=step, text=thought[:1500])

            messages.append({"role": "assistant", "content": thought,
                             **({"tool_calls": tool_calls} if tool_calls else {})})

            explicit_final = "FINAL REPORT" in thought.upper()
            used = sorted({o["tool"] for o in self._obs})

            if explicit_final:
                if not _ready() and nudges < 3 and step < self.max_steps - 1:
                    nudges += 1
                    need = "'app', then 'httpx'/'headers'" if is_web else "more tools"
                    messages.append({"role": "user", "content": (
                        f"Not enough recon to conclude (tools run: {used or 'none'}). "
                        f"You still need {need}. Continue: Thought + one tool call.")})
                    continue
                return self._finalize()

            if not tool_calls:
                no_action += 1
                if no_action >= 3:
                    if not _ready():
                        self._incomplete = ("the model stopped calling tools before the minimum "
                                            "reconnaissance was done")
                    return self._finalize()   # stop nudging; ground what we have
                hint = "e.g. call 'app' on the target" if is_web else "call one tool"
                messages.append({"role": "user", "content": (
                    f"You did not call a tool. Do NOT narrate — {hint} now, "
                    f"or reply 'FINAL REPORT:' only if the goal is truly met.")})
                continue
            no_action = 0

            for tc in tool_calls:
                f = tc.get("function", {})
                name = f.get("name", "")
                args = f.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                print(f"      ⚙ action: {name}({args})")
                self._emit("action", step=step, tool=name, args=args)
                if name == "load_tool":
                    obs = self._load_tool(str(args.get("name", "")), tools)
                else:
                    obs = self._exec(name, args, step=step)
                messages.append({"role": "tool", "name": name, "content": obs})

        self.evidence.record("step_cap", {"max_steps": self.max_steps})
        return self._finalize()

    def _finalize(self) -> str:
        if self.worker:              # observations are the result; see run()
            if self._incomplete:
                self._emit("warning", text=f"Incomplete sub-objective: {self._incomplete}.")
            return ""
        if self._obs:
            digest = "\n".join(f"- {o['tool']} [{o['target']}]: {o['summary']}" for o in self._obs)
            details = "\n\n".join(f"### {o['tool']} [{o['target']}]\n{o['detail']}" for o in self._obs)
            observations = f"SUMMARY:\n{digest}\n\nDETAIL:\n{details}"
        else:
            observations = "(no successful tool observations were recorded)"
        msg = self.llm.chat(
            [{"role": "system", "content": GROUNDED_SYSTEM},
             {"role": "user", "content": f"GOAL: {self.goal}\n\nOBSERVATIONS:\n{observations}\n\nWrite the findings report now."}],
            tools=None)
        report = (msg.get("content") or "").strip() or "[no report produced]"
        if self._incomplete:
            self._emit("warning", text=f"Incomplete assessment: {self._incomplete}.")
            report = f"> **Incomplete assessment:** {self._incomplete}.\n\n{report}"
        self.evidence.record("final_report", {"chars": len(report), "tools_used": sorted({o['tool'] for o in self._obs})})
        self._emit("report", text=report)
        # main pass complete; the server sets the terminal status after the review gate
        self._emit("status", status="assessed")
        return report
