"""Iterative ReAct loop — re-attack the goal, smarter each pass.

Runs the ReAct agent repeatedly. After each iteration it distills what was
DISCOVERED and what MISTAKES/gaps occurred into the persistent LearningStore,
then seeds the next iteration with that accumulated knowledge so the agent
builds on everything found so far instead of starting cold. Stops when a pass
adds no new facts (convergence) or the iteration budget is spent.
"""

from __future__ import annotations

import json
import re

from .evidence import EvidenceLog
from .llm import Ollama
from .memory import LearningStore
from .react import ReActAgent
from .scope import Scope

DISTILL_SYSTEM = """\
You review one iteration of an authorized reconnaissance run and extract its
lessons. Given the OBSERVATIONS (actual tool outputs) and the REPORT, output
strictly a JSON object:

{"facts": ["concrete things discovered (services, versions, endpoints, "
 "disclosures, misconfigs) — specific, each one line"],
 "mistakes": ["things that failed, were skipped, dead-ended, or should be done "
 "differently next time"]}

Up to 8 facts and 5 mistakes. Only what the observations support. No prose
outside the JSON.
"""

SYNTH_SYSTEM = """\
You are writing the FINAL consolidated findings report for an authorized
reconnaissance engagement. You are given two kinds of facts, and they are NOT
equally current — keep them in clearly separate report sections and do not
blend them:

  - "CONFIRMED THIS ASSESSMENT": observed by tool calls made during this run.
    Report these as current findings.
  - "KNOWN FROM A PREVIOUS ASSESSMENT, NOT RECONFIRMED NOW": carried over from
    an earlier run of this agent against the same target. The underlying issue
    may since have been fixed. Report each one explicitly as unverified this
    run and recommend re-checking it, never as a current finding.

Write concise Markdown grouped by severity, each with remediation. Use only
the given facts; do not invent CVEs or results. No exploit content.
"""


def _target_from_goal(goal: str) -> str:
    m = re.search(r"https?://[^\s]+", goal or "")
    return m.group(0).rstrip(".,);") if m else ""


def _extract_json(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", re.DOTALL)
    if not m:
        return {}
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return {}


class IterativeReActAgent:
    def __init__(self, llm: Ollama, scope: Scope, evidence: EvidenceLog,
                 workspace_root, store: LearningStore, target: str,
                 max_iters: int = 3, max_steps: int = 14, reflect_every: int = 5,
                 allow_unsandboxed_analysis: bool = False, kb=None, live=None,
                 playbook=None, custom_tools=None, policy=None, tool_cache=None, skills=None,
                 work_control=None, deferred_tools=None, tradecraft=None,
                 traffic_capture=None, lineage_store=None, cross_task=None,
                 prompt_overrides=None, mcp=None, hooks=None):
        self.work_control = work_control
        self.deferred_tools = deferred_tools
        self.tradecraft = tradecraft
        self.traffic_capture = traffic_capture
        self.lineage_store = lineage_store
        self.cross_task = cross_task
        self.prompt_overrides = prompt_overrides
        self.mcp = mcp
        self.hooks = hooks
        self.policy = policy
        self.tool_cache = tool_cache
        self.llm = llm
        self.scope = scope
        self.evidence = evidence
        self.root = workspace_root
        self.store = store
        self.target = target
        self.max_iters = max_iters
        self.max_steps = max_steps
        self.reflect_every = reflect_every
        self.allow_unsandboxed_analysis = allow_unsandboxed_analysis
        self.kb = kb
        self.live = live
        self.playbook = playbook
        self.custom_tools = custom_tools
        self.skills = skills

    def _distill(self, observations: list[dict], report: str) -> tuple[list[str], list[str]]:
        digest = "\n".join(f"- {o.get('tool')} [{o.get('target')}]: {o.get('summary')}" for o in observations) or "(none)"
        user = f"OBSERVATIONS:\n{digest}\n\nREPORT:\n{report[:3000]}\n\nReturn the JSON."
        msg = self.llm.chat(
            [{"role": "system", "content": DISTILL_SYSTEM}, {"role": "user", "content": user}],
            tools=None)
        obj = _extract_json(msg.get("content", ""))
        facts = [str(x) for x in obj.get("facts", []) if str(x).strip()][:8]
        mistakes = [str(x) for x in obj.get("mistakes", []) if str(x).strip()][:5]
        return facts, mistakes

    def _synthesize(self, goal: str, baseline_facts: set[str]) -> str:
        facts = self.store.known_facts(self.target)
        mistakes = self.store.known_mistakes(self.target)
        if not facts:
            return ""
        confirmed = [f for f in facts if f.strip().lower() not in baseline_facts]
        stale = [f for f in facts if f.strip().lower() in baseline_facts]
        body = "CONFIRMED THIS ASSESSMENT:\n" + ("\n".join(f"- {f}" for f in confirmed) or "(none)")
        if stale:
            body += ("\n\nKNOWN FROM A PREVIOUS ASSESSMENT, NOT RECONFIRMED NOW:\n"
                    + "\n".join(f"- {f}" for f in stale))
        if mistakes:
            body += "\n\nNOTED GAPS:\n" + "\n".join(f"- {m}" for m in mistakes)
        msg = self.llm.chat(
            [{"role": "system", "content": SYNTH_SYSTEM},
             {"role": "user", "content": f"GOAL: {goal}\n\n{body}\n\nWrite the consolidated report."}],
            tools=None)
        return (msg.get("content") or "").strip()

    def _run_id(self) -> str:
        return getattr(self.live, "run_id", None) or "cli"

    def _shared_context(self, target_url: str) -> str:
        parts = []
        if self.cross_task:
            parts += [f"Hint from {h['from_id']}: {h['hint']}"
                      for h in self.cross_task.hints_for(self._run_id())]
        if self.tradecraft:
            parts.append(self.tradecraft.render_for_worker(target_url or self.target))
        return "\n".join(p for p in parts if p)

    def _record_http(self, tool: str, request: dict) -> None:
        self.traffic_capture.record(self._run_id(), tool, **request)

    def run(self, goal: str) -> str:
        last_report = ""
        target_url = _target_from_goal(goal)
        # Facts already in the store before THIS run started — anything still
        # in that set when we synthesize was never reconfirmed this time.
        baseline_facts = {f.strip().lower() for f in self.store.known_facts(self.target)}
        used: set = set()
        if self.work_control:
            self.work_control.clear_finished()
        for it in range(1, self.max_iters + 1):
            prior = self.store.render(self.target)
            shared = self._shared_context(target_url)
            if shared:
                prior = f"{shared}\n{prior}".strip()
            if prior and target_url:
                prior = f"Canonical target (use this EXACT value in tool calls): {target_url}\n" + prior
            print(f"\n################  ITERATION {it}/{self.max_iters}  ################")
            if prior:
                print("Seeding with prior knowledge:\n" + prior + "\n")
            if self.live is not None:
                self.live.emit("iteration", n=it, total=self.max_iters, seed=prior)
            worker_id = f"Iteration {it}"
            if self.work_control:
                self.work_control.register(worker_id, worker_id)
                self.work_control.start(worker_id)
            if self.lineage_store:
                self.lineage_store.spawns(self._run_id(), "assessment", self._run_id(),
                                          "intent", worker_id)
            agent = ReActAgent(self.llm, self.scope, self.evidence, self.root,
                               max_steps=self.max_steps, reflect_every=self.reflect_every,
                               prior_knowledge=prior,
                               allow_unsandboxed_analysis=self.allow_unsandboxed_analysis,
                               kb=self.kb, live=self.live, playbook=self.playbook,
                               custom_tools=self.custom_tools, policy=self.policy,
                               tool_cache=self.tool_cache, skills=self.skills,
                               tag=worker_id, control=self.work_control, mcp=self.mcp, hooks=self.hooks,
                               deferred=self.deferred_tools, prompt_mode="iterate",
                               prompt_overrides=self.prompt_overrides,
                               on_http=self._record_http if self.traffic_capture else None)
            try:
                last_report = agent.run(goal)
            finally:
                if self.work_control:
                    self.work_control.finish(worker_id)
            used |= {o["tool"] for o in agent._obs}
            if self.lineage_store:
                for tool in sorted({o["tool"] for o in agent._obs}):
                    self.lineage_store.yields(self._run_id(), "intent", worker_id, "tool_call", tool)

            facts, mistakes = self._distill(agent._obs, last_report)
            new = self.store.add_iteration(self.target, it, facts, mistakes, agent._obs)
            if self.kb is not None:
                self.kb.add_many(facts, kind="fact", target=self.target, source=f"iter{it}")
            self.evidence.record("iteration_done", {"n": it, "new_facts": new, "mistakes": len(mistakes)})
            print(f"\n==== iteration {it}: +{new} new fact(s), {len(mistakes)} mistake(s) recorded ====")
            if self.live is not None:
                self.live.emit("iteration_done", n=it, new_facts=new, mistakes=len(mistakes))

            if it > 1 and new == 0:
                print("Convergence: no new facts this pass — stopping early.")
                break

        if self.tradecraft and used:
            self.tradecraft.record(self._run_id(), target_url or self.target, "approach",
                                   f"Tools used: {', '.join(sorted(used))}.",
                                   tool=",".join(sorted(used)[:5]))
        synth = self._synthesize(goal, baseline_facts)
        final = synth or last_report
        if self.live is not None:
            self.live.emit("report", text=final, consolidated=True)
            # main pass complete; the server owns the terminal status so the
            # pre-conclusion review gate can run before the report is finalized
            self.live.emit("status", status="assessed")
        return final
