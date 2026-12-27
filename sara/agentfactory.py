"""One place that builds a recon agent for a run.

run.py (CLI) and server.py (dashboard) used to each construct the agent
classes directly, and had already drifted once — the dashboard path wired
operator policy and rules of engagement, the CLI path silently didn't.
Routing both through this one function means a new optional feature (KB,
policy, tool-result cache, ...) only needs wiring in one place to reach both.
"""

from __future__ import annotations

MODES = ("orchestrate", "iterate", "simple", "react")


def build_agent(mode: str, llm, scope, evidence, workspace_root, target: str, *,
                max_steps: int = 14, reflect_every: int = 5, iterations: int = 1,
                allow_unsandboxed_analysis: bool = False,
                kb=None, live=None, playbook=None, custom_tools=None,
                policy=None, tool_cache=None, learnings_path=None,
                worker_budget_seconds: int = 420, skills=None, graph_store=None,
                work_control=None, settlement_mgr=None, heartbeat=None,
                deferred_tools=None, tradecraft=None, traffic_capture=None,
                lineage_store=None, cross_task=None, prompt_overrides=None, mcp=None, hooks=None):
    """mode: 'orchestrate' (decompose into parallel workers), 'iterate'
    (repeat and learn across passes), 'simple' (bare tool loop, no reflection),
    or 'react' (single-pass plan/act/reflect — the default)."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    norm_target = scope.normalize(target)

    if mode == "orchestrate":
        from .orchestrator import Orchestrator
        return Orchestrator(
            llm, scope, evidence, workspace_root=workspace_root, target=norm_target,
            max_steps=max_steps, reflect_every=reflect_every,
            allow_unsandboxed_analysis=allow_unsandboxed_analysis,
            kb=kb, live=live, playbook=playbook, custom_tools=custom_tools,
            policy=policy, tool_cache=tool_cache, worker_budget_seconds=worker_budget_seconds,
            skills=skills, graph_store=graph_store,
            work_control=work_control, settlement_mgr=settlement_mgr,
            heartbeat=heartbeat, deferred_tools=deferred_tools,
            tradecraft=tradecraft, traffic_capture=traffic_capture,
            lineage_store=lineage_store, cross_task=cross_task,
            prompt_overrides=prompt_overrides, mcp=mcp, hooks=hooks)

    if mode == "simple":
        from .agent import Agent
        return Agent(llm, scope, evidence, workspace_root=workspace_root, max_steps=max_steps)

    if mode == "iterate":
        from .iterate import IterativeReActAgent
        from .memory import LearningStore
        store = LearningStore(learnings_path or (workspace_root / "memory" / "learnings.json"))
        return IterativeReActAgent(
            llm, scope, evidence, workspace_root=workspace_root, store=store,
            target=norm_target, max_iters=max(1, iterations), max_steps=max_steps,
            reflect_every=reflect_every, allow_unsandboxed_analysis=allow_unsandboxed_analysis,
            kb=kb, live=live, playbook=playbook, custom_tools=custom_tools,
            policy=policy, tool_cache=tool_cache, skills=skills,
            work_control=work_control, deferred_tools=deferred_tools, tradecraft=tradecraft,
            traffic_capture=traffic_capture, lineage_store=lineage_store,
            cross_task=cross_task, prompt_overrides=prompt_overrides, mcp=mcp, hooks=hooks)

    from .react import ReActAgent
    return ReActAgent(
        llm, scope, evidence, workspace_root=workspace_root,
        max_steps=max_steps, reflect_every=reflect_every,
        allow_unsandboxed_analysis=allow_unsandboxed_analysis,
        kb=kb, live=live, playbook=playbook, custom_tools=custom_tools,
        policy=policy, tool_cache=tool_cache, skills=skills, hooks=hooks)
