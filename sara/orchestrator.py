"""Orchestrator — the local agent plans the engagement and drives sub-agents.

Instead of one flat ReAct loop, the orchestrator decomposes the objective into a
small set of focused sub-objectives (discovery → surface fingerprint → app &
information-disclosure → correlation/CVE leads), then runs a scoped WORKER ReAct
pass for each. It is adaptive: it skips phases that don't apply to the target
(e.g. subdomain discovery for a bare IP) and seeds every worker with a digest of
what earlier workers already found, plus the set of tool calls already made, so
the team builds on itself instead of repeating scans.

This is a control plane over the SAME guardrails: every worker runs the same
scope check, kill switch, sandbox policy and detection-only toolset. The
orchestrator adds planning and coordination, not new reach. It produces a
consolidated, grounded report; the caller layers CVE enrichment and the advisory
Plan of Action on top.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from urllib.parse import urlparse

import json
import logging

from .escalation import EscalationEngine
from .evidence import EvidenceLog
from .llm import Ollama
from .react import ReActAgent
from .runstore import _SAFE_ID
from .scope import Scope, kill_switch_engaged
from .workcontrol import MAX_PARALLEL, WorkerState

_log = logging.getLogger("sara.orchestrator")

MAX_CHAIN_PROBES = 6          # per assessment

CHAIN_ANALYSIS_PROMPT = """\
You are a vulnerability chain analyst for an AUTHORIZED penetration test.

Below are findings from the current assessment, grouped by target. Identify
findings that CHAIN together into a higher-impact attack path — combinations
where one finding enables or amplifies another.

FINDINGS:
{findings_block}

For each chain you identify, respond with EXACTLY this JSON array (no markdown,
no commentary, just the JSON):

[
  {{
    "chain_id": "short-kebab-id",
    "findings": [<finding_id integers>],
    "hypothesis": "One sentence describing the chained attack path",
    "next_probe_tool": "tool_name to validate the chain",
    "next_probe_args": {{"target": "...", ...}}
  }}
]

Rules:
- Only chain findings with severity >= medium (medium, high, critical)
- Maximum 3 chains
- Each chain must involve at least 2 findings
- next_probe_tool must be one of: cors, methods, hostheader, openredirect,
  headers, tls, app, nuclei, content, fingerprint, httpx, nmap, banner,
  sshaudit, smb, snmp, smtp, dns, webpolicy, wellknown
- If no chains are possible, return an empty array: []

Common chain patterns:
- open redirect + SSRF or cookie scope issue
- subdomain takeover + cookie scope + session fixation
- misconfigured CORS + sensitive endpoint
- weak TLS + session cookie without Secure flag
- exposed .git/.env + leaked credentials/secrets
- missing CSP + reflected content = XSS path
- directory listing + exposed backup + config leak
"""


def _findings_block(findings: list[dict]) -> str:
    """Format findings for the chain analysis prompt."""
    by_target: dict[str, list[dict]] = {}
    for f in findings:
        t = f.get("target") or "unknown"
        by_target.setdefault(t, []).append(f)
    lines = []
    for target, fs in by_target.items():
        lines.append(f"\n## Target: {target}")
        for f in fs:
            sev = f.get("severity", "info")
            lines.append(f"  - ID={f.get('id','?')} severity={sev} "
                         f"vulnclass={f.get('vulnclass','')} "
                         f"tool={f.get('tool','')} "
                         f"title={f.get('title','')}")
            if f.get("summary"):
                lines.append(f"    summary: {f['summary'][:200]}")
    return "\n".join(lines)

ORCH_SYNTH_SYSTEM = """\
You are the lead of an AUTHORIZED reconnaissance engagement writing the final
consolidated report from what your sub-agents actually observed. Group findings
by severity; give each a one-line remediation. If the sub-agents identified
vulnerability chains (findings that combine into an escalation path), highlight
those prominently — they represent higher real-world risk than isolated findings.
Use ONLY the observations given — never invent services, versions, CVEs or
results. No exploit content or attack steps. Concise Markdown.
"""


def _host_of(target: str) -> str:
    t = (target or "").strip()
    if "://" not in t:
        t = "//" + t
    return (urlparse(t).hostname or "").strip()


def _is_ip_or_local(host: str) -> bool:
    if not host:
        return True
    if host in ("localhost",) or host.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Orchestrator:
    def __init__(self, llm: Ollama, scope: Scope, evidence: EvidenceLog,
                 workspace_root, target: str, max_steps: int = 6,
                 reflect_every: int = 4, allow_unsandboxed_analysis: bool = False,
                 kb=None, live=None, playbook=None, custom_tools=None,
                 max_parallel: int = 2, policy=None, worker_budget_seconds: int = 420, tool_cache=None,
                 skills=None, graph_store=None,
                 work_control=None, settlement_mgr=None, heartbeat=None,
                 deferred_tools=None, tradecraft=None, traffic_capture=None,
                 lineage_store=None, cross_task=None, prompt_overrides=None, mcp=None, hooks=None):
        self.policy = policy
        self.worker_budget_seconds = worker_budget_seconds
        self.tool_cache = tool_cache
        self.llm = llm
        self.scope = scope
        self.evidence = evidence
        self.root = workspace_root
        self.target = target
        self.max_steps = max_steps
        self.reflect_every = reflect_every
        self.allow_unsandboxed_analysis = allow_unsandboxed_analysis
        self.kb = kb
        self.live = live
        self.playbook = playbook
        self.custom_tools = custom_tools
        self.skills = skills
        self.graph_store = graph_store
        self.max_parallel = max(1, int(max_parallel))
        self._obs: list[dict] = []
        self._lock = threading.Lock()
        self._esc: EscalationEngine | None = None
        self._assessment_id: str = ""
        self._tested_chains: set[str] = set()
        self._chain_evidence: list[frozenset] = []   # finding sets already probed
        self._chain_seen: set = set()                # findings already analysed
        self._commands: list = []                    # rerun requests held for the next wave
        self._states: dict = {}                      # name -> control state last reported
        # optional runtime integrations
        self.work_control = work_control
        self.settlement_mgr = settlement_mgr
        self.heartbeat = heartbeat
        self.deferred_tools = deferred_tools
        self.tradecraft = tradecraft
        self.traffic_capture = traffic_capture
        self.lineage_store = lineage_store
        self.cross_task = cross_task
        self.prompt_overrides = prompt_overrides
        self.mcp = mcp
        self.hooks = hooks
        self._active: dict = {}          # phase name -> running worker
        self._progress: dict = {}        # phase name -> results at the last heartbeat

    def _heartbeat_tick(self) -> None:
        """Fired by the Heartbeat timer — log status and emit an event."""
        active = 0
        if self.work_control:
            active = self.work_control.active_count()
            for name, worker in list(self._active.items()):
                results = len(worker._obs)
                if self._progress.get(name) == results:
                    self.work_control.steer(name, "No new results since the last check-in: "
                                            "try a different tool, or finish with what you have.")
                self._progress[name] = results
        _log.info("heartbeat tick: %d active workers, %d observations",
                  active, len(self._obs))
        if self.live is not None:
            self.live.emit("heartbeat", active_workers=active,
                           observations=len(self._obs))

    # -- planning ----------------------------------------------------------

    def _chain_escalate(self, done_names: set, pending_names: set,
                        added_names: set, max_chain_objectives: int = 3
                        ) -> list[dict]:
        """LLM-driven chain analysis: find chainable vectors, inject probes.

        Returns new phases to add (capped at max_chain_objectives). Each is
        scoped to a specific tool + target, never open-ended.
        """
        if not self.graph_store or not self._esc:
            return []
        try:
            findings = self.graph_store.findings(self._assessment_id)
        except Exception:
            findings = []
        if not findings:
            return []

        medium_up = [f for f in findings
                     if (f.get("severity") or "info").lower()
                     in ("medium", "high", "critical")]
        if len(medium_up) < 2:
            return []

        ids = {f.get("id") for f in medium_up}
        if ids <= self._chain_seen or len(self._chain_evidence) >= MAX_CHAIN_PROBES:
            return []               # nothing new to chain, or enough probes already
        self._chain_seen |= ids

        block = _findings_block(medium_up)
        prompt = CHAIN_ANALYSIS_PROMPT.format(findings_block=block)
        try:
            resp = self.llm.chat(
                [{"role": "system", "content": "You are a vulnerability chain analyst."},
                 {"role": "user", "content": prompt}],
                tools=None)
            raw = (resp.get("content") or "").strip()
            # Extract JSON array from response (may have markdown fences)
            if "```" in raw:
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            chains = json.loads(raw)
            if not isinstance(chains, list):
                chains = []
        except Exception as e:
            _log.warning("chain analysis LLM call failed: %s", e)
            return []

        new_phases: list[dict] = []
        present = done_names | pending_names | added_names
        earlier = list(self._chain_evidence)
        room = MAX_CHAIN_PROBES - len(earlier)
        for chain in chains[:min(max_chain_objectives, room)]:
            cid = chain.get("chain_id", "")
            if not cid or not chain.get("hypothesis"):
                continue
            if cid in self._tested_chains:
                continue
            tool = chain.get("next_probe_tool", "")
            args = chain.get("next_probe_args", {})
            target = args.get("target", self._turl)
            if not tool:
                continue

            # a model renames the same chain each time, so compare the evidence
            evidence = frozenset(str(i) for i in chain.get("findings", []))
            if evidence and any(evidence <= tested for tested in earlier):
                continue

            self._tested_chains.add(cid)
            self._chain_evidence.append(evidence)

            # Record in escalation engine
            finding_ids = chain.get("findings", [])
            steps = [
                f"Hypothesis: {chain['hypothesis']}",
                f"Probe: run {tool} on {target}",
                f"Validate chain from findings {finding_ids}",
            ]
            self._esc.add_chain(self._assessment_id, cid, steps)

            # Build a tightly-scoped objective
            name = f"Chain probe: {cid}"
            if name in present:
                continue
            new_phases.append({
                "name": name, "deps": [], "wave": 0,
                "focus": f"Validate chain: {chain['hypothesis'][:80]}",
                "goal": (f"Run {tool} on {target} to validate the hypothesis: "
                         f"{chain['hypothesis']}. This is a targeted probe to "
                         f"confirm whether findings chain together. Do NOT run "
                         f"other tools. Target: {target}"),
            })

            self._esc.record_provenance(
                self._assessment_id, name,
                [{"tool": "chain_analysis", "summary": chain["hypothesis"]}],
                f"chain escalation: {cid}")

            self.evidence.record("chain_escalation", {
                "chain_id": cid, "hypothesis": chain["hypothesis"],
                "probe_tool": tool, "probe_target": target,
                "source_findings": finding_ids,
            })
            if self.live is not None:
                self.live.emit("chain_escalation", chain_id=cid,
                               hypothesis=chain["hypothesis"],
                               probe_tool=tool, probe_target=target)

        return new_phases

    def _decompose(self, goal: str) -> list[dict]:
        """Break the objective into focused, adaptive sub-objectives."""
        target_url = _target_url(goal) or self.target
        host = _host_of(target_url)
        is_web = target_url.lower().startswith(("http://", "https://")) or "://" in (goal.lower())
        is_web = is_web or bool(re.search(r"https?://", goal.lower()))
        phases: list[dict] = []

        # Scanning phases are INDEPENDENT of one another — each hits a disjoint
        # set of tools and needs no other phase's output, so they can run
        # concurrently (deps=[]).
        if host and not _is_ip_or_local(host):
            phases.append({
                "name": "Discovery & DNS", "deps": [],
                "focus": "Enumerate the attack surface for the domain",
                "goal": (f"Discover the attack surface of {host}: run subdomains/subfinder and dns "
                         f"to list subdomains and resolve records. Target: {target_url}"),
            })

        phases.append({
            "name": "Surface fingerprint", "deps": [],
            "focus": "Identify the server, stack and security posture",
            "goal": (f"Fingerprint {target_url}: run httpx, headers, fingerprint (and tls if it serves HTTPS) "
                     f"to capture the Server banner, status, title, security headers, CMS/framework "
                     f"versions from meta tags and known file paths. Record every product name with "
                     f"a version. Target: {target_url}"),
        })
        phases.append({
            "name": "App & information disclosure", "deps": [],
            "focus": "Crawl the app and probe for exposure",
            "goal": (f"Inspect the web application at {target_url}: run app (forms, endpoints, and "
                     f"information-disclosure paths such as /.git, /.env, backups, config), then "
                     f"webpolicy (cookie and CSP quality), wellknown, and nuclei. "
                     f"Record every exposed path and misconfiguration. Target: {target_url}"),
        })
        # Correlation reasons OVER everything the scans produced, so it depends on
        # all scanning phases and runs only once they have all completed.
        scan_names = [p["name"] for p in phases]
        phases.append({
            "name": "Correlation & CVE leads", "deps": scan_names,
            "focus": "Reason over everything collected",
            "goal": (f"Do NOT rescan. Over everything already collected for {target_url}, call analyze to "
                     f"correlate product+versions and score risk, recall to reuse prior findings, and "
                     f"research to look up known CVEs/advisories for any product+version or exposed path. "
                     f"Target: {target_url}"),
        })
        return phases

    @staticmethod
    def _waves(phases: list[dict]) -> list[list[dict]]:
        """Layer phases into waves by dependency: every phase in a wave has all
        its deps satisfied by earlier waves, so a wave's phases run concurrently."""
        done: set = set()
        remaining = list(phases)
        waves: list[list[dict]] = []
        while remaining:
            ready = [p for p in remaining if all(d in done for d in p.get("deps", []))]
            if not ready:                      # safety: broken dep -> run the rest serially
                ready = [remaining[0]]
            waves.append(ready)
            for p in ready:
                done.add(p["name"])
            remaining = [p for p in remaining if p not in ready]
        return waves

    # -- coordination ------------------------------------------------------

    def _digest(self) -> str:
        if not self._obs:
            return ""
        lines = [f"- {o['tool']} [{o.get('target','')}]: {o.get('summary','')}" for o in self._obs[-24:]]
        return "Already gathered by earlier sub-agents (build on this, do NOT repeat it):\n" + "\n".join(lines)

    def _init_escalation(self, assessment_id: str) -> None:
        """Bootstrap the escalation engine from the graph store's DB."""
        self._assessment_id = assessment_id
        if self.graph_store is not None:
            self._esc = EscalationEngine(self.graph_store._db, self.graph_store._lock)
        else:
            import sqlite3 as _sq
            _db = _sq.connect(":memory:", check_same_thread=False)
            self._esc = EscalationEngine(_db, threading.Lock())

    def _setup_goals(self, target_url: str) -> None:
        """Decompose the engagement into verifiable sub-goals."""
        if not self._esc:
            return
        aid = self._assessment_id
        self._esc.add_goal(aid, "Attack surface mapped",
                           "subdomains,dns,httpx,headers")
        self._esc.add_goal(aid, "Web stack fingerprinted",
                           "httpx,headers,fingerprint,server")
        self._esc.add_goal(aid, "Information disclosure checked",
                           "app,.git,.env,backup,directory listing")
        self._esc.add_goal(aid, "Security headers evaluated",
                           "headers,csp,hsts,x-frame")
        self._esc.add_goal(aid, "Service banners collected",
                           "banner,version,product")
        self._esc.add_goal(aid, "Vulnerabilities correlated",
                           "cve,analyze,research")

    def run(self, goal: str) -> str:
        try:
            return self._run(goal)
        finally:            # also on halt or error
            if self.heartbeat:
                self.heartbeat.stop()
            if self.settlement_mgr:
                self.settlement_mgr.remove(self._assessment_id)

    def _new_assessment_id(self) -> str:
        """The dashboard's run ID, so findings and lineage attach to that run."""
        run_id = getattr(self.live, "run_id", None)
        if isinstance(run_id, str) and _SAFE_ID.match(run_id):
            return run_id
        return self._assessment_id or f"{time.strftime('%Y%m%d-%H%M%S')}_{uuid.uuid4().hex[:6]}"

    def _cross_task_block(self) -> str:
        if not self.cross_task:
            return ""
        lines = [f"- hint from {h['from_id']}: {h['hint']}"
                 for h in self.cross_task.hints_for(self._assessment_id)]
        if self.graph_store:
            lines += [f"- earlier finding [{f.get('severity')}] {f.get('title')}"
                      for f in self.cross_task.inherited_findings(
                          self._assessment_id, self.graph_store)[:20]]
        return "Shared by related assessments:\n" + "\n".join(lines) if lines else ""

    def _record_http(self, tool: str, request: dict) -> None:
        self.traffic_capture.record(self._assessment_id, tool, **request)

    def _limit(self) -> int:
        chosen = self.work_control.limit if self.work_control else 0
        return chosen or self.max_parallel

    def _register(self, phases: list[dict]) -> None:
        """List objectives before they start, so they can be paused or stopped early."""
        if self.work_control:
            for p in phases:
                self.work_control.register(p["name"], p.get("focus", p["name"]))
                self._report_state(p["name"], "")

    def _report_state(self, name: str, state: str) -> None:
        if self._states.get(name, "") == state:
            self._states[name] = state
            return
        self._states[name] = state
        if self.live is not None:
            self.live.emit("item_state", name=name, state=state)

    def _sync_controls(self) -> None:
        """Take operator commands and tell the dashboard what changed."""
        if self.live is not None:
            for name, cmd in self.live.drain_obj_commands():
                if cmd == "skip" and self.work_control:
                    self.work_control.cancel(name, discard=True)
                else:
                    self._commands.append((name, cmd))
        if not self.work_control:
            return
        for name in self.work_control.names():
            slot = self.work_control.slot(name)
            state = ("paused" if slot.state == WorkerState.PAUSED else
                     ("skipped" if slot.discard else "stopped")
                     if slot.state == WorkerState.CANCELLED else "")
            self._report_state(name, state)

    def _run_wave(self, ready: list[dict], dispatch) -> list[tuple]:
        """Run a wave's objectives, never more than the current limit at once.
        The limit, pause, stop and skip all take effect while the wave runs."""
        waiting, running, results = list(ready), {}, []
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as pool:
            while waiting or running:
                self._sync_controls()
                if kill_switch_engaged(self.root):
                    waiting = []
                for phase in list(waiting):
                    slot = self.work_control.slot(phase["name"]) if self.work_control else None
                    if slot and slot.state == WorkerState.CANCELLED:
                        waiting.remove(phase)                 # stopped before it began
                        results.append((phase, None))
                    elif slot and slot.state == WorkerState.PAUSED:
                        continue
                    elif len(running) < self._limit():
                        waiting.remove(phase)
                        running[pool.submit(dispatch, phase)] = phase
                if running:
                    finished, _ = wait(running, timeout=0.3, return_when=FIRST_COMPLETED)
                    for future in finished:
                        del running[future]
                        results.append(future.result())
                elif waiting:
                    time.sleep(0.3)                           # everything left is paused
        self._sync_controls()
        return results

    def _run(self, goal: str) -> str:
        target_url = _target_url(goal) or self.target
        self._turl = target_url

        assessment_id = self._new_assessment_id()
        self._init_escalation(assessment_id)
        self._setup_goals(target_url)

        if self.work_control:
            self.work_control.clear_finished()

        # -- settlement: create a budget for the assessment --
        if self.settlement_mgr and self.worker_budget_seconds:
            self.settlement_mgr.create_budget(
                assessment_id,
                max_seconds=self.worker_budget_seconds * self.max_steps)

        # -- heartbeat: start the replan timer --
        if self.heartbeat and not self.heartbeat.is_running:
            self.heartbeat.set_callback(lambda: self._heartbeat_tick())
            self.heartbeat.start()

        phases = self._decompose(goal)
        self._register(phases)
        init_waves = self._waves(phases)
        wave_of = {p["name"]: wi for wi, w in enumerate(init_waves) for p in w}

        all_phases = list(phases)
        index_of = {p["name"]: i for i, p in enumerate(all_phases, 1)}
        pending = list(phases)
        done_names: set = set()
        added_names: set = set()
        seen: set = set()

        # -- lineage: record spawns edges for each initial objective --
        if self.lineage_store:
            for p in phases:
                self.lineage_store.spawns(
                    assessment_id, "assessment", assessment_id,
                    "intent", p["name"])

        self.evidence.record("orchestration", {
            "target": target_url, "objectives": [p["name"] for p in phases],
            "waves": [[p["name"] for p in w] for w in init_waves],
            "max_parallel": self.max_parallel, "dynamic": True})
        if self.live is not None:
            self.live.emit("orchestration", phase="start", target=target_url,
                           max_parallel=self.max_parallel, dynamic=True,
                           objectives=[{"name": p["name"], "focus": p["focus"],
                                        "wave": wave_of[p["name"]], "deps": p.get("deps", [])}
                                       for p in phases])
            self.live.emit("status", status="running")

        wave_idx = 0
        while pending or self._commands:
            if kill_switch_engaged(self.root):
                if self.live is not None:
                    self.live.emit("status", status="halted")
                return "[HALTED] kill switch (STOP file) engaged."

            # ---- operator flow controls, applied between waves ----
            if self.live is not None and self.live.is_paused():
                self.live.emit("status", status="paused")
                while self.live.is_paused():
                    if kill_switch_engaged(self.root):
                        self.live.emit("status", status="halted")
                        return "[HALTED] kill switch (STOP file) engaged."
                    time.sleep(0.4)
                self.live.emit("status", status="running")
            self._sync_controls()
            if self.work_control:            # skipped or stopped while waiting its turn
                gone = {p["name"] for p in pending
                        if (s := self.work_control.slot(p["name"]))
                        and s.state == WorkerState.CANCELLED and not s.started_at}
                for name in gone:
                    self.evidence.record("objective_skipped", {"name": name})
                    if self.live is not None:
                        self.live.emit("objective", name=name, status="skipped",
                                       index=index_of.get(name, 0), total=len(all_phases))
                done_names |= gone
                pending = [p for p in pending if p["name"] not in gone]
            if self.live is not None:
                commands, self._commands = self._commands, []
                for name, cmd in commands:
                    if cmd == "skip" and name in {p["name"] for p in pending}:
                        pending = [p for p in pending if p["name"] != name]
                        for p in pending:                     # free any dependents
                            if name in p.get("deps", []):
                                p["deps"].remove(name)
                        self.evidence.record("objective_skipped", {"name": name})
                        self.live.emit("objective", name=name, status="skipped",
                                       index=index_of.get(name, 0), total=len(all_phases))
                    elif cmd == "rerun":
                        src = next((p for p in all_phases if p["name"] == name), None)
                        if src is not None and name not in {p["name"] for p in pending}:
                            clone = dict(src)
                            clone["deps"] = [d for d in src.get("deps", []) if d in done_names]
                            pending.append(clone)
                            self._register([clone])
                            self.evidence.record("objective_rerun", {"name": name})
                            self.live.emit("objective", name=name, status="requeued",
                                           index=index_of.get(name, 0), total=len(all_phases))
            if not pending:                                   # everything was skipped
                break

            # -- settlement: check if budget is exhausted --
            if self.settlement_mgr:
                if self.settlement_mgr.is_exhausted(assessment_id):
                    _log.info("budget exhausted — stopping orchestration")
                    self.evidence.record("settlement", {"reason": "budget_exhausted"})
                    if self.live is not None:
                        self.live.emit("settlement", status="exhausted",
                                       assessment_id=assessment_id)
                    break
                if self.settlement_mgr.should_settle(assessment_id):
                    prompt = self.settlement_mgr.settlement_prompt(assessment_id)
                    if prompt and self.live is not None:
                        self.live.emit("settlement", status="settling",
                                       message=prompt)

            ready = [p for p in pending if all(d in done_names for d in p.get("deps", []))]
            if not ready:                          # safety: broken/cyclic dep → run one
                ready = [pending[0]]

            seed_base = self._digest()
            if target_url:
                seed_base = (f"Canonical target (use this EXACT value in tool calls): "
                             f"{target_url}\n" + seed_base).strip()
            if self._esc:
                hints = self._esc.hints_block(self._assessment_id)
                if hints:
                    seed_base = hints + "\n\n" + seed_base
            # -- tradecraft: inject cross-engagement memory into worker context --
            if self.tradecraft:
                tradecraft_ctx = self.tradecraft.render_for_worker(target_url)
                if tradecraft_ctx:
                    seed_base = tradecraft_ctx + "\n\n" + seed_base
            shared = self._cross_task_block()
            if shared:
                seed_base = shared + "\n\n" + seed_base
            # Shared across all workers in THIS wave so parallel sub-objectives
            # de-duplicate tool calls against each other in real time (not just at
            # the wave boundary). Seeded with everything already run.
            wave_seen = set(seen)
            wave_lock = threading.Lock()
            parallel = len(ready) > 1
            wi = wave_idx
            if self.live is not None and parallel:
                self.live.emit("orchestration", phase="wave", wave=wi,
                               names=[p["name"] for p in ready])

            def _dispatch(ph):
                i = index_of[ph["name"]]
                intent_id = ph["name"]
                # -- work control: register and start the worker --
                if self.work_control:
                    self.work_control.start(intent_id)
                if self.live is not None:
                    self.live.emit("objective", index=i, total=len(all_phases), name=ph["name"],
                                   focus=ph["focus"], wave=wi, parallel=parallel, status="running")
                self.evidence.record("objective_start", {"index": i, "name": ph["name"], "wave": wi})

                # -- settlement: inject settlement prompt into worker seed if settling --
                worker_seed = seed_base
                if self.settlement_mgr and self.settlement_mgr.should_settle(assessment_id):
                    sp = self.settlement_mgr.settlement_prompt(assessment_id)
                    if sp:
                        worker_seed = sp + "\n\n" + worker_seed

                worker = ReActAgent(
                    self.llm, self.scope, self.evidence, self.root,
                    max_steps=self.max_steps, reflect_every=self.reflect_every,
                    prior_knowledge=worker_seed, allow_unsandboxed_analysis=self.allow_unsandboxed_analysis,
                    kb=self.kb, live=self.live, playbook=self.playbook,
                    custom_tools=self.custom_tools, policy=self.policy, worker=True, preseen=wave_seen,
                    tag=ph["name"], shared_seen=wave_seen, shared_lock=wave_lock,
                    budget_seconds=self.worker_budget_seconds,
                    tool_cache=None if ph.get("fresh") else self.tool_cache,
                    skills=self.skills, control=self.work_control,
                    deferred=self.deferred_tools, prompt_overrides=self.prompt_overrides,
                    prompt_mode="orchestrate",
                    on_http=self._record_http if self.traffic_capture else None, mcp=self.mcp,
                    hooks=self.hooks)
                self._active[intent_id] = worker
                try:
                    worker.run(ph["goal"])
                except Exception as e:  # noqa: BLE001 — isolate one worker's failure
                    self.evidence.record("objective_error", {"name": ph["name"], "error": str(e)})
                    if self.live is not None:
                        self.live.emit("warning", text=f"sub-objective '{ph['name']}' errored: {e}")
                    if not hasattr(worker, "_obs"):
                        worker._obs, worker._seen = [], set()
                self._active.pop(intent_id, None)
                # -- work control: mark worker as finished --
                if self.work_control:
                    self.work_control.finish(intent_id)
                return ph, worker

            if self.work_control:
                self.work_control.set_wave([p["name"] for p in ready])
            results = self._run_wave(ready, _dispatch)
            if kill_switch_engaged(self.root):
                if self.live is not None:
                    self.live.emit("status", status="halted")
                return "[HALTED] kill switch (STOP file) engaged."
            if self.work_control and self.work_control.take_restart():
                for p in ready:                       # run the whole wave again, from scratch
                    p["fresh"] = True
                self._register(ready)
                self.evidence.record("wave_restart", {"wave": wi})
                if self.live is not None:
                    for p in ready:
                        self.live.emit("objective", name=p["name"], status="requeued",
                                       index=index_of[p["name"]], total=len(all_phases))
                continue

            for ph, worker in results:
                i = index_of[ph["name"]]
                slot = self.work_control.slot(ph["name"]) if self.work_control else None
                if worker is None or (slot and slot.discard):
                    self.live and self.live.emit("objective", index=i, total=len(all_phases),
                                                 name=ph["name"], wave=wi, status="skipped")
                    continue
                before = len(self._obs)
                have = {(o["tool"], o.get("target", "")) for o in self._obs}
                for o in worker._obs:
                    if (o["tool"], o.get("target", "")) not in have:
                        self._obs.append(o)
                        have.add((o["tool"], o.get("target", "")))
                    if self._esc:
                        self._esc.record_tool_run(
                            self._assessment_id,
                            o.get("target", target_url),
                            o.get("tool", "unknown"),
                            observation_count=1)
                    # -- lineage: tool_call yields finding --
                    if self.lineage_store and o.get("summary"):
                        self.lineage_store.yields(
                            assessment_id, "intent", ph["name"],
                            "tool_call", o.get("tool", "unknown"))
                        self.lineage_store.derived_from(
                            assessment_id, "observation",
                            f"{o.get('tool')}:{o.get('target','')}",
                            "intent", ph["name"])
                seen |= worker._seen
                new = len(self._obs) - before
                tools_used = sorted({o["tool"] for o in worker._obs})
                # -- settlement: record token usage estimate --
                if self.settlement_mgr:
                    est_tokens = len(str(worker._obs)) // 4
                    self.settlement_mgr.record_tokens(assessment_id, est_tokens)
                self.evidence.record("objective_done", {"index": i, "name": ph["name"],
                                                         "new_findings": new, "tools": tools_used})
                if self.live is not None:
                    self.live.emit("objective", index=i, total=len(all_phases), name=ph["name"],
                                   wave=wi, parallel=parallel, status="done",
                                   findings=new, tools=tools_used)

            if self._esc:
                changed = self._esc.evaluate_goals(self._assessment_id, self._obs)
                for g in changed:
                    self.evidence.record("goal_update", {
                        "label": g["label"], "status": g["status"]})
                    if self.live is not None:
                        self.live.emit("goal", label=g["label"],
                                       status=g["status"])

            for p in ready:
                done_names.add(p["name"])
            pending = [p for p in pending if p not in ready]
            wave_idx += 1

            # ---- chain escalation: LLM-driven chainable vector analysis ----
            chain_phases = self._chain_escalate(
                done_names, {p["name"] for p in pending}, added_names)
            for cp in chain_phases:
                cp["wave"] = wave_idx
                all_phases.append(cp)
                index_of[cp["name"]] = len(all_phases)
                added_names.add(cp["name"])
                pending.append(cp)
                self._register([cp])
                self.evidence.record("objective_added", {
                    "name": cp["name"], "reason": "chain escalation"})
            if chain_phases:
                # -- lineage: chain analysis spawns new intents --
                if self.lineage_store:
                    for cp in chain_phases:
                        self.lineage_store.spawns(
                            assessment_id, "chain_analysis", "chain_escalation",
                            "intent", cp["name"])
                if self.live is not None:
                    self.live.emit("replan", round=wave_idx,
                                   reason="chain escalation: LLM identified chainable vectors",
                                   dropped=[],
                                   added=[{"name": p["name"], "focus": p["focus"],
                                            "wave": p["wave"], "deps": p.get("deps", [])}
                                           for p in chain_phases])

            # ---- dynamic re-plan: adapt the remaining plan to what was found ----
            add, drop, reason = self._replan(done_names, pending, added_names)
            if drop:
                dropped = [p["name"] for p in pending if p["name"] in drop]
                pending = [p for p in pending if p["name"] not in drop]
                for nm in dropped:
                    self.evidence.record("objective_dropped", {"name": nm, "reason": reason})
            else:
                dropped = []
            for np in add:
                np["wave"] = wave_idx
                all_phases.append(np)
                index_of[np["name"]] = len(all_phases)
                added_names.add(np["name"])
                pending.append(np)
                self._register([np])
                # a still-pending correlation phase should also wait for new scans
                for p in pending:
                    if p["name"] == "Correlation & CVE leads" and np["name"] not in p["deps"]:
                        p["deps"].append(np["name"])
                self.evidence.record("objective_added", {"name": np["name"], "reason": reason})
            if (add or dropped) and self.live is not None:
                self.live.emit("replan", round=wave_idx, reason=reason, dropped=dropped,
                               added=[{"name": p["name"], "focus": p["focus"], "wave": p["wave"],
                                       "deps": p.get("deps", [])} for p in add])

        # -- tradecraft: record approaches used in this assessment --
        if self.tradecraft:
            tools_used = sorted({o["tool"] for o in self._obs})
            self.tradecraft.record(
                assessment_id, target_url, "approach",
                f"Tools used: {', '.join(tools_used)}. "
                f"Phases: {', '.join(p['name'] for p in all_phases)}.",
                tool=",".join(tools_used[:5]))

        report = self._synthesize(goal)
        if pending:
            report += ("\n\n**Incomplete:** the time or token budget ran out before these "
                       "objectives ran: " + ", ".join(p["name"] for p in pending) + ".")
        if self.live is not None:
            self.live.emit("orchestration", phase="done", objectives=[p["name"] for p in all_phases])
            self.live.emit("report", text=report, consolidated=True)
            self.live.emit("status", status="assessed")
        return report

    # -- dynamic re-planning ----------------------------------------------

    def _replan(self, done_names: set, pending: list[dict],
                added_names: set, max_dynamic: int = 6) -> tuple[list[dict], list[str], str]:
        """Grounded, capped re-plan from the accumulated observations.

        Returns (phases_to_add, names_to_drop, reason). Decisions come only from
        what workers actually found, added phases are instantiated from a fixed
        catalog (never free-form goals or new tools), and the cap guarantees the
        loop terminates. Detection-only: added phases get no new reach.
        """
        from .cve_agent import extract_queries

        obs = self._obs
        add: list[dict] = []
        drop: list[str] = []
        reasons: list[str] = []
        pending_names = {p["name"] for p in pending}
        present = done_names | pending_names | added_names
        blob = " ".join(f"{o.get('summary','')} {o.get('detail','')}" for o in obs).lower()
        tools_used = {o.get("tool") for o in obs}
        banners = extract_queries(obs)

        # DROP: CVE correlation is pointless if no product/version banner surfaced
        if "Correlation & CVE leads" in pending_names and not banners:
            drop.append("Correlation & CVE leads")
            reasons.append("no product/version banners recovered → dropped CVE correlation")

        def _room(name: str) -> bool:
            return (len(add) + len(added_names) < max_dynamic) and name not in present

        # ADD: exposed sensitive paths → a focused exposure deep-dive
        disclosure = bool(re.search(
            r"\.git|\.env|/\.well-known|back(up|\.)|\.bak|directory listing|index of|disclos",
            blob)) or bool(re.search(r"[1-9]\d* interesting path", blob))
        if disclosure:
            name = "Exposure deep-dive"
            if _room(name):
                add.append({
                    "name": name, "deps": [], "wave": 0,
                    "focus": "Correlate the information disclosure the scan found",
                    "goal": (f"The scan found information disclosure on {self._turl}. Do NOT rescan the "
                             f"basics. Run analyze over the collected findings to extract exactly what the "
                             f"exposed paths (e.g. /.git, /.env, backups) leak and derive follow-up leads, "
                             f"then research the exposure class. Target: {self._turl}"),
                })
                reasons.append("information disclosure found → added an exposure deep-dive")

        # ADD: newly discovered in-scope hosts → fingerprint them
        hosts = self._discovered_hosts(obs)
        if hosts:
            name = "Fingerprint discovered hosts"
            if _room(name):
                hl = ", ".join(sorted(hosts)[:5])
                add.append({
                    "name": name, "deps": [], "wave": 0,
                    "focus": f"Fingerprint newly found in-scope hosts: {hl}",
                    "goal": (f"Fingerprint these newly discovered IN-SCOPE hosts with httpx and headers: "
                             f"{hl}. Capture server banners and versions."),
                })
                reasons.append(f"discovered in-scope host(s) ({hl}) → added a fingerprint phase")

        # --- Escalation rules: probe deeper based on initial findings ---

        # ESCALATION: web target found → run CORS, methods, host-header, open redirect
        is_web = any(o.get("tool") in ("httpx", "headers", "app") for o in obs)
        if is_web and not (tools_used & {"cors", "methods", "hostheader", "openredirect"}):
            name = "Web misconfiguration probes"
            if _room(name):
                add.append({
                    "name": name, "deps": [], "wave": 0,
                    "focus": "Deep-probe the web target for CORS, method, host-header and redirect flaws",
                    "goal": (f"Run cors, methods, hostheader and openredirect on {self._turl}. "
                             f"These test for reflected CORS origins, dangerous HTTP methods, "
                             f"host-header injection and unvalidated redirects. Target: {self._turl}"),
                })
                reasons.append("web target confirmed → added CORS/methods/hostheader/redirect probes")

        # ESCALATION: open ports found → banner grab + service-specific probes
        port_hits = re.findall(r"(\d+)/(?:tcp|open)", blob)
        has_ports = bool(port_hits) or any(o.get("tool") in ("nmap", "naabu", "masscan", "rustscan") for o in obs)
        if has_ports and "banner" not in tools_used:
            name = "Service enumeration"
            if _room(name):
                port_csv = ",".join(sorted(set(port_hits))[:20]) if port_hits else ""
                goal_parts = [f"Run banner on {self._turl}"]
                if port_csv:
                    goal_parts[0] += f" with ports={port_csv}"
                if "22" in port_hits or re.search(r"\bssh\b", blob):
                    goal_parts.append(f"Run sshaudit on {self._turl}")
                if "445" in port_hits or "139" in port_hits or re.search(r"\bsmb\b", blob):
                    goal_parts.append(f"Run smb on {self._turl}")
                if "161" in port_hits or re.search(r"\bsnmp\b", blob):
                    goal_parts.append(f"Run snmp on {self._turl}")
                if "25" in port_hits or "587" in port_hits or re.search(r"\bsmtp\b", blob):
                    goal_parts.append(f"Run smtp on {self._turl}")
                add.append({
                    "name": name, "deps": [], "wave": 0,
                    "focus": "Grab banners and probe exposed services in depth",
                    "goal": ". ".join(goal_parts) + f". Target: {self._turl}",
                })
                reasons.append("open ports found → added service enumeration (banner/ssh/smb/snmp/smtp)")

        # ESCALATION: product/version banners → fingerprint for version files
        if banners and "fingerprint" not in tools_used:
            name = "Technology version audit"
            if _room(name):
                add.append({
                    "name": name, "deps": [], "wave": 0,
                    "focus": "Identify exact CMS/framework versions from known file paths",
                    "goal": (f"Run fingerprint on {self._turl} to identify CMS and framework "
                             f"versions from meta tags, headers and known version-file paths. "
                             f"Then research CVEs for every product+version found. Target: {self._turl}"),
                })
                reasons.append("product/version banners found → added technology version audit")

        # ESCALATION: always add chain analysis after all other phases
        name = "Vulnerability chain analysis"
        if _room(name) and len(obs) >= 3:
            scan_deps = list(done_names | pending_names | {a["name"] for a in add})
            add.append({
                "name": name, "deps": scan_deps, "wave": 0,
                "focus": "Identify how findings chain together into attack paths",
                "goal": (f"Do NOT rescan. Load the skill 'vuln-chain-analysis'. Over everything "
                         f"already collected for {self._turl}, run analyze to identify how findings "
                         f"combine into attack chains. For example: exposed .git + leaked credentials "
                         f"+ weak CORS = account takeover path. Or: open redirect + missing CSP + "
                         f"session cookie without SameSite = session hijacking chain. Report each "
                         f"chain as a separate high-level finding with the steps, the individual "
                         f"findings that enable it, and the overall impact. Target: {self._turl}"),
            })
            reasons.append("enough findings collected → added vulnerability chain analysis")

        if self._esc and add:
            for phase in add:
                triggers = self._provenance_triggers(phase["name"], obs)
                self._esc.record_provenance(
                    self._assessment_id, phase["name"],
                    triggers, "; ".join(reasons))

        return add, drop, "; ".join(reasons)

    def _provenance_triggers(self, phase_name: str,
                             obs: list[dict]) -> list[dict]:
        """Pick the observations that specifically triggered a phase."""
        pn = phase_name.lower()
        triggers = []
        for o in obs:
            tool = o.get("tool", "")
            summary = o.get("summary", "").lower()
            if "web misconfiguration" in pn and tool in ("httpx", "headers", "app"):
                triggers.append(o)
            elif "service enumeration" in pn and tool in ("nmap", "naabu", "masscan", "banner"):
                triggers.append(o)
            elif "technology version" in pn and (
                    re.search(r"\d+\.\d+", o.get("summary", "")) or tool == "fingerprint"):
                triggers.append(o)
            elif "chain analysis" in pn:
                triggers.append(o)
            elif "exposure" in pn and re.search(
                    r"\.git|\.env|backup|directory listing|disclos", summary):
                triggers.append(o)
            elif "fingerprint discovered" in pn and tool in ("subdomains", "subfinder", "dns"):
                triggers.append(o)
        return triggers[:10]

    def _discovered_hosts(self, obs: list[dict]) -> set:
        """In-scope hostnames found by discovery phases, minus the original target."""
        base = _host_of(self._turl)
        hosts: set = set()
        for o in obs:
            if o.get("tool") not in ("subdomains", "subfinder", "dns"):
                continue
            text = f"{o.get('summary','')} {o.get('detail','')}".lower()
            for h in re.findall(r"\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.[a-z]{2,}\b", text):
                if h and h != base:
                    hosts.add(h)
        inscope: set = set()
        for h in hosts:
            try:
                ok, _ = self.scope.check(h)
            except Exception:  # noqa: BLE001
                ok = False
            if ok:
                inscope.add(h)
        return inscope

    def _synthesize(self, goal: str) -> str:
        if not self._obs:
            return "[no successful observations across the sub-objectives]"
        digest = "\n".join(f"- {o['tool']} [{o.get('target','')}]: {o.get('summary','')}" for o in self._obs)
        details = "\n\n".join(f"### {o['tool']} [{o.get('target','')}]\n{o.get('detail','')}"
                              for o in self._obs)
        extra = ""
        if self._esc:
            gs = self._esc.goals(self._assessment_id)
            if gs:
                extra += "\n\nGOAL STATUS:\n" + "\n".join(
                    f"- {g['label']}: {g['status']}" for g in gs)
            prov = self._esc.provenance(self._assessment_id)
            if prov:
                extra += "\n\nESCALATION PROVENANCE:\n" + "\n".join(
                    f"- {p['phase']} ← triggered by {p['trigger_tool']}: {p['trigger_summary']}"
                    for p in prov[:15])
            cov = self._esc.tool_coverage(self._assessment_id)
            if cov:
                extra += f"\n\nTOOL COVERAGE: {len(cov)} tool/target pairs executed"
        msg = self.llm.chat(
            [{"role": "system", "content": ORCH_SYNTH_SYSTEM},
             {"role": "user", "content": (f"GOAL: {goal}\n\nOBSERVATIONS (all sub-agents):\n"
                                           f"SUMMARY:\n{digest}\n\nDETAIL:\n{details}"
                                           f"{extra}\n\n"
                                           f"Write the consolidated report now.")}],
            tools=None)
        report = (msg.get("content") or "").strip() or "[no report produced]"
        self.evidence.record("final_report", {"chars": len(report),
                                               "tools_used": sorted({o['tool'] for o in self._obs})})
        return report


def _target_url(goal: str) -> str:
    m = re.search(r"https?://[^\s]+", goal or "")
    return m.group(0).rstrip(".,);") if m else ""
