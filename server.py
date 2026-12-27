#!/usr/bin/env python3
"""Dashboard backend — serves the React UI and bridges it to a running agent.

Stdlib-only HTTP + Server-Sent-Events. One LiveSession carries the agent's
events out to the browser and the operator's controls back in:

  GET  /                 the dashboard (ui/index.html)
  GET  /ui/...           its scripts and styles (ui/loader.js, ui/src, ui/styles)
  GET  /events           SSE stream of agent events (history replayed first)
  GET  /status           status, sandbox state, pending question, last report
  GET  /graph            nodes/edges derived from observations (network map)
  GET  /kb/search?q=     search the knowledge base
  GET  /kb/all           recent knowledge-base entries
  POST /start            {target, objective, iterations} -> launch a run
  POST /steer            {text}            -> inject operator guidance
  POST /answer           {id, text}        -> answer the agent's question
  POST /sandbox          {enabled}         -> operator sandbox toggle
  POST /stop             engage kill switch (STOP file)

Scope is still enforced per tool inside the agent; the server only runs against
whatever the loaded scope file allows.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
from collections import Counter
import logging
import os
import queue
import signal
import threading
import time
import uuid
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from sara import banner
from sara.customtools import CustomToolStore
from sara.enrich import Enricher
from sara.llmpool import LLMPool, LLMPoolConfig
from sara.evidence import EvidenceLog
from sara.export import export as export_findings
from sara.exposure import report_section
from sara.lab import LabRefused, probe_sql_injection
from sara.fsutil import atomic_write
from sara.kb import KnowledgeBase
from sara.live import LiveSession
from sara.llm import OllamaError
from sara.providers import PROVIDERS, LLMError, build_llm, canonical_provider, is_remote
from sara.playbook import Playbook, tool_catalog
from sara.db import Store
from sara.graph import GraphStore
from sara.notify import NotifyConfig, send as notify_send
from sara.policy import Policy
from sara.skills import SkillStore
from sara.summary import exec_summary
from sara.scheduler import Scheduler
from sara.agentfactory import build_agent
from sara import tools as toolpkg
from sara.toolcache import ToolResultCache
from sara.usage import MeteredLLM
from sara.templates import TemplateStore
from sara.triggers import TriggerStore
from sara.hooks import RunHooks
from sara.intercept_judge import InterceptJudge
from sara.constraints import ConstraintStore
from sara.categories import CategoryStore
from sara.llmrecord import LLMRecorder, RecordingLLM
from sara.guard import GuardAuditLog
from sara.archives import ArchiveStore
from sara.intervention import InterventionQueue
from sara.sources import SourceStore
from sara.findingnotes import FindingNoteStore
from sara.report import ReportGenerator
from sara.workcontrol import WorkControl
from sara.settlement import SettlementManager
from sara.heartbeat import Heartbeat, RunQueue
from sara.crosstask import CrossTaskOrchestrator
from sara.deferredtools import DeferredToolManager
from sara.findinggroups import FindingGroups
from sara.lineage import LineageStore
from sara.promptoverrides import PromptOverrides
from sara.crossmemory import TradecraftMemory
from sara.trafficcapture import TrafficCapture
from sara.mcphttp import MCPError, MCPHTTPClient
from sara import __version__, logsetup
from sara.metrics import METRICS
from sara.ratelimit import RateLimiter
from sara.scope import Scope, ScopeError, kill_switch_engaged
from sara.tools import REGISTRY, availability

APP = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("SARA_HOME") or APP).resolve()     # config, evidence and other state
UI = APP / "ui" / "index.html"
UI_TYPES = {".js": "text/javascript; charset=utf-8", ".jsx": "text/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8"}
log = logging.getLogger("sara.server")

MAX_BODY = 2 * 1024 * 1024
CLI_BACKENDS = ("", "claude", "copilot", "cursor", "antigravity", "gemini")
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}

LIVE = LiveSession()
KB = KnowledgeBase(ROOT / "memory" / "kb.json")
PLAYBOOK = Playbook(ROOT / "memory" / "playbook.json")
CUSTOM = CustomToolStore(ROOT / "memory" / "custom_tools.json")
RUNS = Store(ROOT / "sara.db", export_dir=ROOT / "runs")   # SQLite source of truth; runs/<id>/ = export
GRAPH = GraphStore(ROOT / "sara.db")                        # v2 dual-graph: assets + exploration
POLICY = Policy(ROOT / "config" / "policy.json")   # operator-only
TOOL_CACHE = ToolResultCache(ROOT / "evidence" / "tool_cache.db")
SCHEDULER = Scheduler(ROOT / "config" / "schedule.json",
                     run_params_fn=lambda p: _run_params(p),
                     launch_fn=lambda p: _launch_run(p),
                     is_running_fn=lambda: _running)
NOTIFY = NotifyConfig(ROOT / "config" / "notify.json")
SKILLS = SkillStore(APP / "sara" / "skills")
ENRICHER = Enricher(GRAPH, scope_fn=lambda: Scope.load(_scope_path()),
                    config_path=ROOT / "config" / "enrich.json", policy=POLICY,
                    halted_fn=lambda: kill_switch_engaged(ROOT))
LLM_POOL_CFG = LLMPoolConfig(ROOT / "config" / "llm_pool.json")
TEMPLATES = TemplateStore(ROOT / "config" / "templates.json")
TRIGGERS = TriggerStore(ROOT / "config" / "triggers.json")
INTERCEPT_JUDGE = InterceptJudge()
CONSTRAINTS = ConstraintStore(ROOT / "config" / "constraints.json")
CATEGORIES = CategoryStore(ROOT / "config" / "categories.json")
LLM_RECORDER = LLMRecorder(ROOT / "evidence")
GUARD_LOG = GuardAuditLog(ROOT / "evidence")
ARCHIVES = ArchiveStore(ROOT / "archives", db_store=RUNS)
INTERVENTION = InterventionQueue()
SOURCES = SourceStore(ROOT / "sara.db")
FINDING_NOTES = FindingNoteStore(ROOT / "sara.db")
REPORT_GEN = ReportGenerator(graph_store=GRAPH, db_store=RUNS)
WORK_CONTROL = WorkControl()
SETTLEMENT = SettlementManager()
HEARTBEAT = Heartbeat()
RUN_QUEUE = RunQueue()
CROSS_TASK = CrossTaskOrchestrator(ROOT / "config")
DEFERRED_TOOLS = DeferredToolManager()
DEFERRED_TOOLS.register_all({s["function"]["name"]: s["function"] for s in toolpkg.schemas()})
FINDING_GROUPS = FindingGroups(ROOT / "config" / "finding_groups.json")
LINEAGE = LineageStore(GRAPH._db, GRAPH._lock)
PROMPT_OVERRIDES = PromptOverrides(ROOT / "config" / "prompt_overrides.json")
TRADECRAFT = TradecraftMemory(ROOT / "memory" / "tradecraft.json")
TRAFFIC = TrafficCapture(ROOT / "evidence" / "traffic.db",
                         blobs_dir=ROOT / "evidence" / "_blobs")
MCP_CLIENT = MCPHTTPClient(ROOT / "config" / "mcp_servers.json")
_run_lock = threading.Lock()
_running = False


class _Halted(Exception):
    """Internal: operator halted the run; skip remaining enrichment and finalize."""


_last_run: dict = {}        # params of the most recent run, for post-report follow-ups
_current_llm = None         # the live run's LLM, for the ask-the-agent side channel


SCOPE_FILE = ROOT / "config" / "scope.json"   # the editable, operator-owned scope


def _scope_path() -> Path:
    # Prefer the live, editable scope.json; fall back to the demo template.
    for name in ("scope.json", "scope.demo.json"):
        for base in (ROOT, APP):
            p = base / "config" / name
            if p.exists():
                return p
            if name == "scope.json":
                break           # never borrow another install's authorizations
    raise SystemExit("no scope file in config/ — create one before starting the server")


def _read_scope() -> dict:
    try:
        d = json.loads(_scope_path().read_text())
    except (OSError, json.JSONDecodeError):
        d = {}
    d.setdefault("allow_hosts", [])
    d.setdefault("allow_cidrs", [])
    d.setdefault("resolve_dns", True)
    return d


def _sanitize_host(value: str) -> str:
    """Normalize a user-entered host: drop scheme/path/port, l-case, no spaces."""
    v = (value or "").strip().lower()
    if "://" in v:
        from urllib.parse import urlparse
        v = urlparse(v).hostname or v
    v = v.split("/")[0].strip()
    # keep a bare host or host:port? scope matches on host — strip a trailing :port
    if v.count(":") == 1 and v.rsplit(":", 1)[1].isdigit():
        v = v.rsplit(":", 1)[0]
    return v


def _write_scope(d: dict) -> None:
    """Persist the operator's allow-list to scope.json (human action; the agent
    has no tool for this, so the model can never widen its own scope)."""
    d.setdefault("_comment", "Authorized targets only. Edited from the dashboard allow-list.")
    atomic_write(SCOPE_FILE, json.dumps(d, indent=2) + "\n")


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _allow_remote_llm() -> bool:
    """Operator opt-in, read from the environment the server was LAUNCHED with.
    Never set from the UI or the model, so a remote backend that sends findings
    off-machine can only be enabled by whoever starts the server."""
    return _env_flag("SARA_ALLOW_REMOTE_LLM")


class BadRequest(Exception):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def _text(body: dict, *keys: str, limit: int = 4000) -> str:
    """First non-empty string among `keys`; rejects other types and oversize."""
    for key in keys:
        value = body.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str):
            raise BadRequest(f"'{key}' must be a string")
        if len(value) > limit:
            raise BadRequest(f"'{key}' is longer than {limit} characters")
        if value.strip():
            return value.strip()
    return ""


def _run_params(body: dict) -> dict:
    """Validate /start input before any state changes."""
    target = _text(body, "target", limit=2048)
    if not target:
        raise BadRequest("a target is required")
    allowed, reason = Scope.load(_scope_path()).check(target)
    if not allowed:
        raise BadRequest(f"out of scope: {reason}", 403)
    provider = _text(body, "provider", limit=40) or "ollama"
    model = _text(body, "model", limit=200)
    if provider in ("ollama", "local") and not model:
        model = "qwen2.5:3b"
    # A base URL receives the API key, and for the CLI backend it names the
    # executable to run, so it is operator configuration, not request data.
    base_url = _text(body, "base_url", limit=500) or None
    if base_url and not _env_flag("SARA_ALLOW_UI_BASE_URL"):
        raise BadRequest("base URL from the dashboard is disabled; set it in the server's "
                         "environment, or start with SARA_ALLOW_UI_BASE_URL=1", 403)
    if canonical_provider(provider) == "cli" and model.lower() not in CLI_BACKENDS:
        raise BadRequest(f"unknown CLI backend; choose one of {', '.join(CLI_BACKENDS[1:])}")
    mode = _text(body, "mode", limit=20) or "orchestrate"
    if mode not in ("orchestrate", "iterate"):
        raise BadRequest("mode must be 'orchestrate' or 'iterate'")
    try:
        iterations = max(1, min(int(body.get("iterations") or 1), 10))
    except (TypeError, ValueError):
        raise BadRequest("'iterations' must be a number")
    source = _text(body, "source", limit=200)
    if source and not RUNS.get(source):
        raise BadRequest(f"no assessment {source!r} to use as a source", 404)
    return {"target": target, "objective": _text(body, "objective"), "iterations": iterations,
            "source": source, "triggered": bool(body.get("triggered")),
            "provider": provider, "model": model, "base_url": base_url, "mode": mode,
            "validate_findings": bool(body.get("validate_findings", False)),
            "review": bool(body.get("review", True))}


def _check_fallback(spec) -> None:
    """The /start rules for a provider choice, applied to a fallback backend."""
    if not isinstance(spec, dict):
        raise BadRequest("each fallback must be an object")
    provider = _text(spec, "provider", limit=40)
    model = _text(spec, "model", limit=200)
    if not provider or canonical_provider(provider) not in PROVIDERS:
        raise BadRequest(f"unknown fallback provider {provider!r}")
    if is_remote(provider) and not _allow_remote_llm():
        raise BadRequest(f"fallback provider '{provider}' is remote; "
                         f"the operator must opt in with SARA_ALLOW_REMOTE_LLM=1 first", 403)
    if _text(spec, "base_url", limit=300) and not _env_flag("SARA_ALLOW_UI_BASE_URL"):
        raise BadRequest("base URL from the dashboard is disabled; set it in the server's "
                         "environment, or start with SARA_ALLOW_UI_BASE_URL=1", 403)
    if canonical_provider(provider) == "cli" and model.lower() not in CLI_BACKENDS:
        raise BadRequest(f"unknown CLI backend; choose one of {', '.join(CLI_BACKENDS[1:])}")


def _with_fallbacks(llm, provider: str, model: str):
    """The picked backend, wrapped with the operator's fallback chain if any."""
    backends = {f"{provider}:{model or 'default'}": llm}
    for spec in LLM_POOL_CFG.fallbacks:
        name = spec.get("provider")
        try:
            _check_fallback(spec)       # the environment may have changed since it was saved
            label = f"{name}:{spec.get('model') or 'default'}"
            if label not in backends:
                backends[label] = build_llm(name, spec.get("model", ""),
                                            allow_remote=_allow_remote_llm(),
                                            base_url=spec.get("base_url") or None)
        except (LLMError, BadRequest) as e:
            LIVE.emit("warning", text=f"LLM fallback '{name}' unavailable: {e}")
    if len(backends) == 1:
        return llm
    remote = [label for label, b in list(backends.items())[1:] if b.is_remote]
    if remote:
        LIVE.emit("warning", text=(f"REMOTE LLM fallback(s) configured: {', '.join(remote)}. If the "
                                   f"chosen backend fails, the target's banners and your findings are "
                                   f"sent there. Enabled by the operator opt-in."))
    return LLMPool(list(backends.items()), db_path=ROOT / "evidence" / "llm_calls.db")


def _launch_run(params: dict) -> bool:
    """Shared by POST /start and the scheduler: refuse a second concurrent
    run, reset per-assessment live state, and start the agent thread."""
    global _running
    with _run_lock:
        if _running:
            return False
        _running = True
    (ROOT / "STOP").unlink(missing_ok=True)   # stale kill switch from a prior halt
    LIVE.history.clear()
    LIVE.run_log.clear()
    LIVE.report = ""
    LIVE.paused = False
    LIVE._obj_cmds.clear()
    LIVE.reset_run()              # fresh per-assessment state
    INTERVENTION.clear()          # never deliver a message meant for an earlier run
    LIVE.set_status("starting")
    threading.Thread(target=_run_agent, kwargs=params, daemon=True).start()
    return True


def _start_next_queued() -> None:
    while (request := RUN_QUEUE.pop()) is not None:
        try:
            params = _run_params(request)      # scope may have changed while it waited
        except BadRequest as e:
            log.warning("dropped a queued assessment: %s", e)
            continue
        if not _launch_run(params):            # something else started first
            RUN_QUEUE.add(request)
        return


def _run_agent(target: str, objective: str, iterations: int, model: str,
               mode: str = "orchestrate", provider: str = "ollama", base_url: str | None = None,
               validate_findings: bool = False, review: bool = True,
               review_timeout: int = 900, followup: bool = False,
               source: str = "", triggered: bool = False):
    global _running, _current_llm, _last_run
    _status = "done"
    _started = time.monotonic()
    prior_report = LIVE.report if followup else ""
    meter = None
    try:
        scope = Scope.load(_scope_path())
        remote = is_remote(provider)
        try:
            llm = build_llm(provider, model, allow_remote=_allow_remote_llm(), base_url=base_url)
        except LLMError as e:
            _status = "error"
            LIVE.emit("error", text=str(e))
            return
        try:
            installed = llm.ping()
        except Exception:
            _status = "error"
            LIVE.emit("error", text=f"LLM backend '{provider}' is not reachable ({llm.host}).")
            return
        if remote:
            LIVE.emit("warning", text=(f"REMOTE LLM '{provider}' ({llm.host}) is active: the target's "
                                       f"banners and your findings leave this machine. Enabled by the "
                                       f"operator opt-in."))
        elif installed and model and not any(model.split(":")[0] in m for m in installed):
            LIVE.emit("warning", text=f"model {model} not found in Ollama; have: {', '.join(installed)[:120]}")
        llm = _with_fallbacks(llm, provider, model)
        llm = RecordingLLM(llm, LLM_RECORDER, provider, model, run_id=lambda: LIVE.run_id)
        goal = objective.strip() or f"Enumerate and assess {target}"
        if target and target not in goal:
            goal = f"{goal} Target: {target}"
        # surface exactly what this run is doing so the UI can show it
        _current_llm = llm          # expose for the ask-the-agent side channel
        _last_run = {"target": target, "provider": provider, "model": model,
                     "base_url": base_url, "mode": mode}
        # follow-ups continue the same assessment record; fresh runs open a new one
        if not (followup and LIVE.run_id):
            LIVE.run_id = RUNS.start(target, provider, model, mode)
        if source and source != LIVE.run_id:
            SOURCES.add(LIVE.run_id, source)

        def _queue_followup(text: str) -> None:
            if triggered:            # a triggered run never starts another
                return
            queued = RUN_QUEUE.add({
                "target": target, "objective": text, "provider": provider, "model": model,
                "base_url": base_url or "", "mode": mode, "iterations": iterations,
                "review": False, "source": LIVE.run_id, "triggered": True})
            LIVE.emit("warning", text=("Trigger queued a follow-up assessment." if queued
                                       else "Trigger could not queue a follow-up: queue full."))

        hooks = RunHooks(lambda: LIVE.run_id, constraints=CONSTRAINTS, judge=INTERCEPT_JUDGE,
                         guard=GUARD_LOG, intervention=INTERVENTION, triggers=TRIGGERS,
                         sources=SOURCES, graph=GRAPH, on_followup=_queue_followup)
        LIVE.emit("run", target=target, provider=provider,
                  model=(model or "(provider default)"), mode=mode,
                  remote=remote, scope_file=_scope_path().name, run_id=LIVE.run_id,
                  followup=followup)
        # live dual-graph: fold assets/facts/findings into the graph as events
        # happen, not only at finalize. The sink never raises into emit().
        try:
            _graph_writer = GRAPH.writer(LIVE.run_id, target, goal, "default")

            def _on_event(ev, _w=_graph_writer):
                # Folds the event into the graph, then tells the dashboard a
                # finding appeared so Findings/Approvals can react to the SSE
                # stream instead of polling. finding_added itself re-enters
                # this function once (harmless: apply_event ignores its kind).
                added = _w.handle(ev)
                if added:
                    METRICS.inc("sara_findings_total", added)
                    LIVE.emit("finding_added", count=added)
                    hooks.findings_changed()
            LIVE.on_event = _on_event
        except Exception:  # noqa: BLE001
            LIVE.on_event = None
        llm = meter = MeteredLLM(llm)
        INTERCEPT_JUDGE.set_llm(lambda prompt, _llm=llm: _llm.chat(
            [{"role": "user", "content": prompt}], tools=None).get("content") or "")
        ev = EvidenceLog(ROOT / "evidence")
        LIVE.report = prior_report
        for spec in MCP_CLIENT.list_servers():      # tool lists are not saved
            if spec["agent_access"] and not spec["tools"]:
                MCP_CLIENT.discover_all()
                break
        agent = build_agent(
            "orchestrate" if mode == "orchestrate" else "iterate",
            llm, scope, ev, workspace_root=ROOT, target=target,
            max_steps=6 if mode == "orchestrate" else 14,
            reflect_every=4 if mode == "orchestrate" else 5, iterations=max(1, iterations),
            kb=KB, live=LIVE, playbook=PLAYBOOK, custom_tools=CUSTOM, policy=POLICY,
            tool_cache=TOOL_CACHE, learnings_path=ROOT / "memory" / "learnings.json",
            skills=SKILLS, graph_store=GRAPH,
            work_control=WORK_CONTROL, settlement_mgr=SETTLEMENT,
            heartbeat=HEARTBEAT, deferred_tools=DEFERRED_TOOLS,
            tradecraft=TRADECRAFT, traffic_capture=TRAFFIC,
            lineage_store=LINEAGE, cross_task=CROSS_TASK,
            prompt_overrides=PROMPT_OVERRIDES, mcp=MCP_CLIENT, hooks=hooks)
        report = agent.run(goal)
        if not (LIVE.is_stopped() or (ROOT / "STOP").exists()):
            hooks.goal_met()
        if followup:
            report = (prior_report.rstrip() + "\n\n---\n\n## Follow-up — "
                      + goal + "\n\n" + (report or "").strip())
        LIVE.report = report
        LIVE.emit("report", text=report, consolidated=True)
        # Pre-conclusion review gate: let the operator add final thoughts or send
        # the agent after one more thing before the final report is generated.
        if review and not (ROOT / "STOP").exists():
            for _ in range(20):      # cap follow-up passes so this can't loop forever
                instr = LIVE.await_review(timeout=review_timeout)
                if instr is None or (ROOT / "STOP").exists():
                    break
                LIVE.set_status("running")
                LIVE.emit("objective", index=0, total=0, name="Operator follow-up",
                          focus=instr, status="running")
                more = agent.run(instr)
                report = (report.rstrip() + "\n\n---\n\n## Follow-up — "
                          + instr + "\n\n" + (more or "").strip())
                LIVE.report = report
                LIVE.emit("report", text=report, consolidated=True)
            LIVE.set_status("concluding")
        # CVE / exploit enrichment over what was actually observed
        obs = [{"tool": e.get("tool"), "target": e.get("target", ""),
                "summary": e.get("summary", ""), "detail": e.get("detail", "")}
               for e in list(LIVE.run_log)
               if e.get("kind") == "observation" and e.get("ok")]
        cands = []
        # On a halt, skip the network-heavy enrichment so the run ends promptly.
        if LIVE.is_stopped() or (ROOT / "STOP").exists():
            raise _Halted()
        # Follow-ups are targeted add-ons; skip re-enrichment to keep them fast
        # and avoid duplicating the CVE / plan-of-action sections.
        if followup:
            raise _Halted()
        exposures = report_section(obs)
        if exposures:
            report = report.rstrip() + "\n\n---\n\n" + exposures
            LIVE.report = report
            LIVE.emit("report", text=report, consolidated=True)
        try:
            from sara.cve_agent import enrich
            LIVE.set_status("enriching")
            md, cands = enrich(obs, ROOT / "config" / ".cache", live=LIVE)
            report = report.rstrip() + "\n\n---\n\n" + md
            LIVE.report = report
            LIVE.emit("report", text=report, consolidated=True)
        except Exception as ce:  # noqa: BLE001
            LIVE.emit("warning", text=f"CVE enrichment skipped: {ce}")
        # Advisory Plan of Action: exposure -> access impact -> remediation.
        try:
            from sara.planofaction import build as build_poa
            poa_md, items = build_poa(obs, cands)
            report = report.rstrip() + "\n\n---\n\n" + poa_md
            LIVE.report = report
            LIVE.emit("plan_of_action", count=len(items),
                      items=[{"title": i["title"], "severity": i["severity"]} for i in items])
            LIVE.emit("report", text=report, consolidated=True)
            try:
                reports_dir = ROOT / "reports"
                reports_dir.mkdir(exist_ok=True)
                safe = (scope.normalize(target) or "target").replace("/", "_").replace(":", "_")
                (reports_dir / f"plan_of_action_{safe}.md").write_text(report)
                LIVE.emit("saved", text=f"reports/plan_of_action_{safe}.md")
            except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        except Exception as pe:  # noqa: BLE001
            LIVE.emit("warning", text=f"Plan of Action skipped: {pe}")
        # Optional operator-approved, read-only validation. This never executes
        # exploits, payloads or credential attacks.
        if validate_findings:
            try:
                from sara.validation import validate
                ev.record("finding_validation_started", {"target": target})
                validation_md, checks = validate(target, obs)
                ev.record("finding_validation_complete", {"target": target, "checks": checks})
                report = report.rstrip() + "\n\n---\n\n" + validation_md
                LIVE.report = report
                LIVE.emit("finding_validation", count=len(checks),
                          text="Operator-approved read-only finding validation completed")
                LIVE.emit("report", text=report, consolidated=True)
            except Exception as ve:  # noqa: BLE001
                ev.record("finding_validation_error", {"target": target, "error": str(ve)})
                LIVE.emit("warning", text=f"Finding validation skipped: {ve}")
        # The operator's final thoughts, gathered at the review gate, close the report.
        if LIVE.operator_notes:
            notes_md = ("## Operator Notes & Final Thoughts\n\n"
                        + "\n\n".join(f"- {n}" for n in LIVE.operator_notes))
            report = report.rstrip() + "\n\n---\n\n" + notes_md
            LIVE.report = report
            LIVE.emit("report", text=report, consolidated=True)
    except _Halted:
        _status = "halted"
        LIVE.emit("warning", text="Run halted by operator — enrichment skipped.")
    except Exception as e:  # noqa: BLE001
        _status = "error"
        log.exception("run failed")
        LIVE.emit("error", text=f"run failed: {e}")
    finally:
        _current_llm = None         # close the ask-the-agent side channel
        INTERCEPT_JUDGE.set_llm(None)
        if (ROOT / "STOP").exists():
            _status = "halted"
        METRICS.observe("sara_run_seconds", time.monotonic() - _started, mode=mode, status=_status)
        log.info("assessment %s after %.0fs", _status, time.monotonic() - _started,
                 extra={"mode": mode, "outcome": _status})
        if meter is not None:
            LIVE.emit("usage", **meter.summary(list(LIVE.run_log), available_tools=availability()))
        LIVE.on_event = None        # detach the live graph writer
        # attach the complete, structured evidence appendix, then archive the
        # assessment as its own record before clearing live state
        try:
            _append_evidence_to_report()
            LIVE.emit("report", text=LIVE.report, consolidated=True)
        except Exception:  # noqa: BLE001  # nosec B110 -- best-effort: a failure here means no data, not a fault
            pass
        try:
            RUNS.finalize(LIVE.run_id, LIVE.report, list(LIVE.run_log),
                          status=_status, notes=list(LIVE.operator_notes))
            if LIVE.run_id:
                LIVE.emit("run_saved", run_id=LIVE.run_id, status=_status)
        except Exception:  # noqa: BLE001
            log.exception("could not archive the assessment")
        try:
            # derive the dual-graph (assets + exploration) from this run
            res = GRAPH.build_from_events(LIVE.run_id, target,
                                          objective or target,
                                          list(LIVE.run_log), company="default")
            if res.get("ok"):
                LIVE.emit("graph_built", run_id=LIVE.run_id)
        except Exception:  # noqa: BLE001
            log.exception("could not build the assessment graph")
        if NOTIFY.webhook_url:
            try:
                sev = Counter(f["severity"] for f in GRAPH.findings(LIVE.run_id))
                headline = ", ".join(f"{sev[s]} {s}" for s in
                                     ("critical", "high", "medium", "low", "info") if sev.get(s))
                text = (f"SARA by SQRTech: assessment of {target} {_status} "
                        f"({headline or 'no structured findings'}).")
                if not notify_send(NOTIFY.webhook_url, text):
                    log.warning("notification webhook did not accept the summary")
            except Exception:  # noqa: BLE001
                log.exception("could not send the completion notification")
        with _run_lock:
            _running = False          # clear BEFORE the terminal status event
        LIVE.set_status(_status)
        if _status != "halted":
            _start_next_queued()


_APPENDIX_MARKER = "## Appendix — All Collected Evidence"


def _evidence_appendix() -> str:
    """A complete, structured record of everything observed: each tool's findings
    plus the raw command output, verbatim. This makes the report self-contained."""
    hist = list(LIVE.run_log)
    obs = [e for e in hist if e.get("kind") == "observation"]
    logs = [e for e in hist if e.get("kind") == "tool_log"]
    if not obs and not logs:
        return ""
    from collections import OrderedDict
    tools: "OrderedDict[str, dict]" = OrderedDict()
    for e in obs:
        tools.setdefault(e.get("tool", "?"), {"obs": [], "cmds": []})["obs"].append(e)
    for e in logs:
        slot = tools.setdefault(e.get("tool", "?"), {"obs": [], "cmds": []})
        slot["cmds"].extend(e.get("entries") or [])
    L = [_APPENDIX_MARKER, "",
         f"_Complete record of what each tool observed in this assessment "
         f"({len(obs)} observation(s) across {len(tools)} tool(s)). Detection / "
         f"enumeration only; raw tool output is included verbatim._", ""]
    for tool, d in tools.items():
        L.append(f"### {tool}")
        for e in d["obs"]:
            ok = "✓" if e.get("ok") else "✗"
            tgt = e.get("target", "")
            L.append(f"**{ok} {tgt or tool}** — {e.get('summary', '(no summary)')}")
            det = (e.get("detail") or "").strip()
            if det:
                L += ["", "```", det[:4500], "```"]
            L.append("")
        for c in d["cmds"]:
            out = (c.get("out") or "").strip()
            L.append(f"_command:_ `{c.get('cmd', '')}`  _(rc={c.get('rc')}, {c.get('ms')}ms)_")
            if out:
                L += ["", "```", out[:3000], "```"]
            L.append("")
    return "\n".join(L)


def _append_evidence_to_report() -> None:
    """Attach (or refresh) the evidence appendix at the end of the live report."""
    rep = LIVE.report or ""
    idx = rep.find(_APPENDIX_MARKER)
    if idx != -1:                       # drop a prior appendix so we don't duplicate
        rep = rep[:idx].rstrip()
        if rep.endswith("---"):
            rep = rep[:-3].rstrip()
    app = _evidence_appendix()
    if app:
        rep = rep.rstrip() + "\n\n---\n\n" + app
        LIVE.report = rep


def _digest_live(limit: int = 18) -> str:
    """A compact, factual snapshot of the current engagement for the Q&A channel."""
    hist = list(LIVE.history)
    target = objective = ""
    obs, thoughts = [], []
    for e in hist:
        k = e.get("kind")
        if k == "run":
            target = e.get("target", "")
        elif k == "objective" and e.get("status") == "running":
            objective = f"{e.get('name','')}: {e.get('focus','')}"
        elif k == "observation" and e.get("ok"):
            obs.append(f"- {e.get('tool')}: {(e.get('summary') or '')[:150]}")
        elif k == "thought":
            thoughts.append((e.get("text") or "")[:180])
    parts = [f"Target: {target or '(unknown)'}",
             f"Status: {LIVE.status}; current focus: {objective or '(none)'}"]
    if thoughts:
        parts.append("Recent reasoning:\n" + "\n".join("- " + t for t in thoughts[-3:]))
    parts.append("Findings so far:\n" + ("\n".join(obs[-limit:]) or "- none observed yet"))
    if LIVE.report:
        parts.append("Report draft (excerpt):\n" + LIVE.report[:1500])
    return "\n\n".join(parts)


def _answer_live_question(q: str) -> None:
    """Answer an operator's question about the run WITHOUT touching the agent loop.

    Uses the live run's LLM (or the last run's provider) over a digest of what has
    been observed. Read-only, detection-only; never proposes exploitation.
    """
    LIVE.emit("operator_ask", text=q)
    llm = _current_llm
    if llm is None and _last_run:
        try:
            llm = build_llm(_last_run.get("provider", "ollama"), _last_run.get("model", ""),
                            allow_remote=_allow_remote_llm(), base_url=_last_run.get("base_url"))
        except Exception:  # noqa: BLE001
            llm = None
    if llm is None:
        LIVE.emit("agent_reply", text="No assessment context yet — start a run first.")
        return
    try:
        msg = llm.chat([
            {"role": "system", "content": (
                "You are the reconnaissance agent running this authorized, detection-only "
                "assessment. The operator is asking about the engagement in progress. Answer "
                "concisely and factually using ONLY the evidence below. If something is not yet "
                "known, say so plainly. Never invent findings and never propose, describe or "
                "plan exploitation — this is enumeration and reporting only.")},
            {"role": "user", "content": f"Operator question: {q}\n\nCURRENT ENGAGEMENT STATE:\n{_digest_live()}"},
        ], tools=None)
        ans = (msg.get("content") or "").strip() or "(no answer produced)"
    except Exception as e:  # noqa: BLE001
        ans = f"(could not answer: {e})"
    LIVE.emit("agent_reply", text=ans)


def _graph() -> dict:
    """Build a network/decision map from the observations, with CVE flags.

    CVE lookups (the 'cve' events) are matched back to the observation node
    whose banner they came from, so a node that produced a vulnerable
    product+version carries its CVE/KEV counts.
    """
    nodes, edges, seen, by_id = [], [], set(), {}
    summaries: dict[str, str] = {}

    def node(nid, label, kind):
        if nid not in seen:
            seen.add(nid)
            n = {"id": nid, "label": label, "kind": kind, "cve": 0, "kev": 0,
                 "exploit": 0, "findings": [], "cves": []}
            nodes.append(n)
            by_id[nid] = n
        return by_id[nid]

    target = None
    for ev in list(LIVE.run_log):
        if ev["kind"] == "orchestration" and ev.get("target"):
            target = ev.get("target")
        elif ev["kind"] == "plan" and target is None:
            target = ev.get("goal", "target")
    node("target", (target or "target")[:60], "target")
    for ev in list(LIVE.run_log):
        if ev["kind"] != "observation" or not ev.get("ok"):
            continue
        nid = f"{ev['tool']}:{ev.get('target','')}"
        s = ev.get("summary", "")
        n = node(nid, f"{ev['tool']}\n{s[:60]}", ev["tool"])
        # collect EVERY finding this tool produced, not just the first
        n["findings"].append({"summary": s, "detail": (ev.get("detail") or "")[:2000],
                              "ts": ev.get("ts", "")})
        summaries[nid] = (summaries.get(nid, "") + " " + s).strip()
        if not any(e["from"] == "target" and e["to"] == nid for e in edges):
            edges.append({"from": "target", "to": nid})

    for ev in list(LIVE.run_log):
        if ev["kind"] != "cve" or not ev.get("count"):
            continue
        toks = [t for t in ev["query"].lower().split() if t]
        for nid, summ in summaries.items():
            hay = summ.lower().replace("/", " ")
            if toks and all(t in hay for t in toks):
                n = by_id[nid]
                n["cve"] += ev.get("count", 0)
                n["kev"] += ev.get("kev", 0)
                n["exploit"] += ev.get("exploit", 0)
                for cid in (ev.get("top") or []):
                    if cid not in n["cves"]:
                        n["cves"].append(cid)
    return {"nodes": nodes, "edges": edges}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # browsers drop connections all the time; keep real faults visible
        log.debug("connection error from %s", client_address, exc_info=True)


def tool_names() -> set[str]:
    return set(REGISTRY) - {"recall", "ask", "save_tool"} | CUSTOM.names()


AUTH_FAILURES = RateLimiter(20)
WRITES = RateLimiter(240)


def _ui_asset(path: str) -> tuple[bytes, str] | None:
    """A script or stylesheet of the dashboard, or None. Never a file outside ui/."""
    root = UI.parent.resolve()
    file = (root / path.removeprefix("/ui/")).resolve()
    ctype = UI_TYPES.get(file.suffix)
    if ctype is None or not file.is_relative_to(root) or not file.is_file():
        return None
    return file.read_bytes(), ctype


def _route_label(path: str) -> str:
    """Collapse ids so a metric label never grows with the number of runs."""
    if path.startswith("/ui/"):
        return "/ui/:file"
    if path.startswith("/graph/exploration/"):
        return "/graph/exploration/:id"
    if path.startswith("/runs/"):
        tail = path.rsplit("/", 1)[1]
        return "/runs/:id" + (f"/{tail}" if tail in ("findings", "events") else "")
    return path


def _gauges() -> dict[str, float]:
    return {"sara_run_active": int(_running),
            "sara_uptime_seconds": round(time.time() - METRICS.started),
            "sara_event_subscribers": len(LIVE._subs),
            "sara_enrich_enabled": int(ENRICHER.enabled),
            "sara_stop_engaged": int(kill_switch_engaged(ROOT))}


def _readiness() -> dict[str, str]:
    """What must work before a run can start: '' means fine."""
    checks = {}
    try:
        Scope.load(_scope_path())
        checks["scope"] = ""
    except (ScopeError, OSError, ValueError, SystemExit) as e:
        checks["scope"] = str(e)
    try:
        RUNS.list()
        checks["database"] = ""
    except Exception as e:  # noqa: BLE001
        checks["database"] = str(e)
    checks["storage"] = "" if os.access(ROOT, os.W_OK) else f"{ROOT} is not writable"
    return checks


def _hostname(netloc: str) -> str:
    try:
        return (urlparse("//" + netloc).hostname or "").lower()
    except ValueError:
        return ""


def _get_esc():
    """Lazy-init the escalation engine from the shared graph store."""
    from sara.escalation import EscalationEngine
    if not hasattr(GRAPH, '_esc_engine'):
        GRAPH._esc_engine = EscalationEngine(GRAPH._db, GRAPH._lock)
    return GRAPH._esc_engine


def _esc_provenance(q: dict) -> dict:
    esc = _get_esc()
    aid = q.get("run", [LIVE.run_id])[0] or LIVE.run_id
    phase = q.get("phase", [None])[0]
    return {"provenance": esc.provenance(aid, phase)}


def _esc_tool_coverage(q: dict) -> dict:
    esc = _get_esc()
    aid = q.get("run", [LIVE.run_id])[0] or LIVE.run_id
    return {"coverage": esc.tool_coverage(aid),
            "gaps": esc.coverage_gaps(aid)}


def _esc_goals(q: dict) -> dict:
    esc = _get_esc()
    aid = q.get("run", [LIVE.run_id])[0] or LIVE.run_id
    return {"goals": esc.goals(aid)}


def _esc_chains(q: dict) -> dict:
    esc = _get_esc()
    aid = q.get("run", [LIVE.run_id])[0] or LIVE.run_id
    return {"chains": esc.pending_chains(aid)}


def _esc_hints(q: dict) -> dict:
    esc = _get_esc()
    aid = q.get("run", [""])[0]
    return {"hints": esc.hints(aid)}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "sara"
    sys_version = ""
    timeout = 60                      # drop stalled clients
    _status = 0
    _request_id = ""

    def send_response(self, code, message=None):
        self._status = int(code)
        super().send_response(code, message)

    def log_message(self, fmt, *a):
        log.debug(fmt, *a)

    def end_headers(self):
        if self._request_id:
            self.send_header("X-Request-ID", self._request_id)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        # 'unsafe-eval' is required by in-browser Babel; connect/img stay
        # same-origin so injected content cannot send findings anywhere.
        self.send_header("Content-Security-Policy", (
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' "
            "https://unpkg.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"))
        super().end_headers()

    def _send(self, code, body: bytes, ctype="application/json", headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, default=str).encode())

    # -- access control ------------------------------------------------

    def _token_ok(self) -> bool:
        token = os.environ.get("SARA_TOKEN", "")
        if not token:
            return True
        offered = [self.headers.get("Authorization", "").removeprefix("Bearer ")]
        try:
            morsel = SimpleCookie(self.headers.get("Cookie", "")).get("sara_token")
        except CookieError:
            morsel = None
        if morsel:
            offered.append(morsel.value)
        return any(hmac.compare_digest(o.encode(), token.encode()) for o in offered)

    def _guard(self, writing: bool) -> None:
        """Reject DNS rebinding, cross-site requests and missing credentials."""
        host = self.headers.get("Host", "")
        name = _hostname(host)
        if name not in ALLOWED_HOSTS:
            raise BadRequest(f"host {name!r} is not allowed (see SARA_ALLOWED_HOSTS)", 403)
        if writing:
            origin = self.headers.get("Origin")
            if origin is not None and urlparse(origin).netloc.lower() != host.lower():
                raise BadRequest("cross-origin request refused", 403)
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                raise BadRequest("Content-Type must be application/json", 415)

    def _login(self, q: dict) -> bool:
        """`/?token=…` swaps the token for an HttpOnly cookie."""
        token = os.environ.get("SARA_TOKEN", "")
        offered = q.get("token", [""])[0]
        if not token or not offered or not hmac.compare_digest(offered.encode(), token.encode()):
            return False
        self._send(303, b"", headers=(
            ("Location", "/"),
            ("Set-Cookie", f"sara_token={token}; HttpOnly; SameSite=Strict; Path=/")))
        return True

    def _observe(self, started: float, routed: bool) -> None:
        seconds = time.monotonic() - started
        if self._status == 404 or (not routed and self._status >= 400):
            METRICS.inc("sara_http_rejected_total", status=self._status)
            route = "-"          # caller-controlled text: kept out of labels
        else:
            route = _route_label(urlparse(self.path).path)
            METRICS.inc("sara_http_requests_total", method=self.command,
                        route=route, status=self._status)
            if route != "/events":           # a stream stays open for hours
                METRICS.observe("sara_http_request_seconds", seconds, route=route)
        quiet = self.command == "GET" and self._status < 400
        log.log(logging.DEBUG if quiet else logging.INFO, "%s %s -> %d", self.command, route,
                self._status, extra={"method": self.command, "route": route,
                                     "status": self._status, "ms": round(seconds * 1000),
                                     "client": self.client_address[0],
                                     "request_id": self._request_id})

    def _dispatch(self, route, writing: bool) -> None:
        started, routed = time.monotonic(), False
        self._status, self._request_id = 0, uuid.uuid4().hex[:12]
        client = self.client_address[0]
        try:
            self._guard(writing)
            url = urlparse(self.path)
            if url.path == "/healthz" and not writing:
                return self._json({"ok": True})
            if not writing and url.path == "/" and self._login(parse_qs(url.query)):
                return
            if not self._token_ok():
                if not AUTH_FAILURES.allow(client):
                    raise BadRequest("too many failed logins; wait a minute", 429)
                raise BadRequest("authentication required", 401)
            if writing and not WRITES.allow(client):
                raise BadRequest("too many requests; slow down", 429)
            routed = True
            route()
        except BadRequest as e:
            self.close_connection = True      # the request body may be unread
            self._json({"ok": False, "error": str(e)}, e.code)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # noqa: BLE001 — never drop a connection without a reply
            log.exception("error handling %s", self.path.split("?")[0])
            self.close_connection = True
            self._json({"ok": False, "error": "internal error"}, 500)
        finally:
            self._observe(started, routed)

    def do_GET(self):
        self._dispatch(self._get, writing=False)

    def do_POST(self):
        self._dispatch(self._post, writing=True)

    def _get(self):
        path = urlparse(self.path).path
        q = parse_qs(urlparse(self.path).query)
        if path == "/":
            if UI.exists():
                self._send(200, UI.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, b"ui/index.html missing")
        elif path.startswith("/ui/"):
            asset = _ui_asset(path)
            if asset is None:
                self._json({"ok": False, "error": "not found"}, 404)
            else:
                self._send(200, *asset)
        elif path == "/events":
            self._sse()
        elif path == "/status":
            self._json({
                "status": LIVE.status, "sandbox": LIVE.sandbox_enabled,
                "pending_question": LIVE.pending_question, "report": LIVE.report,
                "running": _running, "paused": LIVE.paused,
                "allow_remote_llm": _allow_remote_llm(),
                "run_id": LIVE.run_id, "awaiting_conclusion": LIVE.awaiting_conclusion,
                "operator_notes": LIVE.operator_notes,
                "approvals": list(LIVE.approvals.values()),
            })
        elif path == "/scope":
            d = _read_scope()
            d["file"] = _scope_path().name
            self._json(d)
        elif path == "/runs":
            self._json({"runs": RUNS.list(), "current": LIVE.run_id})
        elif path == "/db/stats":
            self._json(RUNS.stats())
        elif path == "/graph/assets":
            self._json({"assets": GRAPH.assets(q.get("company", [None])[0], q.get("tag", [None])[0]),
                       "tags": GRAPH.all_tags(q.get("company", [None])[0])})
        elif path == "/graph/companies":
            self._json({"companies": GRAPH.companies()})
        elif path == "/graph/coverage":
            self._json(GRAPH.coverage(q.get("company", ["default"])[0]))
        elif path == "/escalation/provenance":
            self._json(_esc_provenance(q))
        elif path == "/escalation/coverage":
            self._json(_esc_tool_coverage(q))
        elif path == "/escalation/goals":
            self._json(_esc_goals(q))
        elif path == "/escalation/chains":
            self._json(_esc_chains(q))
        elif path == "/escalation/hints":
            self._json(_esc_hints(q))
        elif path == "/policy":
            self._json({**POLICY.as_dict(), "available": sorted(tool_names())})
        elif path == "/schedule":
            self._json({"jobs": SCHEDULER.list()})
        elif path == "/notify":
            self._json(NOTIFY.as_dict())
        elif path == "/readyz":
            checks = _readiness()
            ok = not any(checks.values())
            self._json({"ok": ok, "checks": checks}, 200 if ok else 503)
        elif path == "/metrics":
            self._send(200, METRICS.render(_gauges()).encode(),
                       "text/plain; version=0.0.4; charset=utf-8")
        elif path == "/metrics.json":
            self._json({"version": __version__, "gauges": _gauges(),
                        "checks": _readiness(), **METRICS.snapshot()})
        elif path == "/enrich":
            self._json(ENRICHER.status())
        elif path == "/llm/pool":
            pool = _current_llm if isinstance(_current_llm, LLMPool) else None
            self._json({"fallbacks": LLM_POOL_CFG.fallbacks,
                       "health": pool.health() if pool else [],
                       "recent_calls": pool.recent_calls(20) if pool else []})
        elif path == "/graph/findings/diff":
            target = Scope.load(_scope_path()).normalize(q.get("target", [""])[0])
            runs = RUNS.by_target(target, limit=2)
            if len(runs) < 2:
                self._json({"ok": False, "error": "need two completed assessments of this "
                                                   "exact target to diff; found " + str(len(runs))})
            else:
                newer, older = runs[0]["id"], runs[1]["id"]
                self._json({"ok": True, "newer": newer, "older": older,
                           **GRAPH.diff(older, newer)})
        elif path == "/graph/findings/export":
            try:
                data, ctype, name = export_findings(
                    GRAPH.findings(q.get("run", [None])[0]), q.get("format", ["csv"])[0])
            except ValueError as e:
                raise BadRequest(str(e))
            self._send(200, data, ctype,
                       headers=(("Content-Disposition", f"attachment; filename={name}"),))
        elif path == "/graph/findings":
            self._json({"findings": GRAPH.findings(q.get("run", [None])[0]),
                        "by_severity": GRAPH.findings_by_severity(q.get("run", [None])[0])})
        elif path == "/graph/findings/summary":
            rid = q.get("run", [None])[0]
            meta = RUNS.get(rid) if rid else None
            target = meta["meta"]["target"] if meta else (rid or "(unknown target)")
            status = meta["meta"]["status"] if meta else LIVE.status
            self._json({"text": exec_summary(GRAPH.findings(rid), target, status)})
        elif path.startswith("/graph/exploration/"):
            self._json(GRAPH.exploration(path[len("/graph/exploration/"):]))
        elif path.startswith("/runs/") and path.endswith("/findings"):
            rid = path[len("/runs/"):-len("/findings")]
            if RUNS.get(rid) is None:
                self._send(404, b"run not found")
            else:
                self._json({"id": rid, "findings": RUNS.findings(rid)})
        elif path.startswith("/runs/") and path.endswith("/events"):
            rid = path[len("/runs/"):-len("/events")]
            if RUNS.get(rid) is None:
                self._send(404, b"run not found")
            else:
                self._json({"id": rid, "events": RUNS.events(rid)})
        elif path.startswith("/runs/"):
            rec = RUNS.get(path[len("/runs/"):])
            if rec is None:
                self._send(404, b"run not found")
            else:
                self._json(rec)
        elif path == "/graph":
            self._json(_graph())
        elif path == "/kb/search":
            self._json({"results": KB.search(q.get("q", [""])[0])})
        elif path == "/kb/all":
            self._json({"entries": KB.entries[-200:]})
        elif path == "/capabilities":
            self._json({"tools": tool_catalog(), "techniques": PLAYBOOK.techniques,
                        "scripts": CUSTOM.catalog()})
        elif path == "/customtools/export":
            self._json(CUSTOM.export())
        elif path == "/playbook/export":
            body = json.dumps(PLAYBOOK.export(), indent=2, default=str).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", "attachment; filename=playbook.json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        # -- new capabilities (operator-only GET) --
        elif path == "/templates":
            self._json({"templates": TEMPLATES.list()})
        elif path.startswith("/templates/"):
            tid = path[len("/templates/"):]
            t = TEMPLATES.get(tid)
            self._json(t if t else {"ok": False, "error": "not found"}, 200 if t else 404)
        elif path == "/triggers":
            self._json({"triggers": TRIGGERS.list()})
        elif path == "/intercept/judge":
            self._json(INTERCEPT_JUDGE.status())
        elif path == "/intercept/judge/log":
            self._json({"log": INTERCEPT_JUDGE.log()})
        elif path == "/constraints":
            self._json({"constraints": CONSTRAINTS.list()})
        elif path == "/categories":
            self._json({"categories": CATEGORIES.list()})
        elif path == "/llm/records":
            aid = q.get("run", [""])[0]
            self._json({"records": LLM_RECORDER.list(aid, int(q.get("limit", ["50"])[0]))})
        elif path == "/llm/records/stats":
            self._json(LLM_RECORDER.stats())
        elif path == "/guard/audit":
            aid = q.get("run", [""])[0]
            action = q.get("action", [""])[0]
            self._json({"entries": GUARD_LOG.list(aid, action)})
        elif path == "/guard/audit/stats":
            self._json(GUARD_LOG.stats())
        elif path == "/guard/audit/blocked":
            self._json({"blocked": GUARD_LOG.blocked()})
        elif path == "/archives":
            self._json({"archives": ARCHIVES.list()})
        elif path == "/intervention":
            self._json({"pending": INTERVENTION.peek(),
                        "history": INTERVENTION.history()})
        elif path == "/sources":
            self._json({"relations": SOURCES.list_all()})
        elif path.startswith("/sources/parents/"):
            cid = path[len("/sources/parents/"):]
            self._json({"parents": SOURCES.parents(cid)})
        elif path.startswith("/sources/children/"):
            pid = path[len("/sources/children/"):]
            self._json({"children": SOURCES.children(pid)})
        elif path.startswith("/finding-notes/"):
            try:
                fid = int(path[len("/finding-notes/"):])
            except ValueError:
                raise BadRequest("finding id must be a number")
            self._json({"notes": FINDING_NOTES.for_finding(fid)})
        elif path == "/report":
            fmt = q.get("format", ["markdown"])[0]
            aid = q.get("run", [""])[0]
            target = q.get("target", [""])[0]
            report_text = REPORT_GEN.generate(aid, target, fmt)
            if fmt == "csv":
                self._send(200, report_text.encode(), "text/csv",
                           headers=(("Content-Disposition", "attachment; filename=report.csv"),))
            else:
                self._json({"report": report_text})

        # -- operator features --

        elif path == "/workers":
            self._json({"workers": WORK_CONTROL.list_workers(), "parallel": WORK_CONTROL.limit or 2})
        elif path.startswith("/workers/"):
            wid = path[len("/workers/"):]
            w = WORK_CONTROL.get_worker(wid)
            self._json(w if w else {"error": "not found"})

        elif path == "/settlement":
            self._json({"budgets": SETTLEMENT.list_budgets()})
        elif path.startswith("/settlement/"):
            aid = path[len("/settlement/"):]
            b = SETTLEMENT.get_budget(aid)
            self._json(b.status() if b else {"error": "not found"})

        elif path == "/heartbeat":
            self._json(HEARTBEAT.status())

        elif path == "/queue":
            self._json(RUN_QUEUE.status())

        elif path == "/crosstask":
            self._json(CROSS_TASK.list_all())
        elif path.startswith("/crosstask/children/"):
            pid = path[len("/crosstask/children/"):]
            self._json({"children": CROSS_TASK.children(pid)})

        elif path.startswith("/crosstask/hints/"):
            self._json({"hints": CROSS_TASK.hints_for(path[len("/crosstask/hints/"):])})
        elif path.startswith("/crosstask/inheritance/"):
            aid = path[len("/crosstask/inheritance/"):]
            self._json({"inheritance": CROSS_TASK.get_inheritance(aid)})

        elif path == "/deferred-tools":
            self._json(DEFERRED_TOOLS.status())
        elif path == "/deferred-tools/loaded":
            self._json({"tools": list(DEFERRED_TOOLS.loaded_schemas().keys())})

        elif path == "/finding-groups":
            self._json({"groups": FINDING_GROUPS.list_groups()})
        elif path.startswith("/finding-groups/apply/"):
            gname = path[len("/finding-groups/apply/"):]
            aid = q.get("run", [""])[0]
            try:
                findings = GRAPH.findings(aid) if aid else []
            except Exception:
                findings = []
            self._json({"findings": FINDING_GROUPS.apply_group(gname, findings)})
        elif path == "/finding-groups/by-class":
            aid = q.get("run", [""])[0]
            try:
                findings = GRAPH.findings(aid) if aid else []
            except Exception:
                findings = []
            self._json(FINDING_GROUPS.by_vuln_class(findings))
        elif path == "/finding-groups/by-severity":
            aid = q.get("run", [""])[0]
            try:
                findings = GRAPH.findings(aid) if aid else []
            except Exception:
                findings = []
            self._json(FINDING_GROUPS.by_severity(findings))

        elif path == "/lineage":
            aid = q.get("run", [""])[0]
            etype = q.get("type", [""])[0] or None
            self._json({"edges": LINEAGE.edges(aid, etype) if aid else []})
        elif path == "/lineage/counts":
            aid = q.get("run", [""])[0]
            self._json(LINEAGE.edge_count(aid) if aid else {})

        elif path in ("/lineage/ancestors", "/lineage/descendants"):
            aid, kind, nid = (q.get(k, [""])[0] for k in ("run", "type", "id"))
            walk = LINEAGE.ancestors if path.endswith("ancestors") else LINEAGE.descendants
            self._json({"nodes": walk(aid, kind, nid) if aid and kind and nid else []})

        elif path == "/prompt-overrides":
            self._json({"overrides": PROMPT_OVERRIDES.list_overrides()})

        elif path == "/tradecraft":
            self._json(TRADECRAFT.stats())
        elif path.startswith("/tradecraft/target/"):
            t = path[len("/tradecraft/target/"):]
            self._json({"memories": TRADECRAFT.recall_target(t)})
        elif path.startswith("/tradecraft/vuln/"):
            vc = path[len("/tradecraft/vuln/"):]
            self._json({"memories": TRADECRAFT.recall_vuln_class(vc)})
        elif path == "/tradecraft/search":
            query = q.get("q", [""])[0]
            self._json({"memories": TRADECRAFT.search(query)})

        elif path == "/traffic":
            aid = q.get("run", [""])[0]
            query = q.get("q", [""])[0]
            host = q.get("host", [""])[0]
            self._json({"exchanges": TRAFFIC.search(query, aid, host)})
        elif path == "/traffic/stats":
            aid = q.get("run", [""])[0]
            self._json(TRAFFIC.stats(aid))
        elif path.startswith("/traffic/"):
            try:
                eid = int(path[len("/traffic/"):])
            except ValueError:
                raise BadRequest("exchange id must be a number")
            self._json(TRAFFIC.get(eid) or {"error": "not found"})

        elif path == "/mcp":
            self._json({"servers": MCP_CLIENT.list_servers()})
        elif path == "/mcp/tools":
            self._json({"tools": MCP_CLIENT.all_tools()})

        else:
            self._send(404, b"not found")

    def _sse(self):
        sub = LIVE.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            for ev in list(LIVE.history):           # replay what already happened
                self.wfile.write(f"data: {json.dumps(ev, default=str)}\n\n".encode())
            self.wfile.flush()
            while True:
                try:
                    ev = sub.get(timeout=15)
                    self.wfile.write(f"data: {json.dumps(ev, default=str)}\n\n".encode())
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")   # heartbeat
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            LIVE.unsubscribe(sub)

    def _body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise BadRequest("bad Content-Length")
        if n < 0 or n > MAX_BODY:
            raise BadRequest("request body too large", 413)
        if not n:
            return {}
        try:
            body = json.loads(self.rfile.read(n))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise BadRequest("body is not valid JSON")
        if not isinstance(body, dict):
            raise BadRequest("body must be a JSON object")
        return body

    def _post(self):
        global _running
        path = urlparse(self.path).path
        body = self._body()
        if path == "/start":
            params = _run_params(body)
            if _launch_run(params):
                return self._json({"ok": True})
            if not body.get("queue"):
                return self._json({"ok": False, "error": "a run is already active"}, 409)
            qid = RUN_QUEUE.add(body)
            if not qid:
                return self._json({"ok": False, "error": "the queue is full"}, 409)
            self._json({"ok": True, "queued": qid})
        elif path == "/schedule":
            # Operator-only, like /start: validated now (fails fast on a bad
            # target) and re-validated against current scope on every fire.
            params = _run_params(body)
            try:
                interval = float(body.get("interval_hours") or 24)
            except (TypeError, ValueError):
                raise BadRequest("'interval_hours' must be a number")
            if not (1 <= interval <= 24 * 90):
                raise BadRequest("'interval_hours' must be between 1 and 2160 (90 days)")
            self._json({"ok": True, "job": SCHEDULER.add(params, interval)})
        elif path == "/schedule/delete":
            self._json({"ok": SCHEDULER.remove(_text(body, "id", limit=40))})
        elif path == "/schedule/toggle":
            self._json({"ok": SCHEDULER.set_enabled(_text(body, "id", limit=40), bool(body.get("enabled")))})
        elif path == "/notify":
            try:
                NOTIFY.set_webhook_url(_text(body, "webhook_url", limit=2000))
            except ValueError as e:
                raise BadRequest(str(e))
            self._json({"ok": True, **NOTIFY.as_dict()})
        elif path == "/graph/import":
            # Operator-only bulk asset ingest (e.g. ScopeSentry export).
            company = (body.get("company") or "default").strip() or "default"
            items = body.get("items")
            if not items and isinstance(body.get("assets"), list):
                items = [{"value": str(v)} for v in body["assets"]]
            self._json(GRAPH.import_assets(company, items or []))
        elif path == "/graph/assets/tags":
            try:
                asset_id = int(body.get("id"))
            except (TypeError, ValueError):
                raise BadRequest("'id' must be a number")
            tags = body.get("tags")
            if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
                raise BadRequest("'tags' must be a list of strings")
            self._json({"ok": GRAPH.set_asset_tags(asset_id, tags)})
        elif path == "/graph/findings/status":
            try:
                ok = GRAPH.set_finding_status(int(body.get("id")), _text(body, "status", limit=40),
                                              _text(body, "note", limit=1000))
            except (TypeError, ValueError) as e:
                raise BadRequest(str(e))
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/policy":
            # Operator-only, like scope: the model has no tool for this.
            if "rules" in body:
                if not isinstance(body["rules"], list) or not all(isinstance(r, str) for r in body["rules"]):
                    raise BadRequest("'rules' must be a list of strings")
                POLICY.set_rules(body["rules"])
            else:
                tool = _text(body, "tool", limit=60)
                if tool not in tool_names():
                    raise BadRequest(f"unknown tool {tool!r}")
                try:
                    POLICY.set_tool(tool, _text(body, "mode", limit=10))
                except ValueError as e:
                    raise BadRequest(str(e))
            self._json({"ok": True, **POLICY.as_dict()})
        elif path == "/policy/intercept":
            try:
                rule = POLICY.add_intercept(
                    _text(body, "tool_pattern", limit=200) or "*",
                    _text(body, "target_pattern", limit=200) or "*",
                    _text(body, "action", limit=10),
                    reason=_text(body, "reason", limit=300),
                    priority=int(body.get("priority") or 0))
            except (ValueError, TypeError) as e:
                raise BadRequest(str(e))
            self._json({"ok": True, "rule": rule})
        elif path == "/policy/intercept/delete":
            ok = POLICY.remove_intercept(_text(body, "id", limit=40))
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/policy/intercept/toggle":
            ok = POLICY.set_intercept_enabled(_text(body, "id", limit=40), bool(body.get("enabled")))
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/enrich":
            if "enabled" in body:
                ENRICHER.set_enabled(bool(body.get("enabled")))
            if "interval_seconds" in body:
                try:
                    ENRICHER.set_interval(int(body["interval_seconds"]))
                except (TypeError, ValueError):
                    raise BadRequest("'interval_seconds' must be a number")
            self._json({"ok": True, **ENRICHER.status()})
        elif path == "/enrich/tick":
            self._json({"ok": True, **ENRICHER.tick()})
        elif path == "/escalation/hints":
            esc = _get_esc()
            hint = _text(body, "hint", limit=2000)
            if not hint:
                raise BadRequest("'hint' is required")
            hid = esc.add_hint(hint, assessment_id=body.get("run", ""),
                               priority=int(body.get("priority", 0)))
            self._json({"ok": True, "id": hid})
        elif path == "/escalation/hints/delete":
            esc = _get_esc()
            try:
                ok = esc.remove_hint(int(body.get("id")))
            except (TypeError, ValueError):
                raise BadRequest("'id' must be a number")
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/escalation/chains":
            esc = _get_esc()
            aid = _text(body, "run", limit=40) or LIVE.run_id
            chain_id = _text(body, "chain_id", limit=100)
            steps = body.get("steps", [])
            if not chain_id or not steps:
                raise BadRequest("'chain_id' and 'steps' are required")
            esc.add_chain(aid, chain_id, steps)
            self._json({"ok": True})
        elif path == "/llm/pool":
            fallbacks = body.get("fallbacks")
            if not isinstance(fallbacks, list):
                raise BadRequest("'fallbacks' must be a list")
            for f in fallbacks:
                _check_fallback(f)
            LLM_POOL_CFG.set_fallbacks(fallbacks)
            self._json({"ok": True, "fallbacks": LLM_POOL_CFG.fallbacks})
        elif path == "/lab/sqli":
            # Operator-only, model-uncallable: this is the only entry point into
            # sara/lab.py, and lab.py itself refuses anything but loopback.
            result = probe_sql_injection(_text(body, "target", limit=200) or "http://127.0.0.1:8000")
            self._json(result)   # a refusal is a normal, informative result, not a request error
        elif path == "/approve":
            ok = LIVE.decide_approval(_text(body, "id", limit=60), bool(body.get("allow")))
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/graph/scope":
            # Operator-only: declare a company's authorized scope pattern.
            company = (body.get("company") or "default").strip() or "default"
            pattern = (body.get("pattern") or "").strip()
            if not pattern:
                return self._json({"ok": False, "error": "empty pattern"}, 400)
            GRAPH.add_scope(company, pattern)
            self._json({"ok": True, "scope": GRAPH.scope(company)})
        elif path == "/scope":
            # Operator-only allow-list editor. The agent/model has no tool for
            # this, so scope can only ever be widened by the human at the UI.
            d = _read_scope()
            if "resolve_dns" in body:
                d["resolve_dns"] = bool(body.get("resolve_dns"))
            else:
                action = (body.get("action") or "add").strip()
                is_cidr = body.get("kind") == "cidr"
                key = "allow_cidrs" if is_cidr else "allow_hosts"
                raw = (body.get("value") or "").strip()
                val = raw.lower() if is_cidr else _sanitize_host(raw)
                if not val:
                    return self._json({"ok": False, "error": "empty or invalid value"}, 400)
                if is_cidr and "/" not in val:
                    return self._json({"ok": False, "error": "CIDR must look like 10.0.0.0/24"}, 400)
                lst = list(d.get(key, []))
                if action == "remove":
                    lst = [x for x in lst if x != val]
                elif val not in lst:
                    lst.append(val)
                d[key] = lst
            _write_scope(d)
            out = _read_scope()
            out["file"] = _scope_path().name
            self._json({"ok": True, "scope": out})
        elif path == "/steer":
            LIVE.steer(body.get("text", ""))
            self._json({"ok": True})
        elif path == "/answer":
            LIVE.answer(body.get("id", ""), body.get("text", ""))
            self._json({"ok": True})
        elif path == "/conclude":
            # Operator decision at the pre-conclusion review gate.
            action = (body.get("action") or "close").strip()
            note = (body.get("notes") or body.get("note") or "").strip()
            if note:
                LIVE.add_note(note)
            if action == "continue":
                instr = (body.get("instructions") or note
                         or "Take another look for anything missed.").strip()
                LIVE.request_continue(instr)
            elif action == "note":
                pass                       # note already recorded; stay in review
            else:                          # "close"
                LIVE.request_conclude()
            self._json({"ok": True, "awaiting": LIVE.awaiting_conclusion,
                        "notes": LIVE.operator_notes})
        elif path == "/ask_agent":
            # Operator question answered from live state, parallel to the agent loop.
            q = _text(body, "question", "text")
            if not q:
                return self._json({"ok": False, "error": "empty question"}, 400)
            threading.Thread(target=_answer_live_question, args=(q,), daemon=True).start()
            self._json({"ok": True})
        elif path == "/followup":
            # Post-report "do more": run another pass on the same assessment and
            # append it to the existing report. Reuses the last run's target/LLM.
            with _run_lock:
                if _running:
                    return self._json({"ok": False, "error": "a run is already active"}, 409)
                if not _last_run.get("target"):
                    return self._json({"ok": False, "error": "no prior assessment to extend"}, 400)
                _running = True
            try:
                (ROOT / "STOP").unlink()
            except FileNotFoundError:
                pass
            LIVE.paused = False
            LIVE._obj_cmds.clear()
            prev_rid = LIVE.run_id        # keep the same assessment record
            LIVE.reset_run()
            LIVE.run_id = prev_rid
            instructions = (body.get("instructions") or body.get("text") or "").strip() \
                or "Take another look and dig into anything not yet covered."
            LIVE.set_status("starting")
            t = threading.Thread(target=_run_agent, kwargs={
                "target": _last_run["target"], "objective": instructions,
                "iterations": 1, "provider": _last_run.get("provider", "ollama"),
                "model": _last_run.get("model", ""), "base_url": _last_run.get("base_url"),
                "mode": _last_run.get("mode", "orchestrate"),
                "review": bool(body.get("review", True)), "followup": True,
            }, daemon=True)
            t.start()
            self._json({"ok": True})
        elif path == "/sandbox":
            enabled = bool(body.get("enabled", True))
            # Unsandboxed analysis runs model-written code with full access, so
            # only whoever launched the server may permit it.
            if not enabled and not _env_flag("SARA_ALLOW_UNSANDBOXED"):
                raise BadRequest("the sandbox cannot be disabled unless the server was started "
                                 "with SARA_ALLOW_UNSANDBOXED=1", 403)
            LIVE.set_sandbox(enabled)
            self._json({"ok": True, "sandbox": LIVE.sandbox_enabled})
        elif path == "/stop":
            RUN_QUEUE.clear()             # halting stops what is waiting too
            (ROOT / "STOP").write_text("stop")
            LIVE.signal_stop()            # release the review gate if the run is paused there
            LIVE.set_status("halted")
            self._json({"ok": True})
        elif path == "/control":
            action = body.get("action", "")
            if action == "pause":
                LIVE.set_paused(True)
            elif action == "resume":
                LIVE.set_paused(False)
            elif action in ("skip", "rerun"):
                LIVE.obj_command(body.get("name", ""), action)
            else:
                return self._json({"ok": False, "error": "unknown action"}, 400)
            self._json({"ok": True, "paused": LIVE.paused})
        elif path == "/technique":
            ok = PLAYBOOK.add_technique(
                name=body.get("name", ""), when=body.get("when", ""),
                steps=body.get("steps", []), tools=body.get("tools", []),
                tags=body.get("tags", []), origin="user")
            self._json({"ok": ok, "count": len(PLAYBOOK.techniques)})
        elif path == "/playbook/import":
            data = body.get("data", body)
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except json.JSONDecodeError:
                    return self._json({"ok": False, "error": "invalid JSON"}, 400)
            added = PLAYBOOK.import_(data, merge=bool(body.get("merge", True)))
            self._json({"ok": True, "added": added, "count": len(PLAYBOOK.techniques)})
        elif path == "/script":
            ok, msg = CUSTOM.add(body.get("name", ""), body.get("description", ""),
                                 body.get("code", ""), origin="user")
            LIVE.emit("tool_saved", name=body.get("name", ""),
                      description=body.get("description", ""), origin="user") if ok else None
            self._json({"ok": ok, "error": None if ok else msg, "count": len(CUSTOM.tools)})
        elif path == "/customtools/import":
            data = body.get("data", body)
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except json.JSONDecodeError:
                    return self._json({"ok": False, "error": "invalid JSON"}, 400)
            added = CUSTOM.import_(data, merge=bool(body.get("merge", True)))
            self._json({"ok": True, "added": added, "count": len(CUSTOM.tools)})
        # -- new capabilities (operator-only POST) --
        elif path == "/templates":
            t = TEMPLATES.add(
                name=_text(body, "name", limit=120),
                description=_text(body, "description", limit=2000),
                target=_text(body, "target", limit=2048),
                objective=_text(body, "objective", limit=4000),
                provider=_text(body, "provider", limit=40),
                model=_text(body, "model", limit=200),
                mode=_text(body, "mode", limit=40),
                iterations=int(body.get("iterations", 1)),
                constraints=body.get("constraints"),
            )
            self._json({"ok": True, "template": t})
        elif path == "/templates/update":
            tid = _text(body, "id", limit=40)
            if not tid:
                raise BadRequest("template 'id' required")
            t = TEMPLATES.update(tid, **{k: v for k, v in body.items() if k != "id"})
            self._json({"ok": bool(t), "template": t}, 200 if t else 404)
        elif path == "/templates/delete":
            self._json({"ok": TEMPLATES.remove(_text(body, "id", limit=40))})
        elif path == "/templates/launch":
            tid = _text(body, "id", limit=40)
            overrides = {k: v for k, v in body.items() if k != "id"}
            try:
                params = TEMPLATES.to_run_params(tid, overrides)
            except ValueError as e:
                raise BadRequest(str(e))
            params = _run_params(params)
            if not _launch_run(params):
                return self._json({"ok": False, "error": "a run is already active"}, 409)
            self._json({"ok": True})
        elif path == "/triggers":
            t = TRIGGERS.add(
                name=_text(body, "name", limit=120),
                event=_text(body, "event", limit=40),
                action=_text(body, "action", limit=20) or "steer",
                action_text=_text(body, "action_text", limit=4000),
                tool_filter=body.get("tool_filter"),
                severity_filter=_text(body, "severity_filter", limit=200),
                interval_seconds=int(body.get("interval_seconds", 3600)),
            )
            self._json({"ok": True, "trigger": t})
        elif path == "/triggers/update":
            tid = _text(body, "id", limit=40)
            if not tid:
                raise BadRequest("trigger 'id' required")
            t = TRIGGERS.update(tid, **{k: v for k, v in body.items() if k != "id"})
            self._json({"ok": bool(t), "trigger": t}, 200 if t else 404)
        elif path == "/triggers/delete":
            self._json({"ok": TRIGGERS.remove(_text(body, "id", limit=40))})
        elif path == "/triggers/toggle":
            ok = TRIGGERS.set_enabled(_text(body, "id", limit=40), bool(body.get("enabled")))
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/intercept/judge":
            if "enabled" in body:
                INTERCEPT_JUDGE.set_enabled(bool(body.get("enabled")))
            self._json({"ok": True, **INTERCEPT_JUDGE.status()})
        elif path == "/constraints":
            c = CONSTRAINTS.add(
                kind=_text(body, "kind", limit=10),
                text=_text(body, "text", limit=2000),
                origin=_text(body, "origin", limit=20) or "operator",
            )
            self._json({"ok": True, "constraint": c})
        elif path == "/constraints/delete":
            ok = CONSTRAINTS.remove(_text(body, "text", limit=2000))
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/constraints/clear":
            n = CONSTRAINTS.clear()
            self._json({"ok": True, "removed": n})
        elif path == "/categories":
            c = CATEGORIES.add(
                name=_text(body, "name", limit=60),
                description=_text(body, "description", limit=500),
                color=_text(body, "color", limit=20),
            )
            self._json({"ok": True, "category": c})
        elif path == "/categories/update":
            cid = _text(body, "id", limit=40)
            if not cid:
                raise BadRequest("category 'id' required")
            c = CATEGORIES.update(cid, **{k: v for k, v in body.items() if k != "id"})
            self._json({"ok": bool(c), "category": c}, 200 if c else 404)
        elif path == "/categories/delete":
            self._json({"ok": CATEGORIES.remove(_text(body, "id", limit=40))})
        elif path == "/llm/records":
            if "enabled" in body:
                LLM_RECORDER.set_enabled(bool(body.get("enabled")))
            self._json({"ok": True, **LLM_RECORDER.stats()})
        elif path == "/llm/records/clear":
            n = LLM_RECORDER.clear()
            self._json({"ok": True, "cleared": n})
        elif path == "/archives":
            aid = _text(body, "id", "run", limit=200)
            if not aid:
                raise BadRequest("assessment 'id' required")
            try:
                result = ARCHIVES.archive(aid)
            except (ValueError, RuntimeError) as e:
                raise BadRequest(str(e))
            self._json({"ok": True, **result})
        elif path == "/archives/restore":
            name = _text(body, "name", limit=200)
            if not name:
                raise BadRequest("archive 'name' required")
            try:
                result = ARCHIVES.restore(name)
            except ValueError as e:
                raise BadRequest(str(e))
            self._json({"ok": True, **result})
        elif path == "/archives/delete":
            self._json({"ok": ARCHIVES.remove(_text(body, "name", limit=200))})
        elif path == "/intervention":
            msg = INTERVENTION.send(
                text=_text(body, "text", limit=4000),
                sender=_text(body, "sender", limit=60) or "operator",
                worker=_text(body, "worker", limit=200),
            )
            self._json({"ok": True, "message": msg})
        elif path == "/intervention/clear":
            n = INTERVENTION.clear()
            self._json({"ok": True, "cleared": n})
        elif path == "/sources":
            r = SOURCES.add(
                child_id=_text(body, "child_id", limit=200),
                parent_id=_text(body, "parent_id", limit=200),
                relation=_text(body, "relation", limit=40) or "followup",
                note=_text(body, "note", limit=1000),
            )
            self._json({"ok": True, "relation": r})
        elif path == "/sources/delete":
            ok = SOURCES.remove(
                _text(body, "child_id", limit=200),
                _text(body, "parent_id", limit=200),
            )
            self._json({"ok": ok}, 200 if ok else 404)
        elif path == "/finding-notes":
            try:
                fid = int(body.get("finding_id"))
            except (TypeError, ValueError):
                raise BadRequest("'finding_id' must be a number")
            n = FINDING_NOTES.add(fid, _text(body, "text", limit=4000),
                                  _text(body, "author", limit=60) or "operator")
            self._json({"ok": True, "note": n})
        elif path == "/finding-notes/update":
            nid = _text(body, "id", limit=40)
            if not nid:
                raise BadRequest("note 'id' required")
            n = FINDING_NOTES.update(nid, _text(body, "text", limit=4000))
            self._json({"ok": bool(n), "note": n}, 200 if n else 404)
        elif path == "/finding-notes/delete":
            self._json({"ok": FINDING_NOTES.remove(_text(body, "id", limit=40))})

        # -- operator features --

        elif path == "/workers/steer":
            ok = WORK_CONTROL.steer(_text(body, "intent_id"), _text(body, "message"))
            self._json({"ok": ok})
        elif path == "/workers/cancel":
            ok = WORK_CONTROL.cancel(_text(body, "intent_id"))
            self._json({"ok": ok})
        elif path == "/workers/pause":
            ok = WORK_CONTROL.pause(_text(body, "intent_id"))
            self._json({"ok": ok})
        elif path == "/workers/resume":
            ok = WORK_CONTROL.resume(_text(body, "intent_id"))
            self._json({"ok": ok})
        elif path == "/workers/parallel":
            try:
                limit = WORK_CONTROL.set_limit(body.get("limit"))
            except (TypeError, ValueError):
                raise BadRequest("'limit' must be a number from 1 to 8")
            self._json({"ok": True, "parallel": limit})
        elif path == "/workers/wave":
            action = _text(body, "action", limit=10)
            if action not in ("pause", "resume", "stop", "restart"):
                raise BadRequest("action must be pause, resume, stop or restart")
            self._json({"ok": WORK_CONTROL.wave(action) > 0})
        elif path == "/workers/clear":
            n = WORK_CONTROL.clear_finished()
            self._json({"cleared": n})

        elif path == "/settlement":
            b = SETTLEMENT.create_budget(
                _text(body, "assessment_id"),
                max_seconds=float(body.get("max_seconds", 0)),
                max_tokens=int(body.get("max_tokens", 0)),
                settlement_ratio=float(body.get("settlement_ratio", 0.85)))
            self._json(b.status())
        elif path == "/settlement/delete":
            SETTLEMENT.remove(_text(body, "assessment_id"))
            self._json({"ok": True})

        elif path == "/heartbeat":
            interval = float(body.get("interval", 600))
            HEARTBEAT.set_interval(interval)
            self._json(HEARTBEAT.status())
        elif path == "/heartbeat/start":
            HEARTBEAT.start()
            self._json(HEARTBEAT.status())
        elif path == "/heartbeat/stop":
            HEARTBEAT.stop()
            self._json(HEARTBEAT.status())

        elif path == "/queue/remove":
            self._json({"ok": RUN_QUEUE.remove(_text(body, "id", limit=16))})

        elif path == "/crosstask/spawn":
            entry = CROSS_TASK.record_spawn(
                _text(body, "parent_id"), _text(body, "child_id"),
                _text(body, "reason"), body.get("goal", ""))
            self._json(entry)
        elif path == "/crosstask/inherit":
            CROSS_TASK.setup_inheritance(
                _text(body, "child_id"), _text(body, "parent_id"),
                body.get("inherit_findings", True),
                body.get("inherit_facts", True))
            self._json({"ok": True})
        elif path == "/crosstask/hint":
            ok = CROSS_TASK.send_hint(
                _text(body, "from_id"), _text(body, "to_id"),
                _text(body, "hint"))
            self._json({"ok": ok})

        elif path == "/deferred-tools/unlock":
            name = _text(body, "name")
            schema = DEFERRED_TOOLS.unlock(name)
            self._json({"unlocked": name, "schema": schema})
        elif path == "/deferred-tools/unlock-group":
            group = _text(body, "group")
            unlocked = DEFERRED_TOOLS.unlock_group(group)
            self._json({"unlocked": unlocked})

        elif path == "/finding-groups":
            g = FINDING_GROUPS.create_group(
                _text(body, "name"), body.get("description", ""),
                body.get("filter_vulnclass", ""),
                body.get("filter_severity", ""),
                body.get("filter_target", ""))
            self._json(g)
        elif path == "/finding-groups/delete":
            self._json({"ok": FINDING_GROUPS.delete_group(_text(body, "name"))})

        elif path == "/lineage":
            eid = LINEAGE.add_edge(
                _text(body, "assessment_id"), _text(body, "edge_type"),
                _text(body, "source_type"), _text(body, "source_id"),
                _text(body, "target_type"), _text(body, "target_id"),
                body.get("metadata", ""))
            self._json({"id": eid})

        elif path == "/prompt-overrides":
            ovr = PROMPT_OVERRIDES.set_override(
                _text(body, "mode"), _text(body, "system_prompt"),
                body.get("wrapup_prompt", ""),
                int(body.get("wrapup_max_turns", 0)),
                body.get("description", ""))
            self._json(ovr)
        elif path == "/prompt-overrides/delete":
            self._json({"ok": PROMPT_OVERRIDES.delete_override(_text(body, "mode"))})

        elif path == "/tradecraft":
            entry = TRADECRAFT.record(
                _text(body, "assessment_id"), _text(body, "target"),
                _text(body, "category"), _text(body, "content"),
                body.get("vuln_class", ""), body.get("tool", ""),
                body.get("tags", []))
            self._json(entry)
        elif path == "/tradecraft/prune":
            n = TRADECRAFT.prune(int(body.get("max_age_days", 90)))
            self._json({"pruned": n})

        elif path == "/traffic/record":
            eid = TRAFFIC.record(
                _text(body, "assessment_id"), _text(body, "tool"),
                body.get("method", "GET"), _text(body, "url"),
                body.get("host", ""), int(body.get("status_code", 0)),
                body.get("content_type", ""),
                body.get("request_body", ""), body.get("response_body", ""),
                int(body.get("duration_ms", 0)))
            self._json({"id": eid})
        elif path == "/traffic/cleanup":
            n = TRAFFIC.cleanup(_text(body, "assessment_id"))
            self._json({"deleted": n})

        elif path == "/mcp":
            try:
                info = MCP_CLIENT.add_server(
                    _text(body, "name"), _text(body, "url"),
                    token_env=_text(body, "token_env", limit=80),
                    timeout=int(body.get("timeout", 30)))
            except (MCPError, ValueError) as e:
                raise BadRequest(str(e))
            self._json(info)
        elif path == "/mcp/agent-access":
            self._json({"ok": MCP_CLIENT.set_agent_access(
                _text(body, "name"), body.get("allowed") is True)})
        elif path == "/mcp/remove":
            self._json({"ok": MCP_CLIENT.remove_server(_text(body, "name"))})
        elif path == "/mcp/discover":
            results = MCP_CLIENT.discover_all()
            self._json({"discovered": {k: len(v) for k, v in results.items()}})
        elif path == "/mcp/call":
            result = MCP_CLIENT.call_tool(
                _text(body, "server"), _text(body, "tool"),
                body.get("arguments", {}))
            self._json(result)
        elif path == "/mcp/enable":
            self._json({"ok": MCP_CLIENT.enable(_text(body, "name"))})
        elif path == "/mcp/disable":
            self._json({"ok": MCP_CLIENT.disable(_text(body, "name"))})
        elif path == "/mcp/health":
            self._json(MCP_CLIENT.health_check_all())

        else:
            self._send(404, b"not found")


def main():
    import argparse
    ap = argparse.ArgumentParser(description="SARA by SQRTech dashboard server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--log-level", default=os.environ.get("SARA_LOG_LEVEL", "INFO"))
    ap.add_argument("--log-format", choices=("text", "json"),
                    default=os.environ.get("SARA_LOG_FORMAT", "text"))
    ap.add_argument("--log-file", default=os.environ.get("SARA_LOG_FILE"),
                    help="also log here, rotated at 10 MB with 5 backups")
    ap.add_argument("--version", action="version", version=f"sara {__version__}")
    args = ap.parse_args()
    if args.log_format == "text":     # JSON logs stay machine-readable
        banner.show()
    os.umask(0o077)                  # findings and evidence are sensitive
    logsetup.configure(args.log_level, args.log_format, args.log_file,
                       run_id_fn=lambda: LIVE.run_id if _running else None)

    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback:
        if len(os.environ.get("SARA_TOKEN", "")) < 16:
            ap.error("binding a non-loopback address requires SARA_TOKEN (16+ characters)")
        log.warning("serving plain HTTP on %s: put a TLS reverse proxy in front", args.host)
    if args.host not in ("0.0.0.0", "::"):  # nosec B104 -- bind-all is opt-in and refused without SARA_TOKEN (see the check above)
        ALLOWED_HOSTS.add(args.host.lower())
    ALLOWED_HOSTS.update(h.strip().lower() for h in
                         os.environ.get("SARA_ALLOWED_HOSTS", "").split(",") if h.strip())

    (ROOT / "STOP").unlink(missing_ok=True)   # clear a stale kill switch
    stale = RUNS.mark_interrupted()
    if stale:
        log.info("marked %d unfinished assessment(s) as interrupted", stale)
    SCHEDULER.start()
    ENRICHER.start()
    srv = Server((args.host, args.port), Handler)

    def _terminate(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _terminate)
    log.info("dashboard: http://%s:%d (scope: %s)", args.host, args.port, _scope_path().name)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with _run_lock:
            active = _running
        if active:                    # ask the agent to halt at its next step
            (ROOT / "STOP").write_text("stop")
            LIVE.signal_stop()
        ENRICHER.stop()
        srv.server_close()


if __name__ == "__main__":
    main()
