#!/usr/bin/env python3
"""Local scope-enforced security sara — CLI entrypoint.

Examples:
  python run.py --preflight
  python run.py --target scanme.nmap.org --objective "Inventory exposed services and flag risks"

Everything runs locally against an Ollama model. Targets are refused unless
listed in config/scope.json.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from sara import banner
from sara import tools as toolpkg
from sara.agentfactory import build_agent
from sara.constraints import ConstraintStore
from sara.guard import GuardAuditLog
from sara.hooks import RunHooks
from sara.customtools import CustomToolStore
from sara.evidence import EvidenceLog
from sara.kb import KnowledgeBase
from sara.llm import OllamaError
from sara.playbook import Playbook
from sara.policy import Policy
from sara.providers import LLMError, build_llm, canonical_provider, is_remote, parse_spec
from sara.scope import Scope, ScopeError
from sara.skills import SkillStore
from sara.toolcache import ToolResultCache

APP = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("SARA_HOME") or APP).resolve()     # config, evidence and other state
DEFAULT_SCOPE = ROOT / "config" / "scope.json"
DEFAULT_MODEL = "qwen2.5:3b"


def _env_opt_in() -> bool:
    return os.environ.get("SARA_ALLOW_REMOTE_LLM", "").strip().lower() in ("1", "true", "yes", "on")


def resolve_llm_choice(args) -> tuple[str, str, bool]:
    """Return (provider, model, allow_remote) from --llm / --provider / --model + env.

    The remote opt-in is operator-only: the CLI flag or SARA_ALLOW_REMOTE_LLM.
    Ollama stays the default and needs no opt-in.
    """
    if getattr(args, "llm", None):
        provider, model = parse_spec(args.llm)
    else:
        provider = canonical_provider(args.provider)
        model = args.model or ""
    if provider == "ollama" and not model:
        model = DEFAULT_MODEL
    return provider, model, bool(args.allow_remote_llm) or _env_opt_in()


def preflight(args) -> int:
    print("== preflight ==")
    # tools
    print("\nscan tools:")
    for name, ok in toolpkg.availability().items():
        print(f"  {'✓' if ok else '✗'} {name}")
    # llm backend
    provider, model, allow_remote = resolve_llm_choice(args)
    remote = is_remote(provider)
    print(f"\nLLM backend: {provider} ({'REMOTE/cloud' if remote else 'local'})")
    try:
        llm = build_llm(provider, model, allow_remote=allow_remote, base_url=args.base_url)
        try:
            models = llm.ping()
            print(f"  ✓ reachable at {llm.host}")
            if models:
                shown = ", ".join(models[:8]) + (" …" if len(models) > 8 else "")
                print(f"    models: {shown}")
            print(f"    model: {model or '(provider default)'}")
            if remote:
                print("  ⚠ remote backend: the target's banners and your findings leave this machine.")
        except (OllamaError, LLMError) as e:
            print(f"  ✗ {e}")
    except LLMError as e:
        print(f"  ✗ {e}")
    # scope
    print("\nscope:")
    try:
        sc = Scope.load(args.scope)
        print(f"  ✓ {args.scope}")
        print(f"    allow_hosts: {sorted(sc.allow_hosts) or '(none)'}")
        print(f"    allow_cidrs: {[str(c) for c in sc.allow_cidrs] or '(none)'}")
    except ScopeError as e:
        print(f"  ✗ {e}")
    print("\nkill switch: create a file named STOP in this folder to halt a run.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Local scope-enforced security sara")
    ap.add_argument("--target", help="Host/URL/domain to audit (must be in scope).")
    ap.add_argument("--objective", default="Inventory exposed services and flag notable security risks.")
    ap.add_argument("--scope", type=Path, default=DEFAULT_SCOPE)
    ap.add_argument("--model", default=None,
                    help=f"Model id for the chosen provider (default for ollama: {DEFAULT_MODEL}).")
    ap.add_argument("--provider", default="ollama",
                    help="LLM backend: ollama (default, local) | anthropic/claude | grok | openai | "
                         "openai-compatible (gateways/vLLM) | bedrock | cli (run an installed agent CLI: "
                         "--model picks claude/copilot/cursor/antigravity).")
    ap.add_argument("--llm", default=None, metavar="PROVIDER:MODEL",
                    help="Shorthand for --provider/--model, e.g. anthropic:claude-x, grok:grok-2 or cli:cursor.")
    ap.add_argument("--base-url", default=None,
                    help="Override for the provider: base URL (openai-compatible), region (bedrock), "
                         "or binary path (cli).")
    ap.add_argument("--allow-remote-llm", action="store_true",
                    help="OPERATOR OPT-IN: permit a REMOTE/cloud LLM backend. Off by default because "
                         "remote backends send target banners and findings off this machine. "
                         "Ollama (local) needs no opt-in.")
    ap.add_argument("--max-steps", type=int, default=16)
    ap.add_argument("--simple-agent", action="store_true", help="Use the basic tool-call loop instead of the ReAct planner.")
    ap.add_argument("--orchestrate", action="store_true",
                    help="Let the agent ORCHESTRATE: decompose the objective into sub-objectives and "
                         "drive a focused worker pass for each (detection-only, same guardrails).")
    ap.add_argument("--reflect-every", type=int, default=5, help="ReAct: reflect/re-plan every N steps.")
    ap.add_argument("--iterations", type=int, default=1, help="Agent: re-attack the goal N times, learning each pass.")
    ap.add_argument("--allow-unsandboxed-analysis", action="store_true",
                    help="OPERATOR OPT-IN: let the 'analyze' tool run with full network+filesystem access "
                         "(default is a network-denied sandbox). Use only for a specific trusted need.")
    ap.add_argument("--validate-findings", action="store_true",
                    help="OPERATOR OPT-IN: after recon, rerun benign read-only HTTP checks to confirm "
                         "the findings. No exploit payloads or active exploitation are attempted.")
    ap.add_argument("--preflight", action="store_true", help="Check environment and exit.")
    # recon pipeline mode (no LLM required)
    ap.add_argument("--recon", action="store_true", help="Run the deterministic recon pipeline (no LLM needed).")
    ap.add_argument("--no-active", action="store_true", help="Passive only (skip active DNS brute).")
    ap.add_argument("--content", action="store_true", help="Also run web content discovery (needs feroxbuster/ffuf/gobuster).")
    ap.add_argument("--nuclei", action="store_true", help="Also run nuclei vuln detection (needs nuclei).")
    ap.add_argument("--no-ports", action="store_true", help="Skip nmap port scanning.")
    ap.add_argument("--no-app", action="store_true", help="Skip deep web-application inspection.")
    ap.add_argument("--no-cve", action="store_true", help="Skip NVD/KEV CVE enrichment.")
    ap.add_argument("--no-assess", action="store_true", help="Skip the local-LLM vulnerability assessment.")
    ap.add_argument("--max-hosts", type=int, default=25, help="Cap hosts probed in recon (default 25).")
    args = ap.parse_args()
    banner.show()

    if args.preflight:
        return preflight(args)

    if not args.target:
        ap.error("--target is required (or use --preflight)")

    try:
        scope = Scope.load(args.scope)
    except ScopeError as e:
        print(f"[scope] {e}", file=sys.stderr)
        return 2

    allowed, reason = scope.check(args.target)
    if not allowed:
        print(f"[REFUSED] {args.target!r} is OUT OF SCOPE — {reason}", file=sys.stderr)
        print("Add it to config/scope.json only if you are authorized to test it.", file=sys.stderr)
        return 3

    # ---- recon pipeline mode (deterministic, no LLM) --------------------
    if args.recon:
        from sara.recon import ReconPipeline
        evidence = EvidenceLog(ROOT / "evidence")
        print(f"== recon pipeline: {args.target} ==")
        print(f"   scope OK: {reason}")
        print(f"   evidence: {evidence.path}\n")
        pipe = ReconPipeline(
            scope, evidence, workspace_root=ROOT,
            active=not args.no_active, do_ports=not args.no_ports,
            do_content=args.content, do_nuclei=args.nuclei,
            do_app=not args.no_app, do_cve=not args.no_cve, do_assess=not args.no_assess,
            model=args.model or DEFAULT_MODEL, max_hosts=args.max_hosts,
        )
        report = pipe.run(args.target)
        print("\n==================== RECON SUMMARY ====================")
        print(f"hosts probed: {report['in_scope_hosts']} / {report['candidate_hosts']} candidates")
        print(f"markdown report: {report.get('_markdown')}")
        return 0

    # ---- LLM agent mode -------------------------------------------------
    provider, model, allow_remote = resolve_llm_choice(args)
    try:
        llm = build_llm(provider, model, allow_remote=allow_remote, base_url=args.base_url)
        llm.ping()   # reachability; remote adapters return [] on a soft failure
    except (OllamaError, LLMError) as e:
        print(f"[llm] {e}", file=sys.stderr)
        if is_remote(provider) and not allow_remote:
            print("Enable a remote backend with --allow-remote-llm (it sends findings off-machine).",
                  file=sys.stderr)
        return 4

    if is_remote(provider):
        print(f"⚠  REMOTE LLM: backend '{provider}' sends the target's banners and your findings to a "
              f"third party ({llm.host}). This crosses the 'nothing leaves the machine' line — you "
              f"enabled it explicitly with the operator opt-in.\n")

    evidence = EvidenceLog(ROOT / "evidence")
    objective = f"Target in scope: {args.target}\nObjective: {args.objective}"
    # Same backing files as the dashboard (server.py), so the CLI and the
    # dashboard share one knowledge base / tool cache / policy, not two.
    kb = KnowledgeBase(ROOT / "memory" / "kb.json")
    playbook = Playbook(ROOT / "memory" / "playbook.json")
    custom_tools = CustomToolStore(ROOT / "memory" / "custom_tools.json")
    policy = Policy(ROOT / "config" / "policy.json")
    tool_cache = ToolResultCache(ROOT / "evidence" / "tool_cache.db")
    skills = SkillStore(APP / "sara" / "skills")
    common = dict(kb=kb, playbook=playbook, custom_tools=custom_tools, policy=policy,
                 tool_cache=tool_cache, learnings_path=ROOT / "memory" / "learnings.json",
                 allow_unsandboxed_analysis=args.allow_unsandboxed_analysis, skills=skills,
                 hooks=RunHooks(constraints=ConstraintStore(ROOT / "config" / "constraints.json"),
                                guard=GuardAuditLog(ROOT / "evidence")))
    if args.orchestrate:
        agent = build_agent("orchestrate", llm, scope, evidence, workspace_root=ROOT,
                            target=args.target, max_steps=args.max_steps,
                            reflect_every=args.reflect_every, **common)
        mode = "orchestrated (decompose → worker sub-agents)"
    elif args.simple_agent:
        agent = build_agent("simple", llm, scope, evidence, workspace_root=ROOT,
                            target=args.target, max_steps=args.max_steps, **common)
        mode = "simple tool-loop"
    elif args.iterations > 1:
        agent = build_agent("iterate", llm, scope, evidence, workspace_root=ROOT,
                            target=args.target, max_steps=args.max_steps,
                            reflect_every=args.reflect_every, iterations=args.iterations, **common)
        mode = f"iterative ReAct ×{args.iterations} (learns each pass)"
    else:
        agent = build_agent("react", llm, scope, evidence, workspace_root=ROOT,
                            target=args.target, max_steps=args.max_steps,
                            reflect_every=args.reflect_every, **common)
        mode = "ReAct (plan→thought→act→reflect)"

    if args.allow_unsandboxed_analysis and not args.simple_agent:
        print("⚠  WARNING: --allow-unsandboxed-analysis is ON. The 'analyze' tool will run "
              "model-written code with FULL network + filesystem access, and such code is "
              "NOT scope-checked. Use only for a specific trusted need.\n")

    print(f"== audit: {args.target} (llm={provider}:{model or 'default'}, {mode}) ==")
    print(f"   scope OK: {reason}")
    print(f"   evidence: {evidence.path}\n")

    report = agent.run(objective)
    if args.validate_findings:
        try:
            from sara.validation import validate
            ev = evidence.path
            observations = []
            with ev.open() as fh:
                import json
                for line in fh:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if item.get("kind") == "observation" or item.get("kind") == "tool_result":
                        observations.append({
                            "summary": item.get("summary", ""),
                            "detail": item.get("detail", ""),
                        })
            evidence.record("finding_validation_started", {"target": args.target})
            validation_md, checks = validate(args.target, observations)
            evidence.record("finding_validation_complete", {"target": args.target, "checks": checks})
            report = report.rstrip() + "\n\n---\n\n" + validation_md
        except Exception as e:  # noqa: BLE001
            evidence.record("finding_validation_error", {"target": args.target, "error": str(e)})
            print(f"[validation] skipped: {e}", file=sys.stderr)
    print("\n==================== FINDINGS REPORT ====================\n")
    print(report)
    print(f"\n(evidence log: {evidence.path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
