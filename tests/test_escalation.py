"""Tests for orchestrator escalation rules (_replan) and escalation engine."""

import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from sara.escalation import EscalationEngine
from sara.evidence import EvidenceLog
from sara.orchestrator import Orchestrator
from sara.scope import Scope


class EscalationRules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        scope = Scope(allow_hosts={"127.0.0.1"})
        evidence = EvidenceLog(root / "evidence")
        self.orch = Orchestrator.__new__(Orchestrator)
        self.orch.scope = scope
        self.orch.target = "http://127.0.0.1:8000"
        self.orch._turl = "http://127.0.0.1:8000"
        self.orch._obs = []
        self.orch._esc = None
        self.orch._assessment_id = "test-run"
        self.orch._tested_chains = set()

    def _replan(self, obs):
        self.orch._obs = obs
        add, drop, reason = self.orch._replan(set(), [], set())
        return {p["name"] for p in add}, set(drop), reason

    def test_web_target_triggers_misconfig_probes(self):
        added, _, reason = self._replan([
            {"tool": "httpx", "ok": True, "summary": "200 OK", "detail": ""},
        ])
        self.assertIn("Web misconfiguration probes", added)
        self.assertIn("CORS", reason)

    def test_open_ports_trigger_service_enumeration(self):
        added, _, reason = self._replan([
            {"tool": "nmap", "ok": True, "summary": "22/tcp open ssh, 445/tcp open smb", "detail": "22/tcp open 445/tcp open"},
        ])
        self.assertIn("Service enumeration", added)
        self.assertIn("banner", reason)

    def test_product_banners_trigger_version_audit(self):
        added, _, reason = self._replan([
            {"tool": "httpx", "ok": True, "summary": "Apache 2.4.49", "detail": "Apache/2.4.49"},
        ])
        self.assertIn("Technology version audit", added)

    def test_enough_findings_trigger_chain_analysis(self):
        obs = [{"tool": f"t{i}", "ok": True, "summary": f"finding {i}", "detail": ""} for i in range(5)]
        added, _, reason = self._replan(obs)
        self.assertIn("Vulnerability chain analysis", added)
        self.assertIn("chain", reason)

    def test_no_chain_analysis_with_too_few_findings(self):
        added, _, _ = self._replan([
            {"tool": "httpx", "ok": True, "summary": "200", "detail": ""},
        ])
        self.assertNotIn("Vulnerability chain analysis", added)

    def test_disclosure_still_triggers_deep_dive(self):
        added, _, _ = self._replan([
            {"tool": "app", "ok": True, "summary": "3 interesting path(s)", "detail": ".git .env"},
        ])
        self.assertIn("Exposure deep-dive", added)

    def test_no_banners_drops_cve_correlation(self):
        _, dropped, _ = self._replan([
            {"tool": "httpx", "ok": True, "summary": "200 OK", "detail": ""},
        ])
        # CVE correlation is only dropped if it was pending
        self.orch._obs = [{"tool": "httpx", "ok": True, "summary": "200", "detail": ""}]
        add, drop, _ = self.orch._replan(set(), [{"name": "Correlation & CVE leads"}], set())
        self.assertIn("Correlation & CVE leads", drop)

    def test_cap_limits_total_escalations(self):
        obs = [
            {"tool": "httpx", "ok": True, "summary": "Apache 2.4.49", "detail": "Apache/2.4.49"},
            {"tool": "nmap", "ok": True, "summary": "22/tcp open", "detail": "22/tcp open"},
            {"tool": "app", "ok": True, "summary": "5 interesting path(s)", "detail": ".git .env backup.zip"},
        ] + [{"tool": f"t{i}", "ok": True, "summary": f"f{i}", "detail": ""} for i in range(5)]
        added, _, _ = self._replan(obs)
        self.assertLessEqual(len(added), 6)


class EscalationEngineTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.Lock()
        self.esc = EscalationEngine(self.db, self.lock)
        self.aid = "test-001"

    def test_tool_coverage_records_and_queries(self):
        self.esc.record_tool_run(self.aid, "example.com", "httpx", 3)
        self.esc.record_tool_run(self.aid, "example.com", "headers", 2)
        cov = self.esc.tool_coverage(self.aid)
        self.assertEqual(len(cov), 2)
        tools = {c["tool"] for c in cov}
        self.assertEqual(tools, {"httpx", "headers"})

    def test_tools_used_on(self):
        self.esc.record_tool_run(self.aid, "example.com", "httpx")
        self.esc.record_tool_run(self.aid, "example.com", "cors")
        used = self.esc.tools_used_on(self.aid, "example.com")
        self.assertEqual(used, {"httpx", "cors"})

    def test_coverage_gaps(self):
        self.esc.record_tool_run(self.aid, "example.com", "httpx")
        gaps = self.esc.coverage_gaps(self.aid, ["httpx", "headers", "cors"])
        t = gaps["targets"]["example.com"]
        self.assertIn("headers", t["gaps"])
        self.assertIn("cors", t["gaps"])
        self.assertNotIn("httpx", t["gaps"])

    def test_provenance_records_and_queries(self):
        self.esc.record_provenance(self.aid, "Web misconfig probes",
                                   [{"tool": "httpx", "summary": "200 OK"}],
                                   "web target found")
        prov = self.esc.provenance(self.aid)
        self.assertEqual(len(prov), 1)
        self.assertEqual(prov[0]["phase"], "Web misconfig probes")
        self.assertEqual(prov[0]["trigger_tool"], "httpx")

    def test_hints_add_query_remove(self):
        hid = self.esc.add_hint("Focus on API endpoints", self.aid, priority=5)
        hints = self.esc.hints(self.aid)
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0]["hint"], "Focus on API endpoints")
        self.esc.remove_hint(hid)
        self.assertEqual(len(self.esc.hints(self.aid)), 0)

    def test_hints_block_formatting(self):
        self.esc.add_hint("Test the login page", self.aid)
        block = self.esc.hints_block(self.aid)
        self.assertIn("OPERATOR HINTS", block)
        self.assertIn("Test the login page", block)

    def test_goal_lifecycle(self):
        gid = self.esc.add_goal(self.aid, "Surface mapped", "httpx,headers")
        gs = self.esc.goals(self.aid)
        self.assertEqual(len(gs), 1)
        self.assertEqual(gs[0]["status"], "unmet")
        self.esc.update_goal(gid, "met", "both tools ran")
        gs = self.esc.goals(self.aid)
        self.assertEqual(gs[0]["status"], "met")

    def test_goal_auto_evaluation(self):
        self.esc.add_goal(self.aid, "Full scan done", "nmap-complete,nuclei-done")
        obs = [{"tool": "nmap", "summary": "nmap-complete", "detail": ""}]
        changed = self.esc.evaluate_goals(self.aid, obs)
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]["status"], "partial")
        obs.append({"tool": "nuclei", "summary": "nuclei-done", "detail": ""})
        changed = self.esc.evaluate_goals(self.aid, obs)
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]["status"], "met")

    def test_chain_lifecycle(self):
        self.esc.add_chain(self.aid, "auth-chain",
                           ["Find login", "Check tokens", "Test session"])
        chains = self.esc.pending_chains(self.aid)
        self.assertEqual(len(chains), 1)
        self.assertEqual(len(chains[0]["steps"]), 3)
        self.assertEqual(chains[0]["next_pending"]["step"], 0)
        self.esc.advance_chain(self.aid, "auth-chain", 0, "done", "found /login")
        chains = self.esc.pending_chains(self.aid)
        self.assertEqual(chains[0]["next_pending"]["step"], 1)

    def test_provenance_in_replan(self):
        """Orchestrator records provenance when escalation engine is active."""
        db = sqlite3.connect(":memory:", check_same_thread=False)
        lock = threading.Lock()
        esc = EscalationEngine(db, lock)
        orch = Orchestrator.__new__(Orchestrator)
        orch.scope = Scope(allow_hosts={"127.0.0.1"})
        orch.target = "http://127.0.0.1:8000"
        orch._turl = "http://127.0.0.1:8000"
        orch._obs = [{"tool": "httpx", "ok": True, "summary": "200", "detail": ""}]
        orch._esc = esc
        orch._assessment_id = "prov-test"
        orch._tested_chains = set()
        add, _, _ = orch._replan(set(), [], set())
        prov = esc.provenance("prov-test")
        self.assertTrue(len(prov) > 0)


class ChainEscalation(unittest.TestCase):
    """Tests for the LLM-driven _chain_escalate method."""

    # Assessment IDs must match the _SAFE_ID pattern: YYYYMMDD-HHMMSS_slug
    AID = "20260101-000000_chain-test"

    def _make_orch(self, llm_response="[]"):
        import os
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        class FakeLLM:
            def chat(self, messages, tools=None):
                return {"content": llm_response}

        from sara.graph import GraphStore
        gs = GraphStore(os.path.join(tmp.name, "g.db"))
        scope = Scope(allow_hosts={"127.0.0.1"})
        evidence = EvidenceLog(root / "evidence")
        orch = Orchestrator.__new__(Orchestrator)
        orch.llm = FakeLLM()
        orch.scope = scope
        orch.evidence = evidence
        orch.target = "http://127.0.0.1:8000"
        orch._turl = "http://127.0.0.1:8000"
        orch._obs = []
        orch._assessment_id = self.AID
        orch._tested_chains = set()
        orch._chain_evidence, orch._chain_seen = [], set()
        orch.graph_store = gs
        orch.live = None

        db = gs._db
        lock = gs._lock
        orch._esc = EscalationEngine(db, lock)

        return orch, gs

    def _seed_findings(self, gs, n=3):
        """Insert medium+ findings into the graph store."""
        with gs._lock:
            for i in range(n):
                gs._db.execute(
                    "INSERT INTO vuln_findings(assessment_id,asset_id,title,severity,"
                    "vulnclass,confidence,evidence,summary,created,fp)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (self.AID, 1, f"Finding {i}", "high" if i % 2 == 0 else "medium",
                     "misconfig", "confirmed", "", f"Summary {i}", "2026-01-01", f"fp-{i}"))
            gs._db.commit()

    def test_no_findings_returns_empty(self):
        orch, gs = self._make_orch()
        result = orch._chain_escalate(set(), set(), set())
        self.assertEqual(result, [])

    def test_too_few_medium_findings_returns_empty(self):
        orch, gs = self._make_orch()
        with gs._lock:
            gs._db.execute(
                "INSERT INTO vuln_findings(assessment_id,asset_id,title,severity,"
                "vulnclass,confidence,evidence,summary,created,fp)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (self.AID, 1, "Low thing", "low", "", "", "", "", "2026-01-01", "fp-low"))
            gs._db.commit()
        result = orch._chain_escalate(set(), set(), set())
        self.assertEqual(result, [])

    def test_llm_chains_produce_objectives(self):
        llm_resp = json.dumps([{
            "chain_id": "cors-ssrf",
            "findings": [1, 2],
            "hypothesis": "CORS misconfiguration allows SSRF via open redirect",
            "next_probe_tool": "cors",
            "next_probe_args": {"target": "http://127.0.0.1:8000"}
        }])
        orch, gs = self._make_orch(llm_resp)
        self._seed_findings(gs)
        result = orch._chain_escalate(set(), set(), set())
        self.assertEqual(len(result), 1)
        self.assertIn("cors-ssrf", result[0]["name"])
        self.assertIn("cors", result[0]["goal"].lower())

    def test_dedup_tested_chains(self):
        llm_resp = json.dumps([{
            "chain_id": "cors-ssrf",
            "findings": [1, 2],
            "hypothesis": "test",
            "next_probe_tool": "cors",
            "next_probe_args": {"target": "http://127.0.0.1:8000"}
        }])
        orch, gs = self._make_orch(llm_resp)
        self._seed_findings(gs)
        orch._tested_chains.add("cors-ssrf")
        result = orch._chain_escalate(set(), set(), set())
        self.assertEqual(len(result), 0)

    def test_cap_at_three(self):
        chains = [{
            "chain_id": f"chain-{i}",
            "findings": [1, 2],
            "hypothesis": f"Hypothesis {i}",
            "next_probe_tool": "headers",
            "next_probe_args": {"target": "http://127.0.0.1:8000"}
        } for i in range(5)]
        orch, gs = self._make_orch(json.dumps(chains))
        self._seed_findings(gs, 6)
        result = orch._chain_escalate(set(), set(), set())
        self.assertLessEqual(len(result), 3)

    def test_chains_recorded_in_escalation_engine(self):
        llm_resp = json.dumps([{
            "chain_id": "tls-session",
            "findings": [1, 3],
            "hypothesis": "Weak TLS + missing Secure flag = session hijack",
            "next_probe_tool": "tls",
            "next_probe_args": {"target": "http://127.0.0.1:8000"}
        }])
        orch, gs = self._make_orch(llm_resp)
        self._seed_findings(gs)
        orch._chain_escalate(set(), set(), set())
        chains = orch._esc.pending_chains(self.AID)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["chain_id"], "tls-session")

    def test_llm_error_returns_empty(self):
        class BrokenLLM:
            def chat(self, messages, tools=None):
                raise RuntimeError("LLM down")
        orch, gs = self._make_orch()
        orch.llm = BrokenLLM()
        self._seed_findings(gs)
        result = orch._chain_escalate(set(), set(), set())
        self.assertEqual(result, [])

    def test_llm_bad_json_returns_empty(self):
        orch, gs = self._make_orch("not json at all")
        self._seed_findings(gs)
        result = orch._chain_escalate(set(), set(), set())
        self.assertEqual(result, [])


class SkillExists(unittest.TestCase):
    def test_vuln_chain_skill_is_loadable(self):
        from sara.skills import SkillStore
        store = SkillStore()
        body = store.load("vuln-chain-analysis")
        self.assertIn("chain", body.lower())
        self.assertIn("escalation", body.lower())
