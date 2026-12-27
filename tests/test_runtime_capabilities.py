"""Tests for work control, settlement, heartbeat and the other runtime features."""

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from sara.workcontrol import WorkControl, WorkerState
from sara.settlement import Budget, SettlementManager
from sara.heartbeat import Heartbeat, RunQueue
from sara.crosstask import CrossTaskOrchestrator
from sara.deferredtools import DeferredToolManager, TOOL_GROUPS
from sara.findinggroups import FindingGroups
from sara.lineage import LineageStore
from sara.promptoverrides import PromptOverrides
from sara.crossmemory import TradecraftMemory
from sara.trafficcapture import TrafficCapture
from sara.mcphttp import MCPHTTPClient, MCPServer


# -- WorkControl -----------------------------------------------------------

class TestWorkControl(unittest.TestCase):
    def setUp(self):
        self.wc = WorkControl()

    def test_register_and_list(self):
        self.wc.register("w1", "Discovery")
        workers = self.wc.list_workers()
        self.assertEqual(len(workers), 1)
        self.assertEqual(workers[0]["intent_id"], "w1")
        self.assertEqual(workers[0]["state"], "pending")

    def test_lifecycle(self):
        self.wc.register("w1", "Discovery")
        self.wc.start("w1")
        self.assertEqual(self.wc.get_worker("w1")["state"], "running")
        self.wc.finish("w1")
        self.assertEqual(self.wc.get_worker("w1")["state"], "done")

    def test_steer(self):
        self.wc.register("w1", "Discovery")
        self.wc.start("w1")
        ok = self.wc.steer("w1", "Focus on port 443")
        self.assertTrue(ok)
        cmd = self.wc.check("w1")
        self.assertEqual(cmd["action"], "steer")
        self.assertIn("443", cmd["steer_text"])
        cmd2 = self.wc.check("w1")
        self.assertEqual(cmd2["action"], "continue")

    def test_cancel(self):
        self.wc.register("w1", "Test")
        self.wc.start("w1")
        self.wc.cancel("w1")
        cmd = self.wc.check("w1")
        self.assertEqual(cmd["action"], "cancel")

    def test_pause_resume(self):
        self.wc.register("w1", "Test")
        self.wc.start("w1")
        self.wc.pause("w1")
        cmd = self.wc.check("w1")
        self.assertEqual(cmd["action"], "pause")
        self.wc.resume("w1")
        cmd = self.wc.check("w1")
        self.assertEqual(cmd["action"], "continue")

    def test_clear_finished(self):
        self.wc.register("w1", "Done")
        self.wc.start("w1")
        self.wc.finish("w1")
        self.wc.register("w2", "Running")
        self.wc.start("w2")
        cleared = self.wc.clear_finished()
        self.assertEqual(cleared, 1)
        self.assertEqual(len(self.wc.list_workers()), 1)

    def test_active_count(self):
        self.wc.register("w1", "A")
        self.wc.register("w2", "B")
        self.wc.start("w1")
        self.wc.start("w2")
        self.assertEqual(self.wc.active_count(), 2)
        self.wc.finish("w1")
        self.assertEqual(self.wc.active_count(), 1)


# -- Settlement ------------------------------------------------------------

class TestSettlement(unittest.TestCase):
    def test_budget_time(self):
        b = Budget(max_seconds=10, started_at=time.time() - 9)
        self.assertTrue(b.in_settlement)
        self.assertFalse(b.exhausted)

    def test_budget_tokens(self):
        b = Budget(max_tokens=100)
        b.record_tokens(90)
        self.assertTrue(b.in_settlement)
        b.record_tokens(20)
        self.assertTrue(b.exhausted)

    def test_unlimited(self):
        b = Budget()
        self.assertFalse(b.in_settlement)
        self.assertFalse(b.exhausted)

    def test_manager(self):
        sm = SettlementManager()
        b = sm.create_budget("test-1", max_seconds=100)
        self.assertFalse(sm.should_settle("test-1"))
        self.assertFalse(sm.is_exhausted("test-1"))
        sm.record_tokens("test-1", 50)
        sm.remove("test-1")
        self.assertFalse(sm.should_settle("test-1"))


# -- Heartbeat + ConcurrencyQueue -----------------------------------------

class TestHeartbeat(unittest.TestCase):
    def test_start_stop(self):
        h = Heartbeat(interval=60)
        self.assertFalse(h.is_running)
        h.start()
        self.assertTrue(h.is_running)
        h.stop()
        self.assertFalse(h.is_running)

    def test_set_interval(self):
        h = Heartbeat()
        h.set_interval(300)
        self.assertEqual(h.interval, 300)
        h.set_interval(10)  # below minimum
        self.assertEqual(h.interval, 60)


class TestRunQueue(unittest.TestCase):
    def test_first_in_first_out_and_limit(self):
        queue = RunQueue(limit=2)
        queue.add({"target": "a"})
        queue.add({"target": "b"})
        self.assertIsNone(queue.add({"target": "c"}))
        self.assertEqual(queue.pop()["target"], "a")

    def test_remove(self):
        queue = RunQueue()
        qid = queue.add({"target": "a"})
        self.assertTrue(queue.remove(qid))
        self.assertIsNone(queue.pop())


# -- CrossTask -------------------------------------------------------------

class TestCrossTask(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ct = CrossTaskOrchestrator(self.tmp.name)

    def test_spawn_and_children(self):
        self.ct.record_spawn("parent", "child", "escalation", "deep scan")
        children = self.ct.children("parent")
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0]["child_id"], "child")

    def test_inheritance(self):
        self.ct.setup_inheritance("child", "parent")
        inh = self.ct.get_inheritance("child")
        self.assertTrue(inh["inherit_findings"])

    def test_hints(self):
        self.ct.send_hint("a1", "a2", "Check port 8080")
        hints = self.ct.hints_for("a2")
        self.assertEqual(len(hints), 1)
        self.assertIn("8080", hints[0]["hint"])


# -- DeferredTools ---------------------------------------------------------

class TestDeferredTools(unittest.TestCase):
    def test_register_and_unlock(self):
        dt = DeferredToolManager()
        dt.register_tool("newtool", {"description": "test tool"})
        self.assertTrue(dt.is_deferred("newtool"))
        schema = dt.unlock("newtool")
        self.assertTrue(dt.is_loaded("newtool"))
        self.assertFalse(dt.is_deferred("newtool"))

    def test_unlock_group(self):
        dt = DeferredToolManager()
        for t in TOOL_GROUPS.get("web_misconfig", []):
            dt.register_tool(t, {"description": f"tool {t}"})
        unlocked = dt.unlock_group("web_misconfig")
        self.assertTrue(len(unlocked) > 0)

    def test_deferred_prompt_block(self):
        dt = DeferredToolManager()
        dt.register_tool("ztool", {"description": "a deferred one"})
        block = dt.deferred_prompt_block()
        self.assertIn("ztool", block)
        self.assertIn("available-deferred-tools", block)

    def test_loaded_schemas(self):
        dt = DeferredToolManager()
        dt.register_tool("httpx", {"description": "already loaded"})
        schemas = dt.loaded_schemas()
        self.assertIn("httpx", schemas)


# -- FindingGroups ---------------------------------------------------------

class TestFindingGroups(unittest.TestCase):
    def setUp(self):
        self.findings = [
            {"severity": "high", "vulnclass": "xss", "target": "example.com", "tool": "nuclei"},
            {"severity": "medium", "vulnclass": "cors", "target": "example.com", "tool": "cors"},
            {"severity": "low", "vulnclass": "header", "target": "api.example.com", "tool": "headers"},
            {"severity": "critical", "vulnclass": "injection", "target": "example.com", "tool": "nuclei"},
        ]

    def test_by_severity(self):
        fg = FindingGroups()
        groups = fg.by_severity(self.findings)
        self.assertEqual(list(groups.keys())[0], "critical")
        self.assertEqual(len(groups["high"]), 1)

    def test_by_vuln_class(self):
        fg = FindingGroups()
        groups = fg.by_vuln_class(self.findings)
        self.assertIn("xss", groups)
        self.assertIn("injection", groups)

    def test_risk_score(self):
        fg = FindingGroups()
        score = fg.risk_score(self.findings)
        self.assertGreater(score, 0)

    def test_custom_group(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        tmp.close()
        self.addCleanup(lambda: os.unlink(tmp.name))
        fg = FindingGroups(tmp.name)
        fg.create_group("high-risk", filter_severity="high")
        result = fg.apply_group("high-risk", self.findings)
        self.assertEqual(len(result), 1)


# -- Lineage ---------------------------------------------------------------

class TestLineage(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.Lock()
        self.ls = LineageStore(self.db, self.lock)

    def test_add_and_query(self):
        self.ls.add_edge("a1", "derived_from", "finding", "f1", "intent", "i1")
        edges = self.ls.edges("a1")
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["edge_type"], "derived_from")

    def test_helpers(self):
        self.ls.derived_from("a1", "finding", "f1", "tool_call", "tc1")
        self.ls.yields("a1", "tool_call", "tc1", "fact", "fact1")
        self.ls.proves("a1", "fact", "fact1", "g1")
        self.ls.spawns("a1", "intent", "i1", "intent", "i2")
        counts = self.ls.edge_count("a1")
        self.assertEqual(counts["derived_from"], 1)
        self.assertEqual(counts["proves"], 1)

    def test_ancestors(self):
        self.ls.derived_from("a1", "finding", "f1", "intent", "i1")
        self.ls.derived_from("a1", "intent", "i1", "goal", "g1")
        ancestors = self.ls.ancestors("a1", "finding", "f1")
        self.assertTrue(len(ancestors) >= 1)


# -- PromptOverrides -------------------------------------------------------

class TestPromptOverrides(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        self.tmp.close()
        self.addCleanup(lambda: os.unlink(self.tmp.name))
        self.po = PromptOverrides(self.tmp.name)

    def test_set_and_render(self):
        self.po.set_override("orchestrate", "Target: $target, ID: $assessment_id")
        result = self.po.render_system("orchestrate", {"target": "example.com", "assessment_id": "a1"})
        self.assertIn("example.com", result)
        self.assertIn("a1", result)

    def test_fallback(self):
        result = self.po.render_system("unknown", fallback="default prompt")
        self.assertEqual(result, "default prompt")

    def test_delete(self):
        self.po.set_override("react", "test")
        self.assertTrue(self.po.delete_override("react"))
        self.assertIsNone(self.po.get_override("react"))


# -- TradecraftMemory ------------------------------------------------------

class TestTradecraft(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        self.tmp.close()
        self.addCleanup(lambda: os.unlink(self.tmp.name))
        self.tm = TradecraftMemory(self.tmp.name)

    def test_record_and_recall(self):
        self.tm.record("a1", "example.com", "approach",
                       "Used nuclei for initial scan", vuln_class="misconfig")
        mems = self.tm.recall_target("example.com")
        self.assertEqual(len(mems), 1)
        self.assertEqual(mems[0]["category"], "approach")

    def test_recall_vuln_class(self):
        self.tm.record("a1", "test.com", "pattern", "CORS check first", vuln_class="cors")
        mems = self.tm.recall_vuln_class("cors")
        self.assertEqual(len(mems), 1)

    def test_search(self):
        self.tm.record("a1", "site.com", "failure", "nmap timeout on large range")
        results = self.tm.search("timeout")
        self.assertEqual(len(results), 1)

    def test_render_for_worker(self):
        self.tm.record("a1", "site.com", "approach", "Start with headers")
        text = self.tm.render_for_worker("site.com")
        self.assertIn("site.com", text)
        self.assertIn("headers", text)

    def test_stats(self):
        self.tm.record("a1", "t1", "approach", "test")
        stats = self.tm.stats()
        self.assertEqual(stats["total_entries"], 1)


# -- TrafficCapture --------------------------------------------------------

class TestTrafficCapture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tc = TrafficCapture(
            os.path.join(self.tmp.name, "traffic.db"),
            os.path.join(self.tmp.name, "blobs"))

    def test_record_and_search(self):
        eid = self.tc.record("a1", "httpx", "GET", "http://example.com/api",
                             host="example.com", status_code=200,
                             response_body='{"ok": true}')
        self.assertGreater(eid, 0)
        results = self.tc.search("", "a1")
        self.assertEqual(len(results), 1)

    def test_fts_search(self):
        self.tc.record("a1", "headers", "GET", "http://test.com/admin",
                       response_body="admin panel found")
        results = self.tc.search("admin")
        self.assertEqual(len(results), 1)

    def test_get_exchange(self):
        eid = self.tc.record("a1", "cors", "OPTIONS", "http://t.com/api",
                             response_body="Access-Control-Allow-Origin: *")
        ex = self.tc.get(eid)
        self.assertIsNotNone(ex)
        self.assertEqual(ex["method"], "OPTIONS")

    def test_stats(self):
        self.tc.record("a1", "httpx", "GET", "http://t.com", response_body="x" * 100)
        stats = self.tc.stats("a1")
        self.assertEqual(stats["exchange_count"], 1)

    def test_cleanup(self):
        self.tc.record("a1", "httpx", "GET", "http://t.com")
        n = self.tc.cleanup("a1")
        self.assertEqual(n, 1)


# -- MCPHTTPClient ---------------------------------------------------------

class TestMCPClient(unittest.TestCase):
    def test_add_and_list(self):
        mc = MCPHTTPClient()
        mc.add_server("test", "http://localhost:9999")
        servers = mc.list_servers()
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0]["name"], "test")

    def test_remove(self):
        mc = MCPHTTPClient()
        mc.add_server("test", "http://localhost:9999")
        self.assertTrue(mc.remove_server("test"))
        self.assertEqual(len(mc.list_servers()), 0)

    def test_enable_disable(self):
        mc = MCPHTTPClient()
        mc.add_server("test", "http://localhost:9999")
        mc.disable("test")
        s = mc.get_server("test")
        self.assertFalse(s["enabled"])
        mc.enable("test")
        s = mc.get_server("test")
        self.assertTrue(s["enabled"])

    def test_call_unknown(self):
        mc = MCPHTTPClient()
        result = mc.call_any("nonexistent", {})
        self.assertIn("error", result)


# -- Playwright + ScopeSentry (import tests) --------------------------------

class TestToolImports(unittest.TestCase):
    def test_playwright_tool_importable(self):
        from sara.tools import playwright_tool
        self.assertTrue(callable(playwright_tool.run))
        self.assertEqual(playwright_tool.SCHEMA["function"]["name"], "playwright")

    def test_scopesentry_tool_importable(self):
        from sara.tools import scopesentry_tool
        self.assertTrue(callable(scopesentry_tool.run))

    def _scope(self):
        from sara.scope import Scope
        return Scope(allow_hosts={"a.com", "b.com"})

    def test_scopesentry_check(self):
        from sara.tools import scopesentry_tool
        r = scopesentry_tool.run("http://a.com", _scope=self._scope())
        self.assertIn("IN SCOPE", r.summary)
        r = scopesentry_tool.run("http://evil.com", _scope=self._scope())
        self.assertIn("OUT OF SCOPE", r.summary)

    def test_scopesentry_coverage(self):
        from sara.tools import scopesentry_tool
        r = scopesentry_tool.run("a.com", action="coverage", _scope=self._scope(), _tested=["a.com"])
        self.assertIn("1/2", r.summary)

    def test_scopesentry_model_cannot_supply_scope(self):
        from sara import tools
        args = tools.safe_args("scopesentry", {"target": "a.com", "_scope": "x", "scope_data": "{}"})
        self.assertEqual(args, {"target": "a.com"})


# -- API recon skill exists -------------------------------------------------

class TestAPIReconSkill(unittest.TestCase):
    def test_skill_loadable(self):
        from sara.skills import SkillStore
        store = SkillStore()
        body = store.load("api-recon-full")
        self.assertIn("Phase 1", body)
        self.assertIn("Phase 6", body)
        self.assertIn("Consolidation", body)
