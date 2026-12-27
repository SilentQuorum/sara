"""Tests for templates, triggers, judging, constraints and related features."""

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path


class TestTemplateStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.templates import TemplateStore
        self.store = TemplateStore(Path(self.td) / "templates.json")

    def test_add_list_get(self):
        t = self.store.add("Web Scan", description="Full web scan", target="example.com",
                           objective="Enumerate all services", provider="ollama", mode="orchestrate")
        self.assertEqual(t["name"], "Web Scan")
        self.assertEqual(len(self.store.list()), 1)
        self.assertIsNotNone(self.store.get(t["id"]))

    def test_update(self):
        t = self.store.add("Test", target="x.com")
        updated = self.store.update(t["id"], target="y.com")
        self.assertEqual(updated["target"], "y.com")

    def test_remove(self):
        t = self.store.add("Temp")
        self.assertTrue(self.store.remove(t["id"]))
        self.assertEqual(len(self.store.list()), 0)

    def test_to_run_params(self):
        t = self.store.add("Run", target="a.com", provider="ollama", mode="iterate")
        params = self.store.to_run_params(t["id"])
        self.assertEqual(params["target"], "a.com")
        self.assertEqual(params["mode"], "iterate")

    def test_to_run_params_override(self):
        t = self.store.add("Run", target="a.com")
        params = self.store.to_run_params(t["id"], {"target": "b.com"})
        self.assertEqual(params["target"], "b.com")

    def test_name_validation(self):
        with self.assertRaises(ValueError):
            self.store.add("")


class TestTriggerStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.triggers import TriggerStore
        self.store = TriggerStore(Path(self.td) / "triggers.json")

    def test_add_list(self):
        t = self.store.add("On finding", "on_finding", action_text="Investigate deeper")
        self.assertEqual(t["event"], "on_finding")
        self.assertEqual(len(self.store.list()), 1)

    def test_check_finding(self):
        self.store.add("Alert", "on_finding", severity_filter="high,critical")
        fired = self.store.check_finding({"severity": "high"})
        self.assertEqual(len(fired), 1)
        not_fired = self.store.check_finding({"severity": "info"})
        self.assertEqual(len(not_fired), 0)

    def test_check_tool_call(self):
        self.store.add("Nmap watch", "on_tool_call", tool_filter=["nmap"])
        self.assertEqual(len(self.store.check_tool_call("nmap")), 1)
        self.assertEqual(len(self.store.check_tool_call("dns")), 0)

    def test_interval(self):
        self.store.add("Tick", "interval", interval_seconds=60)
        due = self.store.check_intervals()
        self.assertEqual(len(due), 1)

    def test_toggle(self):
        t = self.store.add("Toggle me", "on_finding")
        self.assertTrue(self.store.set_enabled(t["id"], False))
        self.assertEqual(len(self.store.check_finding({"severity": "high"})), 0)

    def test_remove(self):
        t = self.store.add("Remove me", "on_finding")
        self.assertTrue(self.store.remove(t["id"]))
        self.assertEqual(len(self.store.list()), 0)

    def test_invalid_event(self):
        with self.assertRaises(ValueError):
            self.store.add("Bad", "invalid_event")


class TestInterceptJudge(unittest.TestCase):
    def test_disabled(self):
        from sara.intercept_judge import InterceptJudge
        judge = InterceptJudge(enabled=False)
        result = judge.judge("nmap", '{"target": "x.com"}')
        self.assertEqual(result["decision"], "allow")
        self.assertFalse(result["judged"])

    def test_with_llm(self):
        from sara.intercept_judge import InterceptJudge
        judge = InterceptJudge(llm_fn=lambda p: "ALLOW safe read", enabled=True)
        result = judge.judge("dns", '{"host": "x.com"}')
        self.assertEqual(result["decision"], "allow")
        self.assertTrue(result["judged"])

    def test_deny(self):
        from sara.intercept_judge import InterceptJudge
        judge = InterceptJudge(llm_fn=lambda p: "DENY destructive", enabled=True)
        result = judge.judge("exploit", '{"payload": "..."}')
        self.assertEqual(result["decision"], "deny")

    def test_unparseable(self):
        from sara.intercept_judge import InterceptJudge
        judge = InterceptJudge(llm_fn=lambda p: "maybe", enabled=True)
        result = judge.judge("unknown", "{}")
        self.assertEqual(result["decision"], "ask")

    def test_error(self):
        from sara.intercept_judge import InterceptJudge
        def boom(p): raise RuntimeError("fail")
        judge = InterceptJudge(llm_fn=boom, enabled=True)
        result = judge.judge("test", "{}")
        self.assertEqual(result["decision"], "ask")

    def test_log(self):
        from sara.intercept_judge import InterceptJudge
        judge = InterceptJudge(llm_fn=lambda p: "ALLOW ok", enabled=True)
        judge.judge("dns", "{}")
        self.assertEqual(len(judge.log()), 1)


class TestConstraintStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.constraints import ConstraintStore
        self.store = ConstraintStore(Path(self.td) / "constraints.json")

    def test_add_list(self):
        self.store.add("allow", "Only scan port 80 and 443")
        self.store.add("deny", "Do not scan internal networks")
        lst = self.store.list()
        self.assertEqual(len(lst), 2)
        self.assertEqual(lst[0]["kind"], "allow")
        self.assertEqual(lst[1]["kind"], "deny")

    def test_to_prompt_block(self):
        self.store.add("allow", "Scan web services")
        self.store.add("deny", "No brute force")
        block = self.store.to_prompt_block()
        self.assertIn("ALLOWED", block)
        self.assertIn("DENIED", block)

    def test_remove(self):
        self.store.add("allow", "Test constraint")
        self.assertTrue(self.store.remove("Test constraint"))
        self.assertEqual(len(self.store.list()), 0)

    def test_clear(self):
        self.store.add("allow", "A")
        self.store.add("deny", "B")
        self.assertEqual(self.store.clear(), 2)

    def test_invalid_kind(self):
        with self.assertRaises(ValueError):
            self.store.add("maybe", "text")


class TestCategoryStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.categories import CategoryStore
        self.store = CategoryStore(Path(self.td) / "categories.json")

    def test_add_list(self):
        c = self.store.add("Web App", description="Web application assessments")
        self.assertEqual(c["name"], "Web App")
        self.assertEqual(len(self.store.list()), 1)

    def test_duplicate(self):
        self.store.add("Infra")
        with self.assertRaises(ValueError):
            self.store.add("Infra")

    def test_update(self):
        c = self.store.add("Old")
        updated = self.store.update(c["id"], name="New")
        self.assertEqual(updated["name"], "New")

    def test_remove(self):
        c = self.store.add("Temp")
        self.assertTrue(self.store.remove(c["id"]))

    def test_batch(self):
        added = self.store.batch_add(["A", "B", "C"])
        self.assertEqual(len(added), 3)


class TestLLMRecorder(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.llmrecord import LLMRecorder
        self.rec = LLMRecorder(self.td)

    def test_record_list(self):
        self.rec.record("gpt-4", "prompt", "response", tokens_in=10, tokens_out=20)
        recs = self.rec.list()
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["model"], "gpt-4")

    def test_disabled(self):
        self.rec.set_enabled(False)
        self.assertIsNone(self.rec.record("m", "p", "r"))
        self.assertEqual(len(self.rec.list()), 0)

    def test_stats(self):
        self.rec.record("m", "p", "r", tokens_in=5, tokens_out=10)
        self.rec.record("m", "p", "r", tokens_in=15, tokens_out=20, error="fail")
        s = self.rec.stats()
        self.assertEqual(s["total_calls"], 2)
        self.assertEqual(s["tokens_in"], 20)
        self.assertEqual(s["errors"], 1)

    def test_filter_by_assessment(self):
        self.rec.record("m", "p", "r", assessment_id="run1")
        self.rec.record("m", "p", "r", assessment_id="run2")
        self.assertEqual(len(self.rec.list("run1")), 1)


class TestGuardAuditLog(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.guard import GuardAuditLog
        self.log = GuardAuditLog(self.td)

    def test_log_list(self):
        self.log.log_decision("nmap", "x.com", "allow", "in scope")
        self.log.log_decision("exploit", "x.com", "block", "not allowed")
        entries = self.log.list()
        self.assertEqual(len(entries), 2)

    def test_filter_action(self):
        self.log.log_decision("nmap", "x.com", "allow")
        self.log.log_decision("exploit", "x.com", "block")
        self.assertEqual(len(self.log.list(action="block")), 1)

    def test_blocked(self):
        self.log.log_decision("exploit", "x.com", "block", "denied")
        self.assertEqual(len(self.log.blocked()), 1)

    def test_stats(self):
        self.log.log_decision("a", "b", "allow")
        self.log.log_decision("c", "d", "block")
        s = self.log.stats()
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["by_action"]["allow"], 1)


class TestArchiveStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.db import Store
        self.db = Store(Path(self.td) / "test.db")
        from sara.archives import ArchiveStore
        self.archives = ArchiveStore(Path(self.td) / "archives", db_store=self.db)

    def test_archive_list_remove(self):
        rid = self.db.start("example.com", "ollama", "", "simple")
        self.db.finalize(rid, "# Report", [{"kind": "observation", "tool": "nmap",
                         "target": "example.com", "ok": False, "summary": "open port",
                         "detail": "port 80", "ts": "now"}])
        result = self.archives.archive(rid)
        self.assertIn("sha256", result)
        self.assertEqual(len(self.archives.list()), 1)
        self.assertTrue(self.archives.remove(result["archive"]))

    def test_not_found(self):
        with self.assertRaises(ValueError):
            self.archives.archive("nonexistent")


class TestInterventionQueue(unittest.TestCase):
    def test_send_consume(self):
        from sara.intervention import InterventionQueue
        q = InterventionQueue()
        msg = q.send("Focus on port 443")
        self.assertFalse(msg["delivered"])
        self.assertEqual(q.pending_count(), 1)
        consumed = q.consume()
        self.assertEqual(len(consumed), 1)
        self.assertTrue(consumed[0]["delivered"])
        self.assertEqual(q.pending_count(), 0)

    def test_history(self):
        from sara.intervention import InterventionQueue
        q = InterventionQueue()
        q.send("msg1")
        q.consume()
        q.send("msg2")
        h = q.history()
        self.assertEqual(len(h), 2)

    def test_clear(self):
        from sara.intervention import InterventionQueue
        q = InterventionQueue()
        q.send("a")
        q.send("b")
        self.assertEqual(q.clear(), 2)

    def test_empty_text(self):
        from sara.intervention import InterventionQueue
        q = InterventionQueue()
        with self.assertRaises(ValueError):
            q.send("")


class TestSourceStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.sources import SourceStore
        self.store = SourceStore(Path(self.td) / "test.db")

    def test_add_parents_children(self):
        self.store.add("run-2", "run-1", "followup")
        parents = self.store.parents("run-2")
        self.assertEqual(len(parents), 1)
        self.assertEqual(parents[0]["parent_id"], "run-1")
        children = self.store.children("run-1")
        self.assertEqual(len(children), 1)

    def test_remove(self):
        self.store.add("c", "p")
        self.assertTrue(self.store.remove("c", "p"))
        self.assertEqual(len(self.store.list_all()), 0)

    def test_relations(self):
        for r in ("followup", "derivative", "retest", "escalation"):
            self.store.add(f"c-{r}", "p1", r)
        self.assertEqual(len(self.store.list_all()), 4)


class TestFindingNoteStore(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        from sara.findingnotes import FindingNoteStore
        self.store = FindingNoteStore(Path(self.td) / "test.db")

    def test_add_for_finding(self):
        n = self.store.add(1, "Needs follow-up with client")
        self.assertEqual(n["finding_id"], 1)
        notes = self.store.for_finding(1)
        self.assertEqual(len(notes), 1)

    def test_update(self):
        n = self.store.add(1, "original")
        updated = self.store.update(n["id"], "updated text")
        self.assertEqual(updated["text"], "updated text")

    def test_remove(self):
        n = self.store.add(1, "temp")
        self.assertTrue(self.store.remove(n["id"]))
        self.assertEqual(len(self.store.for_finding(1)), 0)

    def test_recent(self):
        self.store.add(1, "note 1")
        self.store.add(2, "note 2")
        self.assertEqual(len(self.store.recent()), 2)


class TestReportGenerator(unittest.TestCase):
    def test_markdown(self):
        from sara.report import ReportGenerator
        gen = ReportGenerator()
        report = gen.generate(target="example.com")
        self.assertIn("Penetration Test Report", report)

    def test_summary(self):
        from sara.report import ReportGenerator
        gen = ReportGenerator()
        report = gen.generate(target="example.com", format="summary")
        self.assertIn("Assessment Summary", report)

    def test_csv(self):
        from sara.report import ReportGenerator
        gen = ReportGenerator()
        report = gen.generate(format="csv")
        self.assertIn("severity", report)


if __name__ == "__main__":
    unittest.main()
