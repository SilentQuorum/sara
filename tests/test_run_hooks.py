"""The seven operator settings have an effect on a running agent."""

import tempfile
import unittest
from pathlib import Path

from sara.constraints import ConstraintStore
from sara.evidence import EvidenceLog
from sara.guard import GuardAuditLog
from sara.hooks import RunHooks
from sara.intercept_judge import InterceptJudge
from sara.intervention import InterventionQueue
from sara.llmrecord import LLMRecorder, RecordingLLM
from sara.react import ReActAgent
from sara.scope import Scope
from sara.sources import SourceStore
from sara.triggers import TriggerStore
from sara import tools as toolpkg


class _Result:
    ok, summary, data, raw = True, "2 headers missing", {}, "raw"

    def to_model(self):
        return "[ok] 2 headers missing"


class _Model:
    """Calls one tool, then finishes. Keeps every message list it was given."""

    def __init__(self):
        self.seen = []

    def chat(self, messages, tools=None):
        self.seen.append([dict(m) for m in messages])
        if len(self.seen) == 1:
            return {"content": "look", "tool_calls": [{"function": {
                "name": "headers", "arguments": {"target": "127.0.0.1"}}}]}
        return {"content": "FINAL REPORT: done", "tool_calls": []}


class _Graph:
    def __init__(self, findings):
        self.by_run = findings

    def findings(self, run_id):
        return self.by_run.get(run_id, [])


class Hooks(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.calls = []
        original = toolpkg.REGISTRY["headers"]
        self.addCleanup(toolpkg.REGISTRY.__setitem__, "headers", original)
        toolpkg.REGISTRY["headers"] = (
            lambda **kw: self.calls.append(kw) or _Result(), original[1], original[2])
        self.guard = GuardAuditLog(self.dir)
        self.queue = InterventionQueue()
        self.judge = InterceptJudge()
        self.constraints = ConstraintStore(self.dir / "constraints.json")
        self.triggers = TriggerStore(self.dir / "triggers.json")
        self.sources = SourceStore(self.dir / "s.db")
        self.graph = _Graph({})
        self.followups = []
        self.hooks = RunHooks(lambda: "run-2", constraints=self.constraints, judge=self.judge,
                              guard=self.guard, intervention=self.queue, triggers=self.triggers,
                              sources=self.sources, graph=self.graph,
                              on_followup=self.followups.append)

    def _run(self, model=None):
        model = model or _Model()
        scope = Scope(allow_hosts={"127.0.0.1"})
        ReActAgent(model, scope, EvidenceLog(self.dir), self.dir, max_steps=3, worker=True,
                   tag="w1", hooks=self.hooks).run("Check headers on 127.0.0.1")
        return model

    def test_constraints_reach_the_model(self):
        self.constraints.add("deny", "never request /admin")
        self.assertIn("DENIED: never request /admin", self._run().seen[0][1]["content"])

    def test_allowed_call_is_audited(self):
        self._run()
        self.assertEqual(len(self.calls), 1)
        entry = self.guard.list("run-2")[0]
        self.assertEqual((entry["tool"], entry["action"]), ("headers", "allow"))
        self.assertEqual(GuardAuditLog(self.dir).list("run-2")[0]["tool"], "headers")

    def test_judge_deny_stops_the_call(self):
        self.judge.set_llm(lambda prompt: "DENY. changes the target")
        self.judge.set_enabled(True)
        self._run()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.guard.blocked()[0]["tool"], "headers")

    def test_judge_ask_without_an_operator_is_refused(self):
        self.judge.set_llm(lambda prompt: "ASK unsure")
        self.judge.set_enabled(True)
        self._run()
        self.assertEqual(self.calls, [])

    def test_judge_allow_runs_the_call(self):
        self.judge.set_llm(lambda prompt: "ALLOW: read only")
        self.judge.set_enabled(True)
        self._run()
        self.assertEqual(len(self.calls), 1)

    def test_operator_message_is_delivered_to_its_worker(self):
        self.queue.send("skip port 25")
        self.queue.send("for someone else", worker="w9")
        first = self._run().seen[0]
        self.assertIn("skip port 25", first[-1]["content"])
        self.assertNotIn("for someone else", str(first))
        self.assertEqual(len(self.queue.peek()), 1)

    def test_tool_call_trigger_steers_once(self):
        self.triggers.add("t", "on_tool_call", "steer", "also check TLS", tool_filter=["headers"])
        model = self._run()
        self.assertIn("also check TLS", str(model.seen[-1]))
        self.hooks.tool_allowed("headers")
        self.assertEqual(self.queue.peek(), [])

    def test_finding_trigger_queues_a_follow_up(self):
        self.triggers.add("t", "on_finding", "followup", "dig deeper", severity_filter="high")
        self.graph.by_run["run-2"] = [{"fp": "a", "severity": "low"}]
        self.hooks.findings_changed()
        self.assertEqual(self.followups, [])
        self.graph.by_run["run-2"].append({"fp": "b", "severity": "high"})
        self.hooks.findings_changed()
        self.hooks.findings_changed()
        self.assertEqual(self.followups, ["dig deeper"])

    def test_goal_timeout_and_interval_triggers(self):
        for event in ("on_goal_met", "on_timeout", "interval"):
            self.triggers.add(event, event, "followup", event, interval_seconds=60)
        self.hooks.messages("w1")               # not a full interval yet
        self.assertEqual(self.followups, [])
        self.hooks.started -= 61
        self.hooks.messages("w1")
        self.hooks.goal_met()
        self.hooks.timed_out()
        self.assertEqual(self.followups, ["interval", "on_goal_met", "on_timeout"])

    def test_source_findings_are_inherited(self):
        self.sources.add("run-2", "run-1")
        self.graph.by_run["run-1"] = [
            {"title": "Directory listing enabled", "severity": "medium", "target": "127.0.0.1"},
            {"title": "Ruled out", "severity": "high", "status": "false_positive"}]
        prompt = self._run().seen[0][1]["content"]
        self.assertIn("Directory listing enabled", prompt)
        self.assertNotIn("Ruled out", prompt)

    def test_model_calls_are_recorded(self):
        recorder = LLMRecorder(self.dir)
        self._run(RecordingLLM(_Model(), recorder, "stub", "m", run_id=lambda: "run-2"))
        records = recorder.list("run-2")
        self.assertEqual(len(records), 2)
        self.assertIn("[tools: headers]", records[0]["response_preview"])
        self.assertEqual(LLMRecorder(self.dir).stats()["total_calls"], 2)


if __name__ == "__main__":
    unittest.main()
