"""Exposure findings, triage, export, tool approval and engagement rules."""

import os
import tempfile
import threading
import time
import unittest

from sara.evidence import EvidenceLog
from sara.export import export
from sara.exposure import derive, report_section
from sara.graph import GraphStore
from sara.live import LiveSession
from sara.policy import Policy
from sara.react import ReActAgent
from sara.scope import Scope
from sara.tools.base import ToolResult

TARGET = "http://127.0.0.1:8000"


def app_observation():
    res = ToolResult("app", TARGET, True, "2 interesting path(s)", data={"info_disclosure": [
        {"path": "/.env", "status": 200}, {"path": "/backup.zip", "status": 200},
        {"path": "/.git/HEAD", "status": 403}]})
    return {"kind": "observation", "ok": True, "tool": "app", "target": TARGET,
            "summary": res.summary, "detail": res.to_model()[:4500]}


class Exposure(unittest.TestCase):
    def test_every_served_file_becomes_a_finding(self):
        titles = {f["title"] for f in derive(app_observation())}
        self.assertEqual(titles, {"Exposed /.env", "Exposed /backup.zip"})
        self.assertIn("/backup.zip", report_section([app_observation()]))


class Triage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.graph = GraphStore(os.path.join(tmp.name, "g.db"))

    def build(self, rid):
        self.graph.build_from_events(rid, TARGET, "check", [app_observation(), app_observation()])
        return self.graph.findings(rid)

    def test_decision_survives_rebuild_and_later_assessments(self):
        first = self.build("20260101-000000_x")
        self.assertEqual(len(first), 2)                        # no duplicates
        env = next(f for f in first if f["title"] == "Exposed /.env")
        self.assertTrue(self.graph.set_finding_status(env["id"], "false_positive", "test file"))
        for rid in ("20260101-000000_x", "20260102-000000_x"):
            status = {f["title"]: f["status"] for f in self.build(rid)}
            self.assertEqual(status, {"Exposed /.env": "false_positive",
                                      "Exposed /backup.zip": "pending"})

    def test_bad_status_and_unknown_id(self):
        with self.assertRaises(ValueError):
            self.graph.set_finding_status(1, "gone")
        self.assertFalse(self.graph.set_finding_status(999, "resolved"))

    def test_csv_export_neutralises_formulas(self):
        body = export([{"title": "=HYPERLINK(1)", "severity": "low"}], "csv")[0].decode()
        self.assertIn("'=HYPERLINK(1)", body)
        with self.assertRaises(ValueError):
            export([], "xlsx")


class Approval(unittest.TestCase):
    def agent(self, policy, live):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        agent = ReActAgent(None, Scope(allow_hosts={"example.com"}), EvidenceLog(tmp.name),
                           tmp.name, policy=policy, live=live)
        return agent

    def policy(self, mode):
        policy = Policy(timeout=5)
        policy.set_tool("headers", mode)
        return policy

    def test_deny_and_unattended_ask_refuse(self):
        for mode in ("deny", "ask"):
            agent = self.agent(self.policy(mode), None)
            self.assertIn("[REFUSED]", agent._blocked_by_policy("headers", {"target": "example.com"}))

    def test_operator_decision_is_honoured(self):
        for allow in (True, False):
            live = LiveSession()
            agent = self.agent(self.policy("ask"), live)

            def decide():
                while not live.approvals:
                    time.sleep(0.01)
                live.decide_approval(next(iter(live.approvals)), allow)

            threading.Thread(target=decide, daemon=True).start()
            refusal = agent._blocked_by_policy("headers", {"target": "example.com"})
            self.assertEqual(refusal == "", allow)
            self.assertFalse(live.approvals)

    def test_halt_means_no(self):
        live = LiveSession()
        live.signal_stop()
        self.assertFalse(live.request_approval("headers", "example.com", timeout=5))

    def test_policy_persists_and_rules_reach_the_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "policy.json")
            first = Policy(path)
            first.set_tool("nmap", "deny")
            first.set_rules(["Leave /payments alone", "  "])
            again = Policy(path)
            self.assertEqual(again.mode("nmap"), "deny")
            self.assertIn("Leave /payments alone", again.prompt_block())


if __name__ == "__main__":
    unittest.main()
