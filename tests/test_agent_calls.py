"""A sub-agent must not spend model calls on output nobody reads."""

import tempfile
import unittest

from sara.evidence import EvidenceLog
from sara.react import ReActAgent
from sara.scope import Scope


class _Model:
    def __init__(self):
        self.calls = []

    def chat(self, messages, tools=None):
        self.calls.append(tools is not None)
        return {"content": "FINAL REPORT: done", "tool_calls": []}


def _run(worker):
    model = _Model()
    with tempfile.TemporaryDirectory() as tmp:
        agent = ReActAgent(model, Scope(allow_hosts={"example.com"}), EvidenceLog(tmp), tmp,
                           worker=worker, min_tools_before_report=0, reflect_every=1)
        agent.run("check example.com")
    return model.calls


class ModelCalls(unittest.TestCase):
    def test_sub_agent_only_makes_action_calls(self):
        self.assertEqual(_run(worker=True), [True])

    def test_lead_agent_still_plans_and_reports(self):
        self.assertEqual(_run(worker=False), [False, True, False])


if __name__ == "__main__":
    unittest.main()
