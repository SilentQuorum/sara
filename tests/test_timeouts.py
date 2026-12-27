"""A scanner cut off at its time limit keeps its results and says so."""
import sys
import tempfile
import unittest
from unittest import mock

from sara.evidence import EvidenceLog
from sara.react import ReActAgent
from sara.scope import Scope
from sara.tools import nuclei_tool
from sara.tools.base import TIMED_OUT, run_cmd

HIT = '{"template-id":"git-config","info":{"name":"Git","severity":"medium"},"matched-at":"x"}'
SLOW = [sys.executable, "-c", f"import time; print({HIT!r}, flush=True); time.sleep(30)"]


class TimeoutTests(unittest.TestCase):
    def test_run_cmd_keeps_partial_output(self):
        rc, out, err = run_cmd(SLOW, timeout=1)
        self.assertEqual((rc, out.strip()), (TIMED_OUT, HIT))
        self.assertIn("timeout after 1s", err)

    def test_partial_findings_are_kept_flagged_and_not_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = mock.Mock(**{"get.return_value": None})
            agent = ReActAgent(None, Scope(allow_hosts={"127.0.0.1"}), EvidenceLog(tmp), tmp, tool_cache=cache)
            agent._seen, agent._obs = set(), []
            with mock.patch.object(nuclei_tool, "binary_available", return_value=True), \
                 mock.patch.object(nuclei_tool, "run_cmd", lambda argv, timeout: run_cmd(SLOW, timeout=1)):
                text = agent._exec("nuclei", {"target": "http://127.0.0.1"})
        self.assertIn("INCOMPLETE", text)
        self.assertIn("1 finding(s)", agent._obs[0]["summary"])
        cache.set.assert_not_called()


if __name__ == "__main__":
    unittest.main()
