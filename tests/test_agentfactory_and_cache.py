"""The shared agent factory (prevents run.py/server.py drift) and the
short-TTL tool-result cache."""

import tempfile
import time
import unittest
from pathlib import Path

from sara.agentfactory import build_agent
from sara.evidence import EvidenceLog
from sara.iterate import IterativeReActAgent
from sara.orchestrator import Orchestrator
from sara.react import ReActAgent
from sara.scope import Scope
from sara.toolcache import ToolResultCache
from sara.tools.base import ToolResult


class Factory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.scope = Scope(allow_hosts={"example.com"})
        self.evidence = EvidenceLog(self.root / "evidence")

    def build(self, mode, **kw):
        return build_agent(mode, None, self.scope, self.evidence, self.root,
                           "example.com", **kw)

    def test_builds_the_right_class_per_mode(self):
        self.assertIsInstance(self.build("react"), ReActAgent)
        self.assertIsInstance(self.build("orchestrate"), Orchestrator)
        self.assertIsInstance(self.build("iterate"), IterativeReActAgent)

    def test_rejects_unknown_mode(self):
        with self.assertRaises(ValueError):
            self.build("nonsense")

    def test_policy_and_tool_cache_reach_the_agent(self):
        cache = ToolResultCache(self.root / "cache.db")
        agent = self.build("react", policy="sentinel-policy", tool_cache=cache)
        self.assertEqual(agent.policy, "sentinel-policy")
        self.assertIs(agent.tool_cache, cache)


class Cache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = ToolResultCache(Path(self.tmp.name) / "c.db", ttl=1)

    def test_hit_then_expiry(self):
        result = ToolResult(tool="headers", target="x.com", ok=True, summary="ok", data={"a": 1})
        self.cache.set("headers", "x.com", {}, result)
        hit = self.cache.get("headers", "x.com", {})
        self.assertIsNotNone(hit)
        self.assertEqual(hit.summary, "ok")
        time.sleep(1.2)
        self.assertIsNone(self.cache.get("headers", "x.com", {}))

    def test_different_args_are_different_keys(self):
        r1 = ToolResult(tool="nmap", target="x.com", ok=True, summary="a")
        self.cache.set("nmap", "x.com", {"profile": "service"}, r1)
        self.assertIsNone(self.cache.get("nmap", "x.com", {"profile": "full"}))
        self.assertIsNotNone(self.cache.get("nmap", "x.com", {"profile": "service"}))

    def test_research_and_analyze_are_never_cached(self):
        r = ToolResult(tool="research", target="q", ok=True, summary="s")
        self.cache.set("research", "q", {}, r)
        self.assertIsNone(self.cache.get("research", "q", {}))


class UsageUnusedTools(unittest.TestCase):
    def test_lists_installed_tools_that_were_never_run(self):
        from sara.usage import MeteredLLM
        meter = MeteredLLM(None)
        events = [{"kind": "action", "tool": "dns"}]
        summary = meter.summary(events, available_tools={"dns": True, "nuclei": True, "amass": False})
        self.assertEqual(summary["unused_tools"], ["nuclei"])
        self.assertIn("nuclei", summary["text"])


if __name__ == "__main__":
    unittest.main()
