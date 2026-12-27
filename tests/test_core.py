"""Core safety-invariant tests — stdlib unittest, no external deps.

Run from the project root:
    python3 -m unittest discover -s tests -v

These lock down the properties that make the framework safe to run: scope is
default-deny, the STOP kill-switch is honoured, the tool registry is internally
consistent, and remote LLM backends refuse to run without an explicit operator
opt-in.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sara import tools as T                       # noqa: E402
from sara.playbook import TOOL_DESC               # noqa: E402
from sara.providers import (                      # noqa: E402
    PROVIDERS, LLMError, build_llm, is_remote,
)
from sara.scope import Scope, kill_switch_engaged  # noqa: E402

DEMO_SCOPE = ROOT / "config" / "scope.demo.json"


class ScopeGate(unittest.TestCase):
    """Scope is the hard boundary: nothing runs against an un-listed host."""

    def setUp(self):
        self.scope = Scope.load(DEMO_SCOPE)  # allows 127.0.0.1 / localhost

    def test_in_scope_allowed(self):
        ok, _ = self.scope.check("127.0.0.1")
        self.assertTrue(ok)

    def test_out_of_scope_denied(self):
        for host in ("example.com", "8.8.8.8", "evil.test", "http://scanme.nmap.org"):
            ok, reason = self.scope.check(host)
            self.assertFalse(ok, f"{host} should be out of scope")
            self.assertTrue(reason, "a denial must carry a reason")

    def test_empty_target_denied(self):
        ok, _ = self.scope.check("")
        self.assertFalse(ok)


class KillSwitch(unittest.TestCase):
    def test_stop_file_halts(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(kill_switch_engaged(d))
            (Path(d) / "STOP").write_text("x")
            self.assertTrue(kill_switch_engaged(d))

    def test_stop_in_config_dir_halts(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "config").mkdir()
            (Path(d) / "config" / "STOP").write_text("x")
            self.assertTrue(kill_switch_engaged(d))


class Registry(unittest.TestCase):
    def test_schema_names_unique_and_match_registry(self):
        names = [s["function"]["name"] for s in T.schemas()]
        self.assertEqual(len(names), len(set(names)), "duplicate schema names")
        self.assertEqual(set(names), set(T.REGISTRY), "schemas and REGISTRY disagree")

    def test_every_tool_has_a_description(self):
        missing = [n for n in T.REGISTRY if not TOOL_DESC.get(n)]
        self.assertEqual(missing, [], f"tools without a description: {missing}")

    def test_every_schema_is_well_formed(self):
        for s in T.schemas():
            fn = s.get("function", {})
            self.assertEqual(s.get("type"), "function")
            self.assertTrue(fn.get("name"))
            self.assertTrue(fn.get("description"))
            self.assertEqual(fn.get("parameters", {}).get("type"), "object")

    # The agent built-ins have no tool wrapper — react.py dispatches them.
    SPECIAL = {"recall", "ask", "save_tool", "skill"}

    def test_registry_entries_are_callable(self):
        for name, entry in T.REGISTRY.items():
            run = entry[0]
            if name in self.SPECIAL:
                self.assertIsNone(run, f"{name} is a built-in and should have no run()")
            else:
                self.assertTrue(callable(run), f"{name} has no callable run()")


class RemoteLLMGate(unittest.TestCase):
    """Remote backends must refuse to run without an explicit operator opt-in."""

    def test_ollama_is_local(self):
        self.assertFalse(is_remote("ollama"))

    def test_all_non_ollama_backends_are_remote(self):
        for p in PROVIDERS:
            if p != "ollama":
                self.assertTrue(is_remote(p), f"{p} should be gated as remote")

    def test_remote_refused_without_optin(self):
        for p in (p for p in PROVIDERS if is_remote(p)):
            with self.assertRaises(LLMError) as cm:
                build_llm(p, model="x", allow_remote=False)
            self.assertIn("opt in", str(cm.exception).lower())

    def test_local_backend_builds_without_optin(self):
        # Ollama must construct with no opt-in and no network call.
        self.assertIsNotNone(build_llm("ollama", model="qwen2.5:3b"))

    def test_optin_passes_the_egress_gate(self):
        # With opt-in, the REMOTE gate no longer fires; any later error is about
        # a missing API key/model, never the egress refusal.
        try:
            build_llm("anthropic", model="claude-x", allow_remote=True, api_key="test")
        except LLMError as e:
            self.assertNotIn("opt in", str(e).lower())


class FindingValidation(unittest.TestCase):
    def test_validation_rejects_non_http_targets(self):
        from sara.validation import validate
        md, checks = validate("ftp://example.com", [])
        self.assertIn("skipped", md.lower())
        self.assertEqual(checks, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
