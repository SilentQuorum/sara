"""Priority-ordered intercept rules on top of Policy's plain per-tool mode."""

import tempfile
import unittest
from pathlib import Path

from sara.policy import Policy


class InterceptRules(unittest.TestCase):
    def test_no_rules_falls_back_to_plain_tool_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            p.set_tool("nuclei", "ask")
            action, reason, rule_id = p.evaluate("nuclei", "example.com")
            self.assertEqual(action, "ask")
            self.assertIsNone(rule_id)

    def test_highest_priority_rule_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            p.add_intercept("nuclei", "*", "deny", reason="low prio", priority=1)
            high = p.add_intercept("nuclei", "staging\\.", "ask", reason="staging needs approval", priority=10)
            action, reason, rule_id = p.evaluate("nuclei", "staging.example.com")
            self.assertEqual(action, "ask")
            self.assertEqual(rule_id, high["id"])
            self.assertEqual(reason, "staging needs approval")

    def test_target_pattern_must_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            p.add_intercept("nuclei", "staging\\.", "deny", priority=5)
            action, _reason, rule_id = p.evaluate("nuclei", "prod.example.com")
            self.assertEqual(action, "allow")   # no rule matched, no plain mode set either
            self.assertIsNone(rule_id)

    def test_wildcard_matches_any_tool_or_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            p.add_intercept("*", "*", "ask", reason="blanket caution", priority=0)
            action, reason, _id = p.evaluate("httpx", "anything.example.com")
            self.assertEqual(action, "ask")
            self.assertEqual(reason, "blanket caution")

    def test_disabled_rule_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            rule = p.add_intercept("nuclei", "*", "deny", priority=5)
            p.set_intercept_enabled(rule["id"], False)
            action, _reason, rule_id = p.evaluate("nuclei", "example.com")
            self.assertEqual(action, "allow")
            self.assertIsNone(rule_id)

    def test_remove_intercept(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            rule = p.add_intercept("nuclei", "*", "deny", priority=5)
            self.assertTrue(p.remove_intercept(rule["id"]))
            self.assertFalse(p.remove_intercept(rule["id"]))  # already gone
            action, _reason, rule_id = p.evaluate("nuclei", "example.com")
            self.assertEqual(action, "allow")

    def test_bad_regex_is_rejected_not_silently_weakened(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            for bad in ("[invalid(regex", "*.example.com"):
                with self.assertRaises(ValueError):
                    p.add_intercept("*", bad, "deny", priority=5)
            self.assertEqual(p.list_intercepts(), [])

    def test_corrupt_rule_on_disk_stops_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text('{"intercepts": [{"id": "x", "action": "deny", "priority": 1, "target_pattern": "*.x"}]}')
            with self.assertRaises(ValueError):
                Policy(path)

    def test_invalid_action_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Policy(Path(tmp) / "policy.json")
            with self.assertRaises(ValueError):
                p.add_intercept("*", "*", "not-a-mode")

    def test_persists_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            p = Policy(path)
            p.add_intercept("nmap", "*", "ask", reason="careful with nmap", priority=3)
            p2 = Policy(path)
            self.assertEqual(len(p2.list_intercepts()), 1)
            self.assertEqual(p2.list_intercepts()[0]["reason"], "careful with nmap")

    def test_priority_order_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            p = Policy(path)
            p.add_intercept("a", "*", "allow", priority=1)
            p.add_intercept("b", "*", "allow", priority=9)
            p.add_intercept("c", "*", "allow", priority=5)
            p2 = Policy(path)
            prios = [r["priority"] for r in p2.list_intercepts()]
            self.assertEqual(prios, sorted(prios, reverse=True))


if __name__ == "__main__":
    unittest.main()
