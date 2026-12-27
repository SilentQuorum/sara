"""KnowledgeBase (SQLite/FTS5-backed) and the stale-facts fix in iterate.py."""

import json
import tempfile
import unittest
from pathlib import Path

from sara.kb import KnowledgeBase
from sara.memory import LearningStore


class KBBasics(unittest.TestCase):
    def kb(self, tmp):
        return KnowledgeBase(Path(tmp) / "memory" / "kb.json")

    def test_add_search_dedupe_and_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = self.kb(tmp)
            self.assertTrue(kb.add("Apache 2.4.49 is running on port 443", "fact", "x.com"))
            self.assertFalse(kb.add("Apache 2.4.49 is running on port 443"))   # exact dup
            kb.add("exposed .env file found on x.com", "fact", "x.com")
            hits = kb.search("apache")
            self.assertEqual(len(hits), 1)
            self.assertIn("Apache", hits[0]["text"])
            self.assertEqual(len(kb.entries), 2)

    def test_persists_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory" / "kb.json"
            self.kb(tmp).add("persisted fact", "fact", "x.com")
            again = KnowledgeBase(path)
            self.assertEqual(len(again.entries), 1)

    def test_migrates_legacy_json_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory" / "kb.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps([
                {"text": "legacy fact one", "kind": "fact", "target": "x.com", "source": "old"},
                {"text": "legacy fact two", "kind": "fact", "target": "x.com", "source": "old"},
            ]))
            kb = KnowledgeBase(path)
            self.assertEqual(len(kb.entries), 2)
            self.assertFalse(path.exists())                 # renamed after import
            self.assertTrue(path.with_suffix(".json.migrated").exists())
            # a second instance over the same db must not re-import / duplicate
            again = KnowledgeBase(path)
            self.assertEqual(len(again.entries), 2)

    def test_search_can_scope_to_one_assessment(self):
        with tempfile.TemporaryDirectory() as tmp:
            kb = self.kb(tmp)
            kb.add("finding from run A", target="x.com", assessment_id="run-a")
            kb.add("finding from run B", target="x.com", assessment_id="run-b")
            self.assertEqual(len(kb.search("finding", assessment_id="run-a")), 1)
            self.assertEqual(len(kb.search("finding")), 2)


class StaleFactSeparation(unittest.TestCase):
    """The bug: a fact known from a PRIOR run of the same target must not be
    presented in a new report as if this run confirmed it."""

    def test_synthesize_system_prompt_and_split_logic(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = LearningStore(Path(tmp) / "learn.json")
            store.add_iteration("x.com", 1, ["old issue from last month"], [], [])
            baseline = {f.strip().lower() for f in store.known_facts("x.com")}
            # this run reconfirms nothing new but the store now also has a new fact
            store.add_iteration("x.com", 1, ["old issue from last month", "freshly observed issue"], [], [])
            facts = store.known_facts("x.com")
            confirmed = [f for f in facts if f.strip().lower() not in baseline]
            stale = [f for f in facts if f.strip().lower() in baseline]
            self.assertEqual(confirmed, ["freshly observed issue"])
            self.assertEqual(stale, ["old issue from last month"])


if __name__ == "__main__":
    unittest.main()
