"""SQLite store tests — stdlib unittest, no external deps.

Run from the project root:
    python3 -m unittest discover -s tests -v

Locks down that the DB is a faithful drop-in for RunStore (start/finalize/
list/get), that events/findings/notes are persisted and queryable, that the
path-traversal guard holds, and that legacy runs/<id>/ folders are imported.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sara.db import Store  # noqa: E402


def _events():
    return [
        {"ts": "2026-01-01T00:00:00", "kind": "observation", "tool": "httpx",
         "target": "x", "ok": True, "summary": "status=200", "detail": "raw body"},
        {"ts": "2026-01-01T00:00:01", "kind": "observation", "tool": "nmap",
         "target": "x", "ok": False, "summary": "no ports", "detail": ""},
        {"ts": "2026-01-01T00:00:02", "kind": "plan_of_action", "count": 3},
        {"ts": "2026-01-01T00:00:03", "kind": "thought", "text": "hmm"},
    ]


class DbTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "a.db", export_dir=self.root / "runs")

    def tearDown(self):
        self.tmp.cleanup()

    def test_start_returns_safe_id_and_lists_running(self):
        rid = self.store.start("https://example.com:8443", "ollama", "qwen", "iterate")
        self.assertRegex(rid, r"^[0-9]{8}-[0-9]{6}_")
        runs = self.store.list()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["id"], rid)
        self.assertEqual(runs[0]["status"], "running")
        self.assertEqual(runs[0]["target"], "https://example.com:8443")

    def test_finalize_persists_report_events_findings_notes(self):
        rid = self.store.start("x", "ollama", "m", "iterate")
        self.store.finalize(rid, "# Report\nbody", _events(),
                            status="done", notes=["looks ok", "second note"])
        rec = self.store.get(rid)
        self.assertIsNotNone(rec)
        self.assertIn("# Report", rec["report"])
        self.assertEqual(rec["meta"]["status"], "done")
        self.assertEqual(rec["meta"]["notes"], ["looks ok", "second note"])
        # tallies: 2 observations, 1 ok, plan_of_action 3
        self.assertEqual(rec["meta"]["findings"],
                         {"observations": 2, "ok": 1, "plan_of_action": 3})
        # events round-trip in order
        evs = self.store.events(rid)
        self.assertEqual([e["kind"] for e in evs],
                         ["observation", "observation", "plan_of_action", "thought"])
        # findings = observation rows only, with detail
        fs = self.store.findings(rid)
        self.assertEqual(len(fs), 2)
        self.assertEqual(fs[0]["tool"], "httpx")
        self.assertTrue(fs[0]["ok"])
        self.assertEqual(fs[0]["detail"], "raw body")
        self.assertFalse(fs[1]["ok"])
        # notes queryable on their own
        self.assertEqual(self.store.notes(rid), ["looks ok", "second note"])

    def test_finalize_is_idempotent_no_duplicate_rows(self):
        rid = self.store.start("x", "ollama", "m", "iterate")
        self.store.finalize(rid, "r1", _events(), notes=["n"])
        self.store.finalize(rid, "r2", _events(), notes=["n"])  # e.g. a follow-up
        self.assertEqual(len(self.store.list()), 1)
        self.assertEqual(len(self.store.events(rid)), len(_events()))
        self.assertEqual(len(self.store.findings(rid)), 2)
        self.assertEqual(self.store.get(rid)["report"], "r2")

    def test_export_files_written(self):
        rid = self.store.start("x", "ollama", "m", "iterate")
        self.store.finalize(rid, "exported", _events())
        d = self.root / "runs" / rid
        self.assertTrue((d / "report.md").exists())
        self.assertTrue((d / "meta.json").exists())
        self.assertTrue((d / "events.jsonl").exists())
        self.assertEqual((d / "report.md").read_text(), "exported")

    def test_traversal_guard(self):
        self.assertIsNone(self.store.get("../../etc/passwd"))
        self.assertIsNone(self.store.get("not a valid id"))
        self.assertEqual(self.store.events("../x"), [])
        self.assertEqual(self.store.findings("../x"), [])

    def test_stats(self):
        r1 = self.store.start("x", "ollama", "m", "iterate")
        self.store.finalize(r1, "a", _events())
        s = self.store.stats()
        self.assertEqual(s["assessments"], 1)
        self.assertEqual(s["observations"], 2)
        self.assertEqual(s["findings"], 2)

    def test_imports_legacy_run_folders(self):
        # a pre-existing runs/<id>/ folder, as written before the DB existed
        rid = "20260101-120000_legacy.example"
        d = self.root / "legacy_runs" / rid
        d.mkdir(parents=True)
        (d / "meta.json").write_text(json.dumps({
            "id": rid, "target": "legacy.example", "provider": "ollama",
            "model": "m", "mode": "iterate", "started": "2026-01-01T12:00:00",
            "ended": "2026-01-01T12:05:00", "status": "done", "notes": ["old"]}))
        (d / "report.md").write_text("legacy report")
        with (d / "events.jsonl").open("w") as f:
            for e in _events():
                f.write(json.dumps(e) + "\n")
        # a fresh Store pointed at that export dir should pull it in
        store2 = Store(self.root / "b.db", export_dir=self.root / "legacy_runs")
        rec = store2.get(rid)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["report"], "legacy report")
        self.assertEqual(rec["meta"]["notes"], ["old"])
        self.assertEqual(len(store2.findings(rid)), 2)
        # importing again (another restart) must not duplicate
        store3 = Store(self.root / "b.db", export_dir=self.root / "legacy_runs")
        self.assertEqual(len(store3.list()), 1)


if __name__ == "__main__":
    unittest.main()
