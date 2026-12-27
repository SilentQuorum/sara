"""Operator-only scheduled re-assessments, and the findings diff view."""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sara.db import Store
from sara.graph import GraphStore, _service_of
from sara.scheduler import Scheduler


def app_obs(target, path="/.env"):
    return {"kind": "observation", "ok": True, "tool": "app", "target": target,
           "summary": "1 interesting path(s)",
           "detail": '{"info_disclosure":[{"path":"%s","status":200}]}' % path}


class SchedulerBasics(unittest.TestCase):
    def new(self, run_params_fn=None, launch_fn=None, is_running=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Scheduler(Path(tmp.name) / "schedule.json",
                         run_params_fn=run_params_fn or (lambda p: p),
                         launch_fn=launch_fn or (lambda p: True),
                         is_running_fn=lambda: is_running)

    def test_add_list_remove_toggle(self):
        sch = self.new()
        job = sch.add({"target": "x.com"}, interval_hours=6)
        self.assertEqual(len(sch.list()), 1)
        self.assertTrue(sch.set_enabled(job["id"], False))
        self.assertFalse(sch.list()[0]["enabled"])
        self.assertTrue(sch.remove(job["id"]))
        self.assertEqual(sch.list(), [])

    def test_tick_fires_a_due_job_and_reschedules(self):
        fired = []
        sch = self.new(launch_fn=lambda p: fired.append(p) or True)
        job = sch.add({"target": "x.com"}, interval_hours=6)
        sch.tick()
        self.assertEqual(fired, [{"target": "x.com"}])
        self.assertEqual(sch.list()[0]["last_result"], "started")
        next_run = datetime.fromisoformat(sch.list()[0]["next_run"])
        self.assertGreater(next_run, datetime.now(timezone.utc) + timedelta(hours=5))

    def test_tick_skips_while_a_run_is_active_and_retries_soon(self):
        sch = self.new(is_running=True)
        sch.add({"target": "x.com"}, interval_hours=6)
        sch.tick()
        self.assertIsNone(sch.list()[0]["last_run"])   # never fired

    def test_scope_rejection_disables_the_job_instead_of_looping_forever(self):
        def reject(p):
            raise ValueError("out of scope")
        sch = self.new(run_params_fn=reject)
        sch.add({"target": "not-in-scope.example"})
        sch.tick()
        job = sch.list()[0]
        self.assertFalse(job["enabled"])
        self.assertIn("out of scope", job["last_result"])

    def test_only_due_jobs_fire(self):
        fired = []
        sch = self.new(launch_fn=lambda p: fired.append(p) or True)
        sch.add({"target": "x.com"})
        sch.jobs[0]["next_run"] = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        sch.tick()
        self.assertEqual(fired, [])


class FindingsDiff(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.graph = GraphStore(Path(tmp.name) / "g.db")

    def test_new_resolved_and_unchanged(self):
        target = "http://127.0.0.1:8000"
        self.graph.build_from_events("20260101-000000_a", target, "check",
                                     [app_obs(target, "/.env"), app_obs(target, "/backup.zip")])
        env_id = next(f["id"] for f in self.graph.findings("20260101-000000_a")
                     if f["title"] == "Exposed /.env")
        self.graph.set_finding_status(env_id, "resolved")   # operator fixed it between runs

        self.graph.build_from_events("20260102-000000_a", target, "check",
                                     [app_obs(target, "/backup.zip"), app_obs(target, "/phpinfo.php")])

        diff = self.graph.diff("20260101-000000_a", "20260102-000000_a")
        self.assertEqual({f["title"] for f in diff["new"]}, {"Exposed /phpinfo.php"})
        self.assertEqual({f["title"] for f in diff["resolved"]}, {"Exposed /.env"})
        self.assertEqual({f["title"] for f in diff["unchanged"]}, {"Exposed /backup.zip"})
        # a status set on the older assessment is for the SAME host, so the
        # fingerprint must carry across the rebuild on the newer assessment
        unchanged_backup = next(f for f in diff["unchanged"] if f["title"] == "Exposed /backup.zip")
        self.assertEqual(unchanged_backup["status"], "pending")


class MergedFindings(unittest.TestCase):
    A, B = "20260101-000000_a", "20260102-000000_a"
    ONE, TWO = "http://127.0.0.1:8000", "http://127.0.0.1:9000"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "g.db"
        self.graph = GraphStore(self.path)

    def cve(self, count):
        return {"kind": "cve", "query": "Apache 2.4.49", "count": count, "top": []}

    def test_a_repeat_is_listed_once_with_its_history(self):
        for run in (self.A, self.B):
            self.graph.build_from_events(run, self.ONE, "check", [app_obs(self.ONE)])
        (found,) = self.graph.findings()
        self.assertEqual(found["assessments"], [self.B, self.A])
        self.assertEqual((found["target"], found["confirmed_count"]), ("127.0.0.1:8000", 2))
        self.assertLess(found["first_seen"], found["last_seen"])
        self.assertEqual(sum(self.graph.findings_by_severity().values()), 1)
        self.assertEqual(len(self.graph.findings(self.A)), 1)      # each run keeps its own
        self.graph.set_finding_status(found["id"], "resolved", "patched")
        self.assertEqual(self.graph.findings(self.A)[0]["status"], "resolved")

    def test_other_targets_stay_separate(self):
        self.graph.build_from_events(self.A, self.ONE, "check", [app_obs(self.ONE)])
        self.graph.build_from_events(self.B, self.TWO, "check", [app_obs(self.TWO)])
        self.assertEqual({f["target"] for f in self.graph.findings()},
                         {"127.0.0.1:8000", "127.0.0.1:9000"})

    def test_only_a_resolved_finding_reopens(self):
        def scan(run):
            self.graph.build_from_events(run, self.ONE, "check", [app_obs(self.ONE)])
            return self.graph.findings()[0]
        found = scan(self.A)
        self.graph.set_finding_status(found["id"], "resolved", "patched")
        found = scan(self.A)                          # rebuilding the same run is not a new sighting
        self.assertEqual((found["status"], found["reopened"]), ("resolved", ""))
        found = scan(self.B)
        self.assertEqual((found["status"], found["note"]), ("pending", "patched"))
        self.assertTrue(found["reopened"])
        for n, status in enumerate(("risk_accepted", "false_positive", "ignored", "duplicate",
                                    "confirmed", "in_progress")):
            self.graph.set_finding_status(found["id"], status)
            found = scan(f"2026020{n + 1}-000000_a")
            self.assertEqual((found["status"], found["reopened"]), (status, ""))

    def test_two_ports_of_one_host_stay_separate(self):
        def seen(port):          # as the agent records it: a bare host, and the exact address
            return {**app_obs("127.0.0.1"), "address": f"http://127.0.0.1:{port}/"}
        self.graph.build_from_events(self.A, self.ONE, "check", [seen(8000), seen(9000), seen(9000)])
        self.graph.build_from_events(self.B, self.ONE, "check", [seen(8000)])
        self.assertEqual({f["target"]: f["confirmed_count"] for f in self.graph.findings()},
                         {"127.0.0.1:8000": 2, "127.0.0.1:9000": 1})

    def test_the_same_service_written_differently_is_one_target(self):
        for text in ("https://Example.com", "https://example.com:443/a", "https://u:pw@example.com/?q=1"):
            self.assertEqual(_service_of(text), "example.com")
        self.assertEqual(_service_of("example.com:8443"), "example.com:8443")
        self.assertEqual(_service_of("http://[::1]:8000/x"), "[::1]:8000")

    def test_a_new_cve_does_not_make_a_new_finding(self):
        self.graph.build_from_events(self.A, self.ONE, "check", [self.cve(2)])
        self.graph.build_from_events(self.B, self.ONE, "check", [self.cve(3)])
        (found,) = self.graph.findings()
        self.assertIn("3 CVE(s)", found["title"])
        self.assertEqual(self.graph.diff(self.A, self.B)["resolved"], [])

    def test_old_databases_are_moved_over_and_keep_decisions(self):
        self.graph.build_from_events(self.A, self.ONE, "check", [self.cve(2)])
        self.graph.build_from_events(self.B, self.ONE, "check", [self.cve(3)])
        db = self.graph._db
        db.execute("UPDATE vuln_findings SET fp='127.0.0.1:8000|' || title")
        db.execute("DELETE FROM finding_triage")
        for count, status, day in ((2, "risk_accepted", "2026-01-01"), (3, "pending", "2026-01-02")):
            db.execute("INSERT INTO finding_triage(fp,status,note,updated) VALUES(?,?,'why',?)",
                       (f"127.0.0.1:8000|Apache 2.4.49 — {count} CVE(s)", status, day))
        db.commit()
        db.close()
        for _ in range(2):                                       # opening again changes nothing
            graph = GraphStore(self.path)
            (found,) = graph.findings()
            self.assertEqual((found["status"], found["note"], found["confirmed_count"]),
                             ("risk_accepted", "why", 2))
            graph._db.close()

    def test_old_rows_nobody_triaged_are_moved_over_too(self):
        self.graph.build_from_events(self.A, self.ONE, "check", [self.cve(2)])
        self.graph._db.execute("UPDATE vuln_findings SET fp='127.0.0.1:8000|' || title")
        self.graph._db.execute("DELETE FROM finding_triage")
        self.graph._db.commit()
        self.assertEqual(GraphStore(self.path).findings()[0]["fp"], "127.0.0.1:8000|Apache 2.4.49")


class StoreByTarget(unittest.TestCase):
    def test_orders_most_recent_first_and_filters_by_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "a.db", export_dir=Path(tmp) / "runs")
            r1 = store.start("x.com", "ollama", "m", "react")
            store.finalize(r1, "report1", [], status="done")
            r2 = store.start("x.com", "ollama", "m", "react")
            store.finalize(r2, "report2", [], status="done")
            r3 = store.start("x.com", "ollama", "m", "react")   # left running
            runs = store.by_target("x.com")
            self.assertEqual([r["id"] for r in runs], [r2, r1])


if __name__ == "__main__":
    unittest.main()


class AssetTagging(unittest.TestCase):
    def test_set_filter_and_list_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            aid = graph.ingest_target("default", "prod.example.com")
            self.assertTrue(graph.set_asset_tags(aid, ["prod", "web", "prod"]))   # dedupes
            self.assertEqual(graph.all_tags("default"), ["prod", "web"])
            self.assertEqual(len(graph.assets("default", tag="prod")), 1)
            self.assertEqual(graph.assets("default", tag="staging"), [])

    def test_unknown_asset_id_returns_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            self.assertFalse(graph.set_asset_tags(999, ["x"]))


class ConfidenceConfirmation(unittest.TestCase):
    def test_second_distinct_run_bumps_to_high_confidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            target = "http://127.0.0.1:8000"
            graph.build_from_events("20260101-000000_a", target, "check", [app_obs(target)])
            first = graph.findings("20260101-000000_a")[0]
            self.assertEqual(first["confirmed_count"], 1)

            graph.build_from_events("20260102-000000_a", target, "check", [app_obs(target)])
            second = graph.findings("20260102-000000_a")[0]
            self.assertEqual(second["confirmed_count"], 2)
            self.assertEqual(second["confidence"], "high")

    def test_rebuilding_the_same_assessment_does_not_double_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            target = "http://127.0.0.1:8000"
            graph.build_from_events("20260101-000000_a", target, "check", [app_obs(target)])
            graph.build_from_events("20260101-000000_a", target, "check", [app_obs(target)])
            self.assertEqual(graph.findings("20260101-000000_a")[0]["confirmed_count"], 1)
