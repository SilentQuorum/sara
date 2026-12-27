"""Dual-graph store tests (v2) — stdlib unittest, no external deps.

Run from the project root:
    python3 -m unittest discover -s tests -v
"""

import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sara.graph import GraphStore, asset_chain, is_ip  # noqa: E402

AID = "20260101-120000_example.com"


class ChainTest(unittest.TestCase):
    def test_url_chain(self):
        c = asset_chain("https://api.example.com:8443/v1/users")
        self.assertEqual(c, [
            ("root_domain", "example.com"),
            ("subdomain", "api.example.com"),
            ("service", "https://api.example.com:8443"),
            ("endpoint", "https://api.example.com:8443/v1/users")])

    def test_bare_host(self):
        c = asset_chain("example.com")
        self.assertEqual(c, [("root_domain", "example.com")])

    def test_ip(self):
        self.assertTrue(is_ip("127.0.0.1"))
        c = asset_chain("http://127.0.0.1:8000/admin")
        kinds = [k for k, _ in c]
        self.assertIn("ip", kinds)
        self.assertNotIn("root_domain", kinds)
        self.assertEqual(c[-1], ("endpoint", "http://127.0.0.1:8000/admin"))


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.g = GraphStore(Path(self.tmp.name) / "g.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_asset_dedup_and_parent(self):
        a1 = self.g.ingest_target("acme", "https://api.example.com/v1")
        a2 = self.g.ingest_target("acme", "https://api.example.com/v1")  # dup
        self.assertEqual(a1, a2)
        assets = self.g.assets("acme")
        kinds = {a["kind"] for a in assets}
        self.assertEqual(kinds, {"root_domain", "subdomain", "service", "endpoint"})
        # endpoint's parent is the service
        ep = next(a for a in assets if a["kind"] == "endpoint")
        sv = next(a for a in assets if a["kind"] == "service")
        self.assertEqual(ep["parent_id"], sv["id"])

    def test_scope_suffix_match(self):
        self.g.add_scope("acme", "example.com")
        self.assertTrue(self.g.in_scope("acme", "https://api.example.com/x"))
        self.assertTrue(self.g.in_scope("acme", "example.com"))
        self.assertFalse(self.g.in_scope("acme", "https://evil.com"))
        self.assertEqual(self.g.scope("acme"), ["example.com"])

    def test_exploration_nodes_edges_anchors(self):
        aid = self.g.ingest_target("acme", "https://example.com")
        goal = self.g.add_node(AID, "goal", "assess example.com")
        fact = self.g.add_node(AID, "fact", "httpx: 200")
        self.g.add_edge(AID, goal, fact, "yields")
        self.g.anchor(fact, aid)
        x = self.g.exploration(AID)
        self.assertEqual(len(x["nodes"]), 2)
        self.assertEqual(len(x["edges"]), 1)
        f = next(n for n in x["nodes"] if n["kind"] == "fact")
        self.assertIn(aid, f["anchors"])

    def test_bad_kinds_rejected(self):
        with self.assertRaises(ValueError):
            self.g.add_node(AID, "exploit", "nope")
        with self.assertRaises(ValueError):
            self.g.upsert_asset("acme", "backdoor", "x")
        with self.assertRaises(ValueError):
            self.g.add_edge(AID, 1, 2, "pwns")

    def test_findings_severity_order_and_counts(self):
        self.g.add_finding(AID, "info thing", severity="info")
        self.g.add_finding(AID, "crit thing", severity="critical")
        self.g.add_finding(AID, "med thing", severity="medium")
        fs = self.g.findings(AID)
        self.assertEqual([f["severity"] for f in fs], ["critical", "medium", "info"])
        counts = self.g.findings_by_severity(AID)
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(counts["medium"], 1)
        self.assertEqual(counts["info"], 1)

    def test_import_assets(self):
        res = self.g.import_assets("acme", [
            {"value": "https://a.example.com"},
            {"kind": "ip", "value": "10.0.0.1"},
            {"value": ""}])  # skipped
        self.assertEqual(res["imported"], 2)
        vals = {a["value"] for a in self.g.assets("acme")}
        self.assertIn("a.example.com", vals)
        self.assertIn("10.0.0.1", vals)

    def test_coverage(self):
        a1 = self.g.ingest_target("acme", "https://a.example.com")
        self.g.ingest_target("acme", "https://b.example.com")  # untested
        n = self.g.add_node(AID, "fact", "touched a")
        self.g.anchor(n, a1)
        cov = self.g.coverage("acme")
        self.assertEqual(cov["total"], len(self.g.assets("acme")))
        self.assertGreaterEqual(cov["tested"], 1)
        tested_vals = {a["value"] for a in cov["assets"] if a["tested"]}
        # ingest_target anchors the most-specific asset — here the service node
        self.assertIn("https://a.example.com", tested_vals)
        self.assertNotIn("https://b.example.com", tested_vals)

    def test_build_from_events_populates_and_is_idempotent(self):
        events = [
            {"kind": "objective", "name": "fingerprint", "focus": "stack"},
            {"kind": "observation", "tool": "httpx", "target": "https://example.com",
             "ok": True, "summary": "200 Apache", "detail": "raw"},
            {"kind": "cve", "query": "apache 2.4.49", "count": 3, "kev": 1,
             "exploit": 2, "top": ["CVE-2021-41773"]},
        ]
        r1 = self.g.build_from_events(AID, "https://example.com", "assess", events, "acme")
        self.assertTrue(r1["ok"])
        x = self.g.exploration(AID)
        kinds = sorted(n["kind"] for n in x["nodes"])
        self.assertEqual(kinds, ["fact", "finding", "goal", "intent"])
        rels = {e["rel"] for e in x["edges"]}
        self.assertEqual(rels, {"spawns", "yields", "proves"})
        # the CVE finding became a structured finding, severity high (KEV)
        fs = self.g.findings(AID)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["severity"], "high")
        self.assertEqual(fs[0]["vulnclass"], "known-cve")
        # re-run: replaced, not duplicated
        self.g.build_from_events(AID, "https://example.com", "assess", events, "acme")
        self.assertEqual(len(self.g.findings(AID)), 1)
        self.assertEqual(len(self.g.exploration(AID)["nodes"]), 4)


    def test_live_writer_matches_build(self):
        events = [
            {"kind": "objective", "name": "fingerprint", "focus": "stack"},
            {"kind": "observation", "tool": "httpx", "target": "https://example.com",
             "ok": True, "summary": "200 Apache"},
            {"kind": "observation", "tool": "research", "target": "https://nvd.nist.gov/x",
             "ok": True, "summary": "lookup"},   # must NOT create an asset
            {"kind": "cve", "query": "apache 2.4.49", "count": 2, "kev": 1,
             "exploit": 0, "top": ["CVE-2021-41773"]},
        ]
        # feed events one at a time, as they'd arrive live
        w = self.g.writer(AID, "https://example.com", "assess", "acme")
        for e in events:
            w.handle(e)
        x = self.g.exploration(AID)
        self.assertEqual(sorted(n["kind"] for n in x["nodes"]),
                         ["fact", "fact", "finding", "goal", "intent"])
        self.assertEqual(len(self.g.findings(AID)), 1)
        self.assertEqual(self.g.findings(AID)[0]["severity"], "high")
        # research lookup did not pollute the asset graph
        self.assertFalse(any(urlparse(a["value"]).hostname == "nist.gov" for a in self.g.assets("acme")))
        # re-deriving from the same events gives the same shape (no drift/dupes)
        self.g.build_from_events(AID, "https://example.com", "assess", events, "acme")
        self.assertEqual(len(self.g.findings(AID)), 1)
        self.assertEqual(len(self.g.exploration(AID)["nodes"]), 5)


if __name__ == "__main__":
    unittest.main()
