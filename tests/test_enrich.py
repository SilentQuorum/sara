"""Background asset enrichment: bounded, scope-checked, read-only re-probing."""

import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from sara.enrich import Enricher
from sara.graph import GraphStore
from sara.policy import Policy
from sara.scope import Scope


class _OkHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "nginx")
        self.end_headers()

    def log_message(self, *a):
        pass


def _allow_all_scope():
    s = MagicMock(spec=Scope)
    s.check.return_value = (True, "allowed")
    s.normalize.side_effect = Scope.normalize
    return s


def _deny_all_scope():
    s = MagicMock(spec=Scope)
    s.check.return_value = (False, "not in scope")
    return s


class EnricherTick(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_probes_in_scope_host_and_writes_attrs(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            graph.upsert_asset("default", "subdomain", f"http://127.0.0.1:{self.port}")
            enricher = Enricher(graph, scope_fn=_allow_all_scope, interval_seconds=60)
            stats = enricher.tick()
            self.assertEqual(stats["probed"], 1)
            self.assertEqual(stats["skipped_out_of_scope"], 0)
            asset = graph.assets("default")[0]
            self.assertIn("last_enriched", asset["attrs"])
            self.assertIn("http", asset["attrs"])

    def test_out_of_scope_asset_is_skipped_not_probed(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            graph.upsert_asset("default", "subdomain", "no-longer-authorized.example.com")
            enricher = Enricher(graph, scope_fn=_deny_all_scope, interval_seconds=60)
            stats = enricher.tick()
            self.assertEqual(stats["probed"], 0)
            self.assertEqual(stats["skipped_out_of_scope"], 1)
            asset = graph.assets("default")[0]
            self.assertNotIn("last_enriched", asset["attrs"])

    def test_batch_size_bounds_one_tick(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            for i in range(5):
                graph.upsert_asset("default", "subdomain", f"host{i}.example.com")
            enricher = Enricher(graph, scope_fn=_allow_all_scope, interval_seconds=60, batch_size=2)
            stats = enricher.tick()
            self.assertEqual(stats["candidates"], 5)
            self.assertLessEqual(stats["probed"] + stats["errors"], 2)

    def test_oldest_enriched_asset_is_prioritized(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            aid1 = graph.upsert_asset("default", "subdomain", "already-enriched.example.com",
                                      attrs={"last_enriched": "2099-01-01T00:00:00Z"})
            aid2 = graph.upsert_asset("default", "subdomain", "never-enriched.example.com")
            enricher = Enricher(graph, scope_fn=_deny_all_scope, interval_seconds=60, batch_size=1)
            # deny-all scope means nothing actually probes, but ordering only
            # matters for which gets a scope.check() call first; verify via
            # a scope stub that records call order instead.
            calls = []
            scope = MagicMock(spec=Scope)
            scope.check.side_effect = lambda v: (calls.append(v) or (False, "deny"))
            enricher.scope_fn = lambda: scope
            enricher.tick()
            self.assertEqual(calls, ["never-enriched.example.com"])


class EnricherGuardrails(unittest.TestCase):
    def _tick(self, tmp, **kw):
        graph = GraphStore(Path(tmp) / "g.db")
        graph.upsert_asset("default", "subdomain", "a.example.com")
        with patch("sara.tools.dns_tool.run") as dns, patch("sara.tools.headers_tool.run") as http:
            stats = Enricher(graph, scope_fn=_allow_all_scope, **kw).tick()
        return stats, dns.called, http.called

    def test_stop_switch_halts_enrichment(self):
        with tempfile.TemporaryDirectory() as tmp:
            stats, dns, http = self._tick(tmp, halted_fn=lambda: True)
            self.assertTrue(stats["halted"])
            self.assertFalse(dns or http)

    def test_ask_and_deny_policies_both_stop_a_background_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Policy()
            policy.set_tool("dns", "deny")
            policy.set_tool("headers", "ask")
            stats, dns, http = self._tick(tmp, policy=policy)
            self.assertEqual(stats["skipped_by_policy"], 1)
            self.assertFalse(dns or http)


class EnricherLifecycle(unittest.TestCase):
    def test_disabled_by_default_and_toggle_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            cfg = Path(tmp) / "enrich.json"
            e = Enricher(graph, scope_fn=_allow_all_scope, config_path=cfg)
            self.assertFalse(e.enabled)
            e.set_enabled(True)
            e.set_interval(120)
            e2 = Enricher(graph, scope_fn=_allow_all_scope, config_path=cfg)
            self.assertTrue(e2.enabled)
            self.assertEqual(e2.interval, 120)

    def test_interval_has_a_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            e = Enricher(graph, scope_fn=_allow_all_scope, interval_seconds=1)
            self.assertEqual(e.interval, 60)

    def test_status_reports_last_tick(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "g.db")
            e = Enricher(graph, scope_fn=_deny_all_scope, interval_seconds=60)
            self.assertIsNone(e.status()["last_tick"])
            e.tick()
            self.assertIsNotNone(e.status()["last_tick"])


if __name__ == "__main__":
    unittest.main()
