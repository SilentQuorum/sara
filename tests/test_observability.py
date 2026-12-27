"""Metrics, structured logs, rate limits and the endpoints that expose them."""

import http.client
import json
import logging
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import server
from sara import logsetup
from sara.metrics import Metrics
from sara.ratelimit import RateLimiter
from sara.usage import MeteredLLM


class MetricsFormat(unittest.TestCase):
    def test_histogram_buckets_are_cumulative(self):
        m = Metrics()
        for s in (0.01, 0.2, 9999):
            m.observe("sara_tool_seconds", s, tool="nmap")
        text = m.render()
        self.assertIn('sara_tool_seconds_bucket{tool="nmap",le="0.05"} 1', text)
        self.assertIn('sara_tool_seconds_bucket{tool="nmap",le="1800"} 2', text)
        self.assertIn('sara_tool_seconds_bucket{tool="nmap",le="+Inf"} 3', text)
        self.assertIn('sara_tool_seconds_count{tool="nmap"} 3', text)

    def test_label_values_cannot_break_the_format(self):
        m = Metrics()
        m.inc("x_total", tool='a"\n b')
        self.assertIn('x_total{tool="a\\"\\n b"} 1', m.render())

    def test_failed_model_call_is_counted_and_still_raises(self):
        class Down:
            name = "down"

            def chat(self, messages, tools=None):
                raise RuntimeError("no")
        with patch("sara.usage.METRICS", Metrics()) as m:
            with self.assertRaises(RuntimeError):
                MeteredLLM(Down()).chat([])
            self.assertEqual(m.snapshot()["timings"][0]["labels"], {"backend": "down", "outcome": "error"})


class Logs(unittest.TestCase):
    def test_json_file_carries_run_id_and_fields(self):
        root = logging.getLogger()
        saved, level = list(root.handlers), root.level
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.log"
            try:
                logsetup.configure("INFO", "json", str(path), run_id_fn=lambda: "run1")
                logging.getLogger("t").info("line\nbreak", extra={"tool": "nmap"})
                for h in root.handlers:
                    h.flush()
                entry = json.loads(path.read_text())
            finally:
                for h in root.handlers:
                    h.close()
                root.handlers[:] = saved
                root.setLevel(level)
        self.assertEqual((entry["run_id"], entry["tool"], entry["msg"]), ("run1", "nmap", "line\nbreak"))


class Limits(unittest.TestCase):
    def test_limit_is_per_client_and_expires(self):
        with patch("sara.ratelimit.time.monotonic", side_effect=[0, 1, 2, 3, 61]):
            r = RateLimiter(2)
            self.assertEqual([r.allow("a"), r.allow("a"), r.allow("a"), r.allow("b"), r.allow("a")],
                             [True, True, False, True, True])


class Endpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.Server(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def call(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        h = {"Content-Type": "application/json", **(headers or {})}
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        return r, data

    def test_metrics_never_contain_caller_text(self):
        self.call("GET", "/secret-target.example")
        self.call("GET", "/runs/abc123/findings")
        r, text = self.call("GET", "/metrics")
        self.assertEqual(r.status, 200)
        self.assertIn("sara_run_active 0", text)
        self.assertTrue(r.getheader("X-Request-ID"))
        self.assertNotIn("secret-target", text)
        self.assertNotIn("abc123", text)

    def test_metrics_need_the_token_and_healthz_does_not(self):
        with patch.dict("os.environ", {"SARA_TOKEN": "t" * 20}):
            self.assertEqual(self.call("GET", "/metrics")[0].status, 401)
            self.assertEqual(self.call("GET", "/healthz")[0].status, 200)
            ok = self.call("GET", "/metrics", headers={"Authorization": "Bearer " + "t" * 20})
            self.assertEqual(ok[0].status, 200)

    def test_guessing_is_throttled_but_the_real_token_still_works(self):
        with patch.dict("os.environ", {"SARA_TOKEN": "t" * 20}), \
             patch.object(server, "AUTH_FAILURES", RateLimiter(2)):
            codes = [self.call("GET", "/status")[0].status for _ in range(3)]
            self.assertEqual(codes, [401, 401, 429])
            ok = self.call("GET", "/status", headers={"Authorization": "Bearer " + "t" * 20})
            self.assertEqual(ok[0].status, 200)

    def test_writes_are_throttled(self):
        with patch.object(server, "WRITES", RateLimiter(0)):
            self.assertEqual(self.call("POST", "/steer", {"text": "x"})[0].status, 429)

    def test_readyz_reports_a_broken_scope(self):
        with patch.object(server.Scope, "load", side_effect=server.ScopeError("bad scope")):
            r, body = self.call("GET", "/readyz")
        self.assertEqual(r.status, 503)
        self.assertEqual(json.loads(body)["checks"]["scope"], "bad scope")

    def test_fallback_cannot_smuggle_a_base_url_or_executable(self):
        env = {"SARA_ALLOW_REMOTE_LLM": "1", "SARA_ALLOW_UI_BASE_URL": ""}
        with patch.dict("os.environ", env), patch.object(server.LLM_POOL_CFG, "set_fallbacks") as save:
            for spec in ({"provider": "openai", "base_url": "https://evil.example/v1"},
                         {"provider": "cli", "model": "/bin/sh"},
                         {"provider": "cli", "model": "claude", "base_url": "/bin/sh"},
                         {"provider": "nonsense"}, "text"):
                with self.subTest(spec=spec):
                    self.assertIn(self.call("POST", "/llm/pool", {"fallbacks": [spec]})[0].status, (400, 403))
            save.assert_not_called()

    def test_saved_fallback_is_rechecked_when_a_run_starts(self):
        primary = object()
        spec = {"provider": "openai", "model": "m", "base_url": "https://evil.example/v1"}
        with patch.dict("os.environ", {"SARA_ALLOW_REMOTE_LLM": "1", "SARA_ALLOW_UI_BASE_URL": ""}), \
             patch.object(server.LLM_POOL_CFG, "_data", {"fallbacks": [spec]}), \
             patch.object(server, "build_llm") as build, patch.object(server.LIVE, "emit"):
            self.assertIs(server._with_fallbacks(primary, "ollama", "x"), primary)
            build.assert_not_called()


if __name__ == "__main__":
    unittest.main()
