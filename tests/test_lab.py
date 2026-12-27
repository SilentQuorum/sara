"""The lab sandbox: hard-locked to loopback, and only to its own canary."""

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sara.lab import LabRefused, confirm_lab_target, probe_sql_injection


class Refusals(unittest.TestCase):
    def test_refuses_non_loopback_host(self):
        with self.assertRaises(LabRefused):
            confirm_lab_target("example.com")

    def test_refuses_unreachable_loopback_port(self):
        with self.assertRaises(LabRefused):
            confirm_lab_target("http://127.0.0.1:1")

    def test_probe_reports_refusal_instead_of_raising(self):
        result = probe_sql_injection("example.com")
        self.assertTrue(result["refused"])

    def test_refuses_loopback_without_the_canary(self):
        class Plain(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers(); self.wfile.write(b"not it")
            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Plain)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        with self.assertRaises(LabRefused):
            confirm_lab_target(f"http://127.0.0.1:{srv.server_address[1]}")


class Probe(unittest.TestCase):
    """Exercises real demo/vuln_target.py routes in-process, on an ephemeral port."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        import sys as _sys

        spec = importlib.util.spec_from_file_location("vuln_target", "demo/vuln_target.py")
        cls.demo = importlib.util.module_from_spec(spec)
        argv = _sys.argv
        _sys.argv = ["vuln_target.py"]   # the module reads sys.argv at import time
        try:
            spec.loader.exec_module(cls.demo)
        finally:
            _sys.argv = argv
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), cls.demo.H)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_handshake_confirms_the_real_sandbox(self):
        confirm_lab_target(self.base)   # raises on failure

    def test_detects_and_extracts_from_the_toy_injection(self):
        result = probe_sql_injection(self.base)
        self.assertIsNone(result["refused"])
        self.assertTrue(result["boolean_confirmed"])
        self.assertTrue(result["union_confirmed"])
        self.assertIn(["lab_api_key" in str(r) for r in result["extracted"]].count(True) > 0, [True])

    def test_baseline_is_a_single_placeholder_row(self):
        result = probe_sql_injection(self.base)
        self.assertEqual(len(result["baseline"]), 1)
        self.assertIn("placeholder", result["baseline"][0][2])


if __name__ == "__main__":
    unittest.main()
