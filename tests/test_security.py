"""Regression tests for the guardrails: scope parsing, tool arguments, redirects,
the analysis sandbox and the dashboard's access control."""

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import server
from sara import netguard, tools
from sara.scope import Scope
from sara.tools import pyanalyze_tool
import ipaddress


def scope(hosts=("example.com",), cidrs=()):
    return Scope(allow_hosts=set(hosts), allow_cidrs=[ipaddress.ip_network(c) for c in cidrs])


class ScopeBypasses(unittest.TestCase):
    def test_parser_confusion_is_refused(self):
        for target in ("evil.com?x=.example.com", "evil.com#.example.com", "evil.com\\.example.com",
                       "a@evil.com.example.com", "http://example.com@evil.com/", "-iL.example.com",
                       "evil.com,a.example.com", "example.com evil.com", "file://example.com/etc/passwd",
                       "example.com:-oX"):
            with self.subTest(target=target):
                self.assertFalse(scope().check(target)[0])

    def test_normal_targets_still_pass(self):
        for target in ("example.com", "a.example.com:8443", "https://a.example.com/p?q=1#f",
                       "example.com/path"):
            with self.subTest(target=target):
                self.assertTrue(scope().check(target)[0])

    def test_whole_network_must_be_allowed(self):
        s = scope(hosts=(), cidrs=("10.0.0.0/24",))
        self.assertTrue(s.check("10.0.0.0/28")[0])
        self.assertTrue(s.check("10.0.0.7")[0])
        self.assertFalse(s.check("10.0.0.0/8")[0])
        self.assertFalse(scope(hosts=("10.0.0.5",)).check("10.0.0.5/8")[0])

    def test_every_resolved_address_must_be_in_cidr(self):
        ips = [ipaddress.ip_address("10.0.0.1"), ipaddress.ip_address("8.8.8.8")]
        with patch.object(Scope, "_resolve", return_value=ips):
            self.assertFalse(scope(hosts=(), cidrs=("10.0.0.0/24",)).check("mixed.test")[0])


class ToolArguments(unittest.TestCase):
    def test_model_cannot_pick_wordlist_timeout_or_unbounded_rate(self):
        self.assertEqual(tools.safe_args("content", {"target": "x", "wordlist": "/etc/passwd",
                                                     "timeout": 99999}), {"target": "x"})
        self.assertEqual(tools.safe_args("masscan", {"rate": 10**9}).get("rate", 1000), 1000)

    def test_nuclei_sends_no_default_logins(self):
        from sara.tools import nuclei_tool
        self.assertNotIn("http/default-logins", nuclei_tool.TEMPLATE_DIRS)
        self.assertIn("default-login", nuclei_tool.EXCLUDE_TAGS)


class ModelSeesFindings(unittest.TestCase):
    def test_structured_results_reach_the_model(self):
        from sara.tools.base import ToolResult
        res = ToolResult("app", "t", True, "1 interesting path(s)",
                         data={"info_disclosure": [{"path": "/.env", "status": 200}]})
        self.assertIn("/.env", res.to_model())


class Network(unittest.TestCase):
    def test_research_refuses_internal_addresses(self):
        for url in ("http://127.0.0.1/", "http://169.254.169.254/latest/", "http://10.0.0.1/",
                    "http://[::1]/", "file:///etc/passwd"):
            with self.subTest(url=url):
                self.assertFalse(netguard.is_public_url(url)[0])

    def test_probes_do_not_follow_redirects_to_another_host(self):
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://out-of-scope.invalid/")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        import urllib.error
        import urllib.request
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            netguard.open_same_host(urllib.request.Request(
                f"http://127.0.0.1:{srv.server_port}/"), 5)
        self.assertEqual(ctx.exception.code, 302)


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("sandbox-exec"), "needs sandbox-exec")
class Sandbox(unittest.TestCase):
    def run_code(self, code):
        return pyanalyze_tool.run(code, findings=[{"n": 1}])

    def test_analysis_still_works(self):
        res = self.run_code("print(sum(f['n'] for f in findings))")
        self.assertTrue(res.ok, res.raw)
        self.assertEqual(res.raw.strip(), "1")

    def test_environment_is_not_inherited(self):
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "canary-value"}):
            res = self.run_code("import os; print(os.environ.get('ANTHROPIC_API_KEY'))")
        self.assertNotIn("canary-value", res.raw)

    def test_cannot_read_user_files_or_run_programs(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_security.py")
        self.assertFalse(self.run_code(f"print(open({path!r}).read())").ok)
        res = self.run_code("import os; print(os.system('/bin/echo escaped'))")
        self.assertNotIn("escaped", res.raw)

    def test_refuses_to_run_without_an_os_sandbox(self):
        with patch("sara.tools.pyanalyze_tool.shutil.which", return_value=None):
            self.assertFalse(self.run_code("print(1)").ok)


class Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def request(self, method, path, body=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)
        self.addCleanup(conn.close)
        if method == "POST":
            headers.setdefault("Content_Type", "application/json")
        if method == "POST" and not isinstance(body, str):
            body = json.dumps(body or {})
        conn.request(method, path, body,
                     {k.replace("_", "-"): v for k, v in headers.items()})
        res = conn.getresponse()
        return res.status, dict(res.getheaders()), res.read()

    def test_no_cors_and_security_headers(self):
        status, headers, _ = self.request("GET", "/status")
        self.assertEqual(status, 200)
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_rebinding_and_cross_site_requests_are_refused(self):
        self.assertEqual(self.request("GET", "/status", Host="attacker.test")[0], 403)
        self.assertEqual(self.request("POST", "/scope", {"value": "evil.com"},
                                      Origin="https://attacker.test")[0], 403)
        self.assertEqual(self.request("POST", "/scope", {"value": "evil.com"},
                                      Content_Type="text/plain")[0], 415)

    def test_ui_files_need_the_token_and_stay_inside_ui(self):
        self.assertEqual(self.request("GET", "/ui/src/main.jsx")[0], 200)
        for path in ("/ui/../server.py", "/ui/%2e%2e/server.py", "/ui/index.html"):
            self.assertEqual(self.request("GET", path)[0], 404, path)
        with patch.dict(os.environ, {"SARA_TOKEN": "s3cret"}):
            self.assertEqual(self.request("GET", "/ui/src/main.jsx")[0], 401)
            self.assertEqual(self.request("GET", "/ui/src/main.jsx",
                                          Cookie="sara_token=s3cret")[0], 200)

    def test_operator_only_switches(self):
        with patch.dict(os.environ, {"SARA_ALLOW_UNSANDBOXED": "", "SARA_ALLOW_UI_BASE_URL": ""}):
            self.assertEqual(self.request("POST", "/sandbox", {"enabled": False})[0], 403)
            self.assertEqual(self.request("POST", "/start", {
                "target": "127.0.0.1", "provider": "cli", "base_url": "/bin/sh"})[0], 403)
        self.assertEqual(self.request("POST", "/start", {
            "target": "127.0.0.1", "provider": "cli", "model": "/bin/sh"})[0], 400)

    def test_bad_input_does_not_wedge_the_server(self):
        for body in ("not json", "[1]", json.dumps({"target": 5}),
                     json.dumps({"target": "127.0.0.1", "iterations": "many"}),
                     json.dumps({"target": "not-in-scope.invalid"})):
            with self.subTest(body=body):
                self.assertIn(self.request("POST", "/start", body)[0], (400, 403))
        self.assertFalse(server._running)

    def test_token_is_required_when_configured(self):
        token = "t" * 20
        with patch.dict(os.environ, {"SARA_TOKEN": token}):
            self.assertEqual(self.request("GET", "/status")[0], 401)
            self.assertEqual(self.request("GET", "/status", Authorization=f"Bearer {token}")[0], 200)
            status, headers, _ = self.request("GET", f"/?token={token}")
            self.assertEqual(status, 303)
            self.assertIn("HttpOnly", headers["Set-Cookie"])
            self.assertEqual(self.request("GET", "/healthz")[0], 200)


if __name__ == "__main__":
    unittest.main()
