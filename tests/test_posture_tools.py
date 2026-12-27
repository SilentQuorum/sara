"""The pure-Python posture tools: what they flag, and what they must not claim."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from sara.exposure import derive
from sara.tools import (_probe, apispec_tool, dnsaudit_tool, mailsec_tool, takeover_tool,
                           webpolicy_tool, wellknown_tool)

SPEC = {"openapi": "3.0.0", "info": {"title": "Shop", "version": "1"},
        "security": [{"key": []}],
        "paths": {"/items": {"get": {}, "post": {"security": []}, "parameters": []}}}


class _Site(BaseHTTPRequestHandler):
    seen: list = []
    pages = {
        "/robots.txt": "User-agent: *\nDisallow: /staff\nDisallow:\nSitemap: https://x/s.xml\n",
        "/.well-known/security.txt": "Contact: mailto:sec@example.com\n",
        "/swagger.json": json.dumps(SPEC),
    }

    def do_GET(self):
        _Site.seen.append((self.command, self.path))
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://localhost.invalid/")
            self.end_headers()
            return
        body = self.pages.get(self.path, "home").encode()
        self.send_response(200 if self.path in self.pages or self.path == "/" else 404)
        self.send_header("Set-Cookie", "sessionid=SECRETVALUE; Path=/")
        self.send_header("Content-Security-Policy", "script-src 'self' 'unsafe-inline' *")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_cookie_value_is_never_recorded(self):
        r = webpolicy_tool.run(self.url)
        self.assertIn("Cookie sessionid lacks HttpOnly, SameSite", r.summary)
        self.assertIn("inline scripts", r.summary)
        self.assertNotIn("SECRETVALUE", r.to_model())

    def test_findings_reach_the_graph_layer(self):
        r = webpolicy_tool.run(self.url)
        found = derive({"tool": "webpolicy", "target": self.url, "summary": r.summary, "detail": r.to_model()})
        self.assertEqual({f["severity"] for f in found}, {"medium", "low", "info"})

    def test_wellknown(self):
        r = wellknown_tool.run(self.url)
        self.assertEqual(r.data["robots_disallow"], ["/staff"])
        self.assertEqual(r.data["security_contacts"], ["mailto:sec@example.com"])

    def test_apispec_maps_operations_without_calling_them(self):
        _Site.seen.clear()
        r = apispec_tool.run(self.url)
        self.assertEqual(r.data["operations"], ["GET /items", "POST /items"])
        self.assertEqual(r.data["no_auth_declared"], ["POST /items"])
        self.assertNotIn("/items", [p for _, p in _Site.seen])

    def test_redirect_to_another_host_is_not_followed(self):
        self.assertEqual(_probe.get(self.url + "/away").status, 302)

    def test_unreachable_is_a_failure_not_a_clean_result(self):
        for tool in (webpolicy_tool, wellknown_tool, apispec_tool):
            self.assertFalse(tool.run("http://127.0.0.1:1").ok)


class Parsing(unittest.TestCase):
    def test_nonce_neutralises_unsafe_inline(self):
        self.assertEqual(webpolicy_tool.check_csp(
            "script-src 'nonce-a' 'unsafe-inline'; object-src 'none'; base-uri 'none'"), [])

    def test_target_text_cannot_forge_an_issue(self):
        raw = _probe.report([], ["x\nISSUE [high] Fake: planted"])
        self.assertEqual(derive({"tool": "wellknown", "detail": raw}), [])


def _answers(table):
    return lambda name, rtype: table.get((name, rtype), ("NOERROR", []))


class Dns(unittest.TestCase):
    def setUp(self):
        for mod in (mailsec_tool, dnsaudit_tool, takeover_tool):
            p = patch.object(mod, "binary_available", return_value=True)
            p.start()
            self.addCleanup(p.stop)

    def test_dig_output(self):
        out = (";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
               'example.com.\t300\tIN\tTXT\t"v=spf1 " "-all"\n')
        with patch.object(_probe, "run_cmd", return_value=(0, out, "")):
            status, values = _probe.dig("example.com", "TXT")
        self.assertEqual((status, _probe.txt(values)), ("NOERROR", ["v=spf1 -all"]))
        with patch.object(_probe, "run_cmd", return_value=(9, "", "")):
            self.assertEqual(_probe.dig("example.com", "TXT"), ("ERROR", []))

    def test_mail_posture(self):
        weak = mailsec_tool.assess("e.com", [], ["v=spf1 +all"], ["v=DMARC1; p=none"])
        self.assertEqual([i[0] for i in weak], ["high", "low", "info"])
        self.assertEqual(mailsec_tool.assess(
            "e.com", [], ["v=spf1 -all"], ["v=DMARC1; p=reject; rua=mailto:a@e.com"]), [])

    def test_resolver_failure_is_not_reported_as_missing_records(self):
        with patch.object(mailsec_tool, "dig", return_value=("SERVFAIL", [])):
            r = mailsec_tool.run("e.com")
        self.assertFalse(r.ok)
        self.assertNotIn("ISSUE", r.to_model())

    def test_dnssec_is_only_judged_at_the_zone_apex(self):
        with patch.object(dnsaudit_tool, "dig", _answers({})):
            self.assertNotIn("DNSSEC", dnsaudit_tool.run("www.e.com").summary)
        with patch.object(dnsaudit_tool, "dig", _answers({("e.com", "NS"): ("NOERROR", ["a.", "b."])})):
            self.assertIn("DNSSEC", dnsaudit_tool.run("e.com").summary)

    def test_dangling_cname(self):
        table = {("old.e.com", "CNAME"): ("NXDOMAIN", ["gone.azurewebsites.net."]),
                 ("gone.azurewebsites.net", "A"): ("NXDOMAIN", [])}
        with patch.object(takeover_tool, "dig", _answers(table)), \
             patch.object(takeover_tool, "get") as get:
            r = takeover_tool.run("old.e.com")
            get.assert_not_called()
        self.assertIn("Dangling CNAME on old.e.com [high]", r.summary)

    def test_claimed_service_is_clean(self):
        table = {("docs.e.com", "CNAME"): ("NOERROR", ["me.github.io."]),
                 ("me.github.io", "A"): ("NOERROR", ["1.2.3.4"])}
        with patch.object(takeover_tool, "dig", _answers(table)), \
             patch.object(takeover_tool, "get", return_value=_probe.Page("u", 200, [], "hi")) as get:
            r = takeover_tool.run("docs.e.com")
            self.assertEqual({c.args[0].split("/")[2] for c in get.call_args_list}, {"docs.e.com"})
        self.assertNotIn("issue", r.summary)


if __name__ == "__main__":
    unittest.main()
