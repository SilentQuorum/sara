"""Benign confirmation checks: structural shape of exposed files, and inert
canary probes for reflection / open-redirect. Nothing here is an exploit."""

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from sara.validation import validate


class FakeApp(BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        q = parse_qs(query)
        if path == "/.git/HEAD":
            return self._ok(b"ref: refs/heads/main\n")
        if path == "/.env":
            return self._ok(b"APP_DEBUG=true\nDB_PASSWORD=x\n")
        if path == "/config.php.bak":
            return self._ok(b"not actually php or a zip")
        if path == "/echo":
            v = q.get("x", [""])[0]
            return self._ok(f"<p>{v}</p>".encode(), "text/html")
        if path == "/goto":
            v = q.get("next", [""])[0].replace("\r", "").replace("\n", "")
            self.send_response(302)
            self.send_header("Location", v or "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return self._ok(b"not found", status=404)

    def _ok(self, body, ctype="text/plain", status=200):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Confirmation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}/"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def obs(self, detail=""):
        return [{"summary": "git env backup disclosure", "detail": detail}]

    def test_confirms_real_git_and_env_leaks(self):
        _, checks = validate(self.base, self.obs())
        by_url = {c["url"]: c for c in checks if "confirmed" in c}
        self.assertTrue(by_url[self.base + ".git/HEAD"]["confirmed"])
        self.assertTrue(by_url[self.base + ".env"]["confirmed"])

    def test_does_not_confirm_a_soft_404_backup(self):
        _, checks = validate(self.base, self.obs())
        by_url = {c["url"]: c for c in checks if "confirmed" in c}
        self.assertFalse(by_url[self.base + "config.php.bak"]["confirmed"])

    def test_confirms_real_reflection_without_sending_a_payload(self):
        detail = '"action": "/echo", "inputs": [{"name": "x"}]'
        _, checks = validate(self.base, self.obs(detail))
        hit = next(c for c in checks if c.get("kind") == "reflection")
        self.assertTrue(hit["confirmed"])
        # the canary is inert text, never a script tag
        self.assertNotIn("<script", hit["url"].lower())

    def test_confirms_open_redirect_target_is_reflected(self):
        detail = '"action": "/goto", "inputs": [{"name": "next"}]'
        _, checks = validate(self.base, self.obs(detail))
        hit = next(c for c in checks if c.get("kind") == "open_redirect")
        self.assertTrue(hit["confirmed"])


if __name__ == "__main__":
    unittest.main()
