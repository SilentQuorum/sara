"""New detection-only recon surface: nmap NSE scripts, TLS/favicon
fingerprinting, CORS/method probing, and the screenshot tool's degrade path.
"""

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from sara.tools import nmap_tool, screenshot_tool, tls_tool, webrecon_tool

_FAKE_NMAP_OUTPUT = """\
Starting Nmap 7.94
Nmap scan report for example.test
Host is up.
PORT    STATE SERVICE VERSION
22/tcp  open  ssh     OpenSSH 8.9
| ssh-hostkey:
|   256 aa:bb (ECDSA)
80/tcp  open  http    nginx 1.24.0
|_http-title: Welcome
"""


class NmapScripts(unittest.TestCase):
    def test_service_scripts_profile_registered_non_intrusive(self):
        self.assertIn("service_scripts", nmap_tool.SCAN_PROFILES)
        argv = nmap_tool.SCAN_PROFILES["service_scripts"]
        script_arg = next(a for a in argv if a.startswith("--script="))
        scripts = script_arg.split("=", 1)[1].split(",")
        self.assertTrue(len(scripts) >= 5)
        # a curated, fast, read-only list — never a slow OSINT or
        # vuln/exploit/brute/dos script
        banned = ("vuln", "exploit", "brute", "dos", "robtex", "asn")
        self.assertFalse(any(b in s for s in scripts for b in banned))

    def test_parses_script_output_lines_separately_from_ports(self):
        with patch.object(nmap_tool, "binary_available", return_value=True), \
             patch.object(nmap_tool, "run_cmd", return_value=(0, _FAKE_NMAP_OUTPUT, "")):
            result = nmap_tool.run("example.test", profile="service_scripts")
        self.assertTrue(result.ok)
        self.assertEqual(len(result.data["open_ports"]), 2)
        self.assertIn("ssh-hostkey:", result.data["script_output"][0])
        self.assertIn("http-title: Welcome", result.data["script_output"][-1])
        self.assertIn("script line(s)", result.summary)


class TlsFingerprint(unittest.TestCase):
    def test_deterministic_and_order_independent_sans(self):
        a = tls_tool.fingerprint("TLSv1.3", "TLS_AES_128", "cn.example", "Let's Encrypt", ["b.example", "a.example"])
        b = tls_tool.fingerprint("TLSv1.3", "TLS_AES_128", "cn.example", "Let's Encrypt", ["a.example", "b.example"])
        self.assertEqual(a, b)

    def test_different_cert_different_fingerprint(self):
        a = tls_tool.fingerprint("TLSv1.3", "TLS_AES_128", "cn.example", "Let's Encrypt", ["a.example"])
        b = tls_tool.fingerprint("TLSv1.3", "TLS_AES_128", "other.example", "Let's Encrypt", ["a.example"])
        self.assertNotEqual(a, b)

    def test_is_a_short_hex_string(self):
        fp = tls_tool.fingerprint("TLSv1.2", "x", None, None, [])
        self.assertEqual(len(fp), 16)
        int(fp, 16)  # raises if not hex


class Murmur3(unittest.TestCase):
    """Cross-checked against the reference `mmh3` package's mmh3.hash(seed=0)."""

    def test_known_vectors(self):
        self.assertEqual(webrecon_tool._mmh3_32(b""), 0)
        self.assertEqual(webrecon_tool._mmh3_32(b"test"), -1167338989)
        self.assertEqual(webrecon_tool._mmh3_32(b"Hello, world!"), -1070186941)
        self.assertEqual(webrecon_tool._mmh3_32(b"abc"), -1277324294)


class _CorsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        origin = (self.headers.get("Origin") or "*").replace("\r", "").replace("\n", "")
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if self.path == "/favicon.ico":
            self.wfile.write(b"\x00\x00\x01\x00fakeicondata")
        else:
            self.wfile.write(b"<html></html>")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS, PUT, DELETE")
        self.end_headers()

    def log_message(self, *a):
        pass


class CorsAndMethods(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _CorsHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_detects_reflected_origin_with_credentials(self):
        out = webrecon_tool._cors_and_methods(f"http://127.0.0.1:{self.port}/", 5)
        self.assertTrue(out["cors_reflects_arbitrary_origin"])
        self.assertIn("cors_misconfig", out)

    def test_flags_risky_advertised_methods(self):
        out = webrecon_tool._cors_and_methods(f"http://127.0.0.1:{self.port}/", 5)
        self.assertIn("PUT", out["risky_methods_advertised"])
        self.assertIn("DELETE", out["risky_methods_advertised"])

    def test_favicon_hash_matches_known_bytes(self):
        fav = webrecon_tool._favicon(f"http://127.0.0.1:{self.port}", 5)
        self.assertIsNotNone(fav)
        self.assertEqual(fav["md5"], __import__("hashlib").md5(b"\x00\x00\x01\x00fakeicondata").hexdigest())


class ScreenshotDegradePath(unittest.TestCase):
    def test_reports_not_installed_cleanly_when_no_browser_found(self):
        with patch.object(screenshot_tool, "_browser", return_value=None):
            result = screenshot_tool.run("example.test")
        self.assertFalse(result.ok)
        self.assertIn("no headless browser found", result.summary)

    def test_available_reflects_browser_presence(self):
        with patch.object(screenshot_tool, "_browser", return_value="/usr/bin/fake-chrome"):
            self.assertTrue(screenshot_tool.available())
        with patch.object(screenshot_tool, "_browser", return_value=None):
            self.assertFalse(screenshot_tool.available())


if __name__ == "__main__":
    unittest.main()
