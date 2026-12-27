"""Outbound webhook notification: operator-only config, never echoes the URL."""

import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from sara.notify import NotifyConfig, send


class Config(unittest.TestCase):
    def test_set_get_persist_and_never_echo_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notify.json"
            cfg = NotifyConfig(path)
            self.assertEqual(cfg.as_dict(), {"configured": False, "host": ""})
            cfg.set_webhook_url("https://hooks.example.com/abc/secret-token")
            d = cfg.as_dict()
            self.assertTrue(d["configured"])
            self.assertEqual(d["host"], "hooks.example.com")
            self.assertNotIn("secret-token", json.dumps(d))
            again = NotifyConfig(path)   # persists across instances
            self.assertEqual(again.webhook_url, "https://hooks.example.com/abc/secret-token")

    def test_rejects_non_http_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = NotifyConfig(Path(tmp) / "notify.json")
            with self.assertRaises(ValueError):
                cfg.set_webhook_url("javascript:alert(1)")


class Send(unittest.TestCase):
    def test_no_url_is_a_no_op(self):
        self.assertFalse(send("", "hello"))

    def test_posts_json_and_reports_failure_quietly(self):
        def fail(req, timeout=10):
            raise urllib.error.URLError("refused")
        with patch("urllib.request.urlopen", fail):
            self.assertFalse(send("https://example.com/hook", "hello"))


if __name__ == "__main__":
    unittest.main()
