"""Provider-layer optimizations: Anthropic prompt caching, and retry/backoff
on transient (not permanent) failures only."""

import json
import unittest
from unittest.mock import patch

from sara.providers import AnthropicProvider, LLMError, _http


class Caching(unittest.TestCase):
    def test_system_and_last_tool_get_a_cache_breakpoint(self):
        p = AnthropicProvider(model="claude-x", api_key="k")
        captured = {}

        def fake_http(url, payload, headers, timeout=600):
            captured.update(payload)
            return {"content": []}

        with patch("sara.providers._http", fake_http):
            p.chat([{"role": "system", "content": "be careful"},
                   {"role": "user", "content": "go"}],
                  tools=[{"function": {"name": "a", "parameters": {}}},
                         {"function": {"name": "b", "parameters": {}}}])
        self.assertEqual(captured["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertNotIn("cache_control", captured["tools"][0])
        self.assertEqual(captured["tools"][-1]["cache_control"], {"type": "ephemeral"})


class Retry(unittest.TestCase):
    def test_retries_on_429_then_succeeds(self):
        import urllib.error
        calls = {"n": 0}

        def fake_urlopen(req, timeout=600):
            calls["n"] += 1
            if calls["n"] == 1:
                raise urllib.error.HTTPError(req.full_url, 429, "rate limited", {}, None)
            class R:
                def read(self_):
                    return json.dumps({"ok": True}).encode()
                def __enter__(self_):
                    return self_
                def __exit__(self_, *a):
                    return False
            return R()

        with patch("urllib.request.urlopen", fake_urlopen), patch("time.sleep", lambda s: None):
            result = _http("http://x", {}, {})
        self.assertEqual(result, {"ok": True})
        self.assertEqual(calls["n"], 2)

    def test_does_not_retry_on_400(self):
        import urllib.error
        calls = {"n": 0}

        def fake_urlopen(req, timeout=600):
            calls["n"] += 1
            raise urllib.error.HTTPError(req.full_url, 400, "bad request", {}, None)

        with patch("urllib.request.urlopen", fake_urlopen), patch("time.sleep", lambda s: None):
            with self.assertRaises(LLMError):
                _http("http://x", {}, {})
        self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
