"""The app's `host` provider against a real host_inference server and a fake CLI."""
import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from sara.providers import LLMError, build_llm

try:
    import uvicorn

    import host_inference
except ImportError:
    host_inference = None

TOKEN = "t" * 32
TOOLS = [{"type": "function", "function": {"name": "headers", "description": "d",
                                           "parameters": {"properties": {"target": {}}}}}]


class OptInTests(unittest.TestCase):
    def test_host_inference_needs_the_operator_opt_in_and_a_token(self):
        with mock.patch.dict(os.environ, {"SARA_HOST_TOKEN": TOKEN}):
            with self.assertRaisesRegex(LLMError, "opt in"):
                build_llm("host", "claude")
        with mock.patch.dict(os.environ, {"SARA_HOST_TOKEN": ""}):
            with self.assertRaisesRegex(LLMError, "SARA_HOST_TOKEN"):
                build_llm("host", "claude", allow_remote=True)


@unittest.skipUnless(host_inference, "needs requirements-host.txt")
class ServerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "argv.json"
        for name in ("claude", "agy"):   # records its arguments, then asks for a tool
            fake = Path(tmp.name) / name
            fake.write_text(
                "#!/usr/bin/env python3\nimport json, sys\n"
                f"json.dump(sys.argv[1:], open({str(self.log)!r}, 'w'))\n"
                "if 'FAIL' in sys.argv[-1]: sys.exit('login expired')\n"
                "print('```json\\n{\"thought\": \"look\", \"tool\": \"headers\", "
                "\"arguments\": {\"target\": \"x\"}}\\n```')\n")
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        path = mock.patch.dict(os.environ, {"PATH": f"{tmp.name}:/usr/bin:/bin:" + os.environ["PATH"]})
        path.start()
        self.addCleanup(path.stop)
        server = uvicorn.Server(uvicorn.Config(host_inference.create_app(TOKEN), port=0, log_level="error"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(setattr, server, "should_exit", True)
        while not server.started:
            time.sleep(0.01)
        self.url = "http://127.0.0.1:%d/v1" % server.servers[0].sockets[0].getsockname()[1]

    def llm(self, model="claude", token=TOKEN):
        return build_llm("host", model, allow_remote=True, base_url=self.url, api_key=token)

    def test_tool_call_round_trip(self):
        history = [{"role": "system", "content": "SYS"}, {"role": "user", "content": "go"},
                   {"role": "assistant", "content": "", "tool_calls": [
                       {"function": {"name": "httpx", "arguments": {"target": "x"}}}]},
                   {"role": "tool", "name": "httpx", "content": "status=200"}]
        reply = self.llm("claude/some-model").chat(history, TOOLS)
        self.assertEqual(reply["tool_calls"][0]["function"]["name"], "headers")
        self.assertEqual(json.loads(reply["tool_calls"][0]["function"]["arguments"]), {"target": "x"})
        argv = json.loads(self.log.read_text())
        self.assertIn("TOOL RESULT (httpx): status=200", argv[-1])
        self.assertEqual(argv[argv.index("--model") + 1], "some-model")
        self.assertEqual(argv[argv.index("--tools") + 1], "")   # the CLI's own tools are off

    def test_refusals(self):
        with self.assertRaisesRegex(LLMError, "401"):
            self.llm(token="wrong").ping()
        self.assertNotIn("antigravity", self.llm().ping())
        for model, code in (("antigravity", "404"), ("sh", "404"), ("claude/--allow-all", "400")):
            with self.assertRaisesRegex(LLMError, code):
                self.llm(model).chat([{"role": "user", "content": "x"}])
        self.assertFalse(self.log.exists())   # nothing was run

    def test_a_failing_cli_is_reported_once(self):
        with self.assertRaisesRegex(LLMError, "424.*login expired"):
            self.llm().chat([{"role": "user", "content": "FAIL"}])


if __name__ == "__main__":
    unittest.main()
