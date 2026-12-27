import sys
import unittest
import urllib.error
from types import SimpleNamespace
from unittest.mock import patch

from sara.providers import CliProvider
from sara.tools import research_tool


class CopilotCliToolPermissions(unittest.TestCase):
    def test_headless_copilot_uses_framework_tools_only(self):
        response = SimpleNamespace(
            returncode=0,
            stdout='```json\n{"tool":"headers","arguments":{"target":"http://127.0.0.1"}}\n```',
            stderr="",
        )
        with patch("sara.providers.subprocess.run", return_value=response) as run:
            provider = CliProvider("copilot", bin_override=sys.executable, args=["-p"])
            result = provider.chat(
                [{"role": "user", "content": "Check the scoped target"}],
                tools=[{
                    "type": "function",
                    "function": {
                        "name": "headers",
                        "description": "Check response headers",
                        "parameters": {"type": "object", "properties": {"target": {"type": "string"}}},
                    },
                }],
            )

        argv = run.call_args.args[0]
        self.assertIn("--disable-builtin-mcps", argv)
        self.assertIn("--excluded-tools", argv)
        excluded_index = argv.index("--excluded-tools")
        self.assertEqual(argv[excluded_index + 1:excluded_index + 3], ["shell", "web-fetch"])
        self.assertIn("--deny-tool=shell", argv)
        self.assertIn("--deny-tool=web-fetch", argv)
        self.assertLess(argv.index("--disable-builtin-mcps"), argv.index("-p"))
        self.assertEqual(result["tool_calls"][0]["function"]["name"], "headers")

    def test_headless_claude_has_no_native_tools(self):
        response = SimpleNamespace(
            returncode=0,
            stdout='```json\n{"tool":"headers","arguments":{"target":"http://127.0.0.1"}}\n```',
            stderr="",
        )
        with patch("sara.providers.subprocess.run", return_value=response) as run:
            provider = CliProvider("claude", bin_override=sys.executable, args=["-p"])
            result = provider.chat(
                [{"role": "user", "content": "Check the scoped target"}],
                tools=[{
                    "type": "function",
                    "function": {
                        "name": "headers",
                        "description": "Check response headers",
                        "parameters": {"type": "object", "properties": {"target": {"type": "string"}}},
                    },
                }],
            )

        argv = run.call_args.args[0]
        self.assertIn("--restricted", argv)
        self.assertIn("--tools", argv)
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        self.assertIn("--disallowedTools", argv)
        self.assertIn("Bash,WebFetch", argv)
        self.assertLess(argv.index("--restricted"), argv.index("-p"))
        self.assertEqual(result["tool_calls"][0]["function"]["name"], "headers")


class ResearchToolErrors(unittest.TestCase):
    def test_fetch_surfaces_network_permission_error(self):
        with patch(
            "sara.tools.research_tool.open_public",
            side_effect=urllib.error.URLError("permission denied"),
        ) as urlopen:
            result = research_tool.run("https://example.com/advisory", timeout=3)
        self.assertFalse(result.ok)
        self.assertIn("permission denied", result.summary)
        self.assertEqual(urlopen.call_args.args[1], 3)

    def test_search_surfaces_network_permission_error(self):
        with patch(
            "sara.tools.research_tool.open_public",
            side_effect=urllib.error.URLError("permission denied"),
        ):
            result = research_tool.run("Apache HTTP Server advisory")
        self.assertFalse(result.ok)
        self.assertIn("permission denied", result.summary)


if __name__ == "__main__":
    unittest.main()
