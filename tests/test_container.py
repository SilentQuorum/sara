"""The container files agree with each other and with the wrappers they serve."""
import json
import re
import unittest
from pathlib import Path
from unittest import mock

from sara.llm import Ollama
from sara.playbook import selection_guide
from sara.tools import REGISTRY, availability

ROOT = Path(__file__).resolve().parents[1]


class ContainerTests(unittest.TestCase):
    def test_binary_pins_cover_both_architectures(self):
        rows = [l.split() for l in (ROOT / "tools/container-binaries.txt").read_text().splitlines()
                if l and not l.startswith("#")]
        by_arch = {a: {r[1] for r in rows if r[0] == a} for a in ("amd64", "arm64")}
        self.assertEqual(by_arch["amd64"], by_arch["arm64"])
        self.assertEqual(len(rows), 2 * len(by_arch["amd64"]))
        for _, _, digest, url in rows:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertTrue(url.startswith("https://github.com/"), url)

    def test_everything_copied_into_the_image_is_let_through_dockerignore(self):
        allowed = set(re.findall(r"^!(\S+)", (ROOT / ".dockerignore").read_text(), re.M))
        for line in re.findall(r"^COPY (?!--from)(.+)$", (ROOT / "Dockerfile").read_text(), re.M):
            for src in line.split()[:-1]:
                self.assertIn(src, allowed)
                self.assertTrue((ROOT / src).exists(), src)

    def test_analyze_is_not_offered_without_an_os_sandbox(self):
        with mock.patch("sara.tools.pyanalyze_tool.shutil.which", return_value=None):
            have = availability()
            self.assertFalse(have["analyze"])
            self.assertIn("(unavailable: analyze)", selection_guide(have))
            self.assertFalse(REGISTRY["analyze"][0]("print(1)").ok)

    def test_ollama_is_asked_for_a_context_that_fits_the_prompt(self):
        reply = mock.MagicMock()
        reply.__enter__.return_value.read.return_value = b'{"message": {}}'
        with mock.patch("sara.llm.urllib.request.urlopen", return_value=reply) as sent:
            Ollama("m").chat([])
        options = json.loads(sent.call_args.args[0].data)["options"]
        self.assertGreaterEqual(options["num_ctx"], 8192)
        self.assertLess(options["num_predict"], options["num_ctx"])   # a looping reply must end


if __name__ == "__main__":
    unittest.main()
