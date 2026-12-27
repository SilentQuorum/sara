"""The dashboard has no build step, so its module links and server calls are checked here."""

import re
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import server
from sara.live import LiveSession

UI = Path(server.__file__).parent / "ui"
SOURCES = sorted(p for p in (UI / "src").rglob("*") if p.suffix in (".js", ".jsx"))
IMPORT = re.compile(r'^import (?:\{([^}]*)\} from )?"([^"]+)";', re.M)
EXPORT = re.compile(r"^export (?:async )?(?:function|const) (\w+)", re.M)

# Every request an operator control depends on. A path missing from the UI is a lost feature.
SERVER_CALLS = """
/answer /approve /ask_agent /capabilities /conclude /control /customtools/export /db/stats
/enrich /enrich/tick /events /followup /graph /graph/assets/tags /graph/coverage
/graph/exploration/ /graph/findings /graph/findings/diff /graph/findings/export
/graph/findings/status /graph/findings/summary /graph/import /graph/scope /kb/all /kb/search
/lab/sqli /llm/pool /metrics.json /notify /playbook/export /playbook/import /policy
/policy/intercept /policy/intercept/delete /policy/intercept/toggle /runs /runs/ /sandbox
/schedule /schedule/delete /schedule/toggle /scope /script /start /status /steer /stop /technique
""".split()


class Modules(unittest.TestCase):
    def test_every_import_exists_and_is_used(self):
        for path in SOURCES:
            text = path.read_text()
            body = IMPORT.sub("", text)
            self.assertEqual(len(re.findall(r"^import ", text, re.M)), len(IMPORT.findall(text)),
                             f"{path.name}: imports must be named and end with a semicolon")
            for names, spec in IMPORT.findall(text):
                target = (path.parent / spec).resolve()
                self.assertTrue(target.is_file(), f"{path.name} imports missing file {spec}")
                exported = set(EXPORT.findall(target.read_text()))
                for name in filter(None, (n.strip() for n in names.split(","))):
                    self.assertIn(name, exported, f"{path.name}: {spec} does not export {name}")
                    self.assertRegex(body, rf"\b{name}\b", f"{path.name}: {name} is unused")

    def test_every_module_is_reachable(self):
        seen, todo = set(), [UI / "src" / "main.jsx"]
        while todo:
            path = todo.pop()
            if path not in seen:
                seen.add(path)
                todo += [(path.parent / spec).resolve() for _, spec in IMPORT.findall(path.read_text())]
        self.assertEqual(seen, set(SOURCES))

    def test_every_stylesheet_is_linked(self):
        linked = re.findall(r'href="/ui/styles/([^"]+)"', (UI / "index.html").read_text())
        self.assertEqual(sorted(linked), sorted(p.name for p in (UI / "styles").iterdir()))

    def test_every_page_has_a_component_and_icon(self):
        nav, app, icons = ((UI / "src" / p).read_text() for p in
                           ("nav.js", "app.jsx", "components/icon.jsx"))
        for page in re.findall(r'\["([a-z]+)", "', nav):
            self.assertRegex(app, rf"(?m)^  {page}: \w+Page,")
            self.assertRegex(icons, rf"(?m)^  {page}: ")

    def test_no_server_call_is_lost(self):
        text = "\n".join(p.read_text() for p in SOURCES)
        for call in SERVER_CALLS:
            self.assertRegex(text, rf'["`]{re.escape(call)}["`?$]', f"nothing calls {call}")


class Stop(unittest.TestCase):
    def test_stopping_ends_a_pending_question(self):
        live = LiveSession()
        with ThreadPoolExecutor(1) as pool:
            answer = pool.submit(live.ask, "In scope?", 30)
            while live.pending_question is None:
                time.sleep(0.01)
            live.signal_stop()
            self.assertIsNone(answer.result(timeout=5))
        self.assertIsNone(live.pending_question)


class Assets(unittest.TestCase):
    def test_scripts_and_styles_are_served(self):
        for path, kind in (("/ui/loader.js", "javascript"), ("/ui/src/main.jsx", "javascript"),
                           ("/ui/styles/tokens.css", "css")):
            body, ctype = server._ui_asset(path)
            self.assertTrue(body)
            self.assertIn(kind, ctype)

    def test_nothing_else_is(self):
        for path in ("/ui/", "/ui/src", "/ui/missing.js", "/ui/index.html", "/ui/../server.py",
                     "/ui/../tests/x.js", "/ui//etc/passwd", "/ui/src/../../config/x.css"):
            self.assertIsNone(server._ui_asset(path), path)
        with self.subTest("a real script outside ui/"):
            outside = UI.parent / "tests" / "outside.js"
            outside.write_text("x")
            self.addCleanup(outside.unlink)
            self.assertIsNone(server._ui_asset("/ui/../tests/outside.js"))
            self.assertIsNone(server._ui_asset(f"/ui/{outside}"))


if __name__ == "__main__":
    unittest.main()
