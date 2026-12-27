"""The operator controls and recorders, exercised through a real worker loop."""

import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sara import tools as toolpkg                      # noqa: E402
from sara.deferredtools import DeferredToolManager     # noqa: E402
from sara.evidence import EvidenceLog                  # noqa: E402
from sara.orchestrator import Orchestrator             # noqa: E402
from sara.react import ReActAgent                      # noqa: E402
from sara.scope import Scope                           # noqa: E402
from sara.workcontrol import WorkControl               # noqa: E402


class _Site(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>t</title>")

    def log_message(self, *args):
        pass


class _Script:
    """Replays tool calls, then finishes. Keeps what it was sent."""

    def __init__(self, *calls):
        self.calls = list(calls)
        self.offered, self.messages = [], []

    def chat(self, messages, tools=None):
        self.offered.append([t["function"]["name"] for t in tools or []])
        self.messages = list(messages)
        if not self.calls:
            return {"content": "FINAL REPORT: done"}
        name, args = self.calls.pop(0)
        return {"content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}


class Wiring(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        site = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        threading.Thread(target=site.serve_forever, daemon=True).start()
        self.addCleanup(site.server_close)
        self.addCleanup(site.shutdown)
        self.url = f"http://127.0.0.1:{site.server_address[1]}"
        (self.root / "scope.json").write_text(json.dumps({"allow_cidrs": ["127.0.0.0/8"]}))
        self.scope = Scope.load(self.root / "scope.json")

    def _worker(self, llm, **kw):
        return ReActAgent(llm, self.scope, EvidenceLog(self.root / "evidence"), self.root,
                          max_steps=6, worker=True, tag="w", min_tools_before_report=0, **kw)

    def _control(self):
        control = WorkControl()
        control.register("w", "w")
        control.start("w")
        return control

    def test_target_requests_are_reported(self):
        seen = []
        llm = _Script(("headers", {"target": self.url}))
        self._worker(llm, on_http=lambda tool, r: seen.append((tool, r["method"], r["status_code"]))
                     ).run(f"run headers on {self.url}")
        self.assertIn(("headers", "GET", 200), seen)

    def test_rare_tools_are_withheld_until_loaded(self):
        manager = DeferredToolManager()
        llm = _Script(("load_tool", {"name": "banner"}))
        self._worker(llm, deferred=manager).run(f"run cors on {self.url}")
        first, second = llm.offered[0], llm.offered[1]
        self.assertIn("cors", first)          # named in the goal
        self.assertNotIn("banner", first)
        self.assertIn("banner", second)
        self.assertLess(len(first), len(toolpkg.schemas()))

    def test_steer_reaches_the_model(self):
        control = self._control()
        control.steer("w", "check the login page")
        llm = _Script()
        self._worker(llm, control=control).run("assess")
        self.assertIn("check the login page", json.dumps(llm.messages))

    def test_cancel_stops_before_the_next_model_call(self):
        control = self._control()
        control.cancel("w")
        llm = _Script(("headers", {"target": self.url}))
        self._worker(llm, control=control).run("assess")
        self.assertEqual(llm.offered, [])

    def test_pause_holds_until_resume(self):
        control = self._control()
        control.pause("w")
        llm = _Script()
        thread = threading.Thread(target=self._worker(llm, control=control).run, args=("assess",))
        thread.start()
        time.sleep(0.8)
        self.assertEqual(llm.offered, [])
        control.resume("w")
        thread.join(timeout=10)
        self.assertTrue(llm.offered)

    def test_orchestrator_uses_the_dashboard_run_id(self):
        class Live:
            run_id = "20260101-000000_host"

        agent = Orchestrator(_Script(), self.scope, EvidenceLog(self.root / "evidence"),
                             self.root, self.url, live=Live())
        self.assertEqual(agent._new_assessment_id(), Live.run_id)


class Controls(unittest.TestCase):
    """Operator control of single objectives, whole waves and the parallel limit."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.control = WorkControl()
        self.orch = Orchestrator(_Script(), Scope(allow_hosts={"127.0.0.1"}),
                                 EvidenceLog(self.root / "evidence"), self.root,
                                 "http://127.0.0.1", work_control=self.control)
        self.phases = [{"name": n, "focus": n} for n in "abcd"]
        self.orch._register(self.phases)
        self.control.set_wave([p["name"] for p in self.phases])

    def dispatch(self, ran, hold=0.05, during=None):
        lock, active = threading.Lock(), []

        def run(phase):
            self.control.start(phase["name"])
            with lock:
                active.append(1)
                ran.append((phase["name"], len(active)))
            if during:
                during(phase["name"])
            time.sleep(hold)
            with lock:
                active.pop()
            self.control.finish(phase["name"])
            return phase, object()
        return run

    def test_never_exceeds_the_parallel_limit(self):
        self.control.set_limit(2)
        ran = []
        self.assertEqual(len(self.orch._run_wave(self.phases, self.dispatch(ran))), 4)
        self.assertEqual(max(n for _, n in ran), 2)

    def test_limit_is_clamped(self):
        self.assertEqual(self.control.set_limit(99), 8)
        self.assertEqual(self.control.set_limit(0), 1)

    def test_stopped_item_never_starts(self):
        self.control.cancel("c")
        ran = []
        results = self.orch._run_wave(self.phases, self.dispatch(ran))
        self.assertNotIn("c", [n for n, _ in ran])
        self.assertIsNone(dict((p["name"], w) for p, w in results)["c"])

    def test_paused_item_waits_for_resume(self):
        self.control.pause("a")
        ran = []
        threading.Timer(0.5, self.control.resume, ["a"]).start()
        self.orch._run_wave(self.phases, self.dispatch(ran))
        self.assertEqual(ran[-1][0], "a")

    def test_stop_wave_drops_what_has_not_started(self):
        self.control.set_limit(1)
        ran = []
        self.orch._run_wave(self.phases, self.dispatch(
            ran, during=lambda name: self.control.wave("stop")))
        self.assertEqual(len(ran), 1)

    def test_restart_wave_is_reported_once(self):
        self.control.set_limit(1)
        self.orch._run_wave(self.phases, self.dispatch(
            [], during=lambda name: self.control.wave("restart")))
        self.assertTrue(self.control.take_restart())
        self.assertFalse(self.control.take_restart())


if __name__ == "__main__":
    unittest.main()
