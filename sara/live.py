"""Live session bus — the link between a running agent and the dashboard.

Carries events FROM the agent (plan, thought, action, observation, reflection,
report) to any UI subscribers, and control signals FROM the operator (steer
text, answers to the agent's questions, the sandbox toggle) back to the agent.
Thread-safe; the agent runs in one thread, the HTTP server serves others.
"""

from __future__ import annotations

import queue
import threading
import time
from datetime import datetime, timezone


class LiveSession:
    def __init__(self):
        self._subs: list[queue.Queue] = []
        self._lock = threading.Lock()
        self.history: list[dict] = []
        # the assessment's full record; `history` is only the recent SSE replay
        # window, too short to build reports and graphs from on long runs
        self.run_log: list[dict] = []
        self._steer: queue.Queue = queue.Queue()
        self._answers: dict[str, str] = {}
        self._cond = threading.Condition()
        self.pending_question: dict | None = None
        self.sandbox_enabled: bool = True     # operator-controlled
        self.status: str = "idle"
        self.report: str = ""
        # orchestrator flow controls (operator -> scheduler, applied at wave edges)
        self.paused: bool = False
        self._obj_cmds: list[tuple[str, str]] = []
        # per-assessment tracking + the pre-conclusion review gate
        self.run_id: str | None = None
        self.operator_notes: list[str] = []
        self.awaiting_conclusion: bool = False
        self._conclude = threading.Event()
        self._stopped = threading.Event()
        self._continue_q: queue.Queue = queue.Queue()
        self.approvals: dict[str, dict] = {}     # id -> pending tool approval
        self._decisions: dict[str, bool] = {}
        # optional per-event sink (e.g. live dual-graph writer); must not raise
        self.on_event = None

    # -- pub/sub -----------------------------------------------------------

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=1000)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def emit(self, kind: str, **data) -> dict:
        ev = {"ts": datetime.now(timezone.utc).isoformat(), "kind": kind, **data}
        if kind == "status" and data.get("status"):
            self.status = data["status"]        # keep the field in step with events
        if kind == "report" and data.get("text"):
            self.report = data["text"]
        with self._lock:
            self.history.append(ev)
            if len(self.run_log) < 50_000:
                self.run_log.append(ev)
            if len(self.history) > 1000:
                self.history = self.history[-1000:]
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(ev)
            except queue.Full:
                pass
        sink = self.on_event
        if sink is not None:
            try:
                sink(ev)
            except Exception:  # noqa: BLE001 — a sink must never break a run  # nosec B110 -- best-effort: a failure here means no data, not a fault
                pass
        return ev

    def set_status(self, status: str) -> None:
        self.status = status
        self.emit("status", status=status)

    # -- steering (operator -> agent) -------------------------------------

    def steer(self, text: str) -> None:
        if text and text.strip():
            self._steer.put(text.strip())
            self.emit("steer", text=text.strip())

    def drain_steer(self) -> list[str]:
        out = []
        while True:
            try:
                out.append(self._steer.get_nowait())
            except queue.Empty:
                break
        return out

    # -- ask/answer (agent <-> operator) ----------------------------------

    def ask(self, question: str, timeout: int = 900) -> str | None:
        """Block until the operator answers. None on timeout, or when the run is stopped."""
        qid = f"q{int(time.time()*1000)}"
        self.pending_question = {"id": qid, "question": question}
        self.emit("question", id=qid, question=question)
        end = time.time() + timeout
        with self._cond:
            while qid not in self._answers and time.time() < end and not self._stopped.is_set():
                self._cond.wait(0.5)
            ans = self._answers.pop(qid, None)
        self.pending_question = None
        self.emit("answered", id=qid, text=ans or "(no answer)")
        return ans

    def answer(self, qid: str, text: str) -> None:
        with self._cond:
            self._answers[qid] = text
            self._cond.notify_all()

    # -- tool approval (operator policy "ask") ------------------------------

    def request_approval(self, tool: str, target: str, timeout: int = 180) -> bool:
        """Block until the operator decides. No answer, or a halt, means no."""
        with self._cond:
            qid = f"a{time.time_ns()}"
            self.approvals[qid] = {"id": qid, "tool": tool, "target": target}
        self.emit("approval_request", id=qid, tool=tool, target=target,
                  text=f"Approval needed: {tool} {target}")
        end = time.time() + timeout
        with self._cond:
            while qid not in self._decisions and time.time() < end and not self._stopped.is_set():
                self._cond.wait(0.5)
            allowed = self._decisions.pop(qid, False) and not self._stopped.is_set()
            self.approvals.pop(qid, None)
        self.emit("approval_decision", id=qid, tool=tool, allowed=allowed,
                  text=f"{'Approved' if allowed else 'Not approved'}: {tool} {target}")
        return allowed

    def decide_approval(self, qid: str, allow: bool) -> bool:
        with self._cond:
            if qid not in self.approvals:
                return False
            self._decisions[qid] = allow
            self._cond.notify_all()
        return True

    # -- per-assessment review gate (operator concludes the run) -----------

    def reset_run(self) -> None:
        """Clear all per-assessment state so the next run starts fresh."""
        self.run_id = None
        self.operator_notes = []
        self.awaiting_conclusion = False
        self.on_event = None
        self._conclude.clear()
        self._stopped.clear()
        while True:
            try:
                self._continue_q.get_nowait()
            except queue.Empty:
                break

    def add_note(self, text: str) -> None:
        """Record an operator's final thought; it lands in the report."""
        if text and text.strip():
            self.operator_notes.append(text.strip())
            self.emit("operator_note", text=text.strip())

    def request_conclude(self) -> None:
        """Operator chose to close the assessment and generate the report."""
        self._conclude.set()

    def signal_stop(self) -> None:
        """Operator halted the run: release the review gate so the run can end."""
        self._stopped.set()
        self._conclude.set()

    def is_stopped(self) -> bool:
        return self._stopped.is_set()

    def request_continue(self, instructions: str) -> None:
        """Operator wants the agent to look at something else before closing."""
        if instructions and instructions.strip():
            self._continue_q.put(instructions.strip())

    def await_review(self, timeout: int = 900) -> str | None:
        """Block at the review gate after the agent's main pass finishes.

        Returns an instruction string if the operator wants more work done,
        or None to conclude (operator closed, or the timeout elapsed).
        """
        self.awaiting_conclusion = True
        self._conclude.clear()
        self.emit("review", text=("Before I finalize the report — is there anything more "
                                  "you'd like me to check? Add final thoughts, tell me what "
                                  "else to look at, or conclude to generate the report."))
        self.set_status("review")
        end = time.time() + timeout
        try:
            while time.time() < end:
                if self._stopped.is_set():
                    return None
                try:
                    return self._continue_q.get(timeout=1)
                except queue.Empty:
                    pass
                if self._conclude.is_set():
                    self._conclude.clear()
                    return None
            return None
        finally:
            self.awaiting_conclusion = False

    # -- sandbox toggle (operator) ----------------------------------------

    def set_sandbox(self, enabled: bool) -> None:
        self.sandbox_enabled = bool(enabled)
        self.emit("sandbox", enabled=self.sandbox_enabled)

    # -- orchestrator flow controls (operator) ----------------------------

    def set_paused(self, paused: bool) -> None:
        self.paused = bool(paused)
        self.emit("control", paused=self.paused)

    def is_paused(self) -> bool:
        return self.paused

    def obj_command(self, name: str, command: str) -> None:
        """Queue a per-objective command ('skip' a pending one, 'rerun' a done one).
        Applied by the orchestrator at the next wave boundary."""
        if name and command in ("skip", "rerun"):
            with self._lock:
                self._obj_cmds.append((name, command))
            self.emit("control", objective=name, command=command)

    def drain_obj_commands(self) -> list[tuple[str, str]]:
        with self._lock:
            out = self._obj_cmds[:]
            self._obj_cmds.clear()
        return out
