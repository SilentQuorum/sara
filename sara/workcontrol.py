"""Per-intent work control: steer, pause, cancel individual workers.

Send a worker a correction without stopping it, or pause, resume and cancel it.
Also holds the wave controls and the parallel limit. Workers check a shared control plane between
tool calls and act on pending commands.

All operator-only: the agent/model has NO tool to issue control commands.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

_log = logging.getLogger("sara.workcontrol")


class WorkerState(Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    DONE = "done"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class SteerMessage:
    """Mid-run course correction injected before the worker's next tool call."""
    text: str
    ts: float = field(default_factory=time.time)
    consumed: bool = False


@dataclass
class WorkerSlot:
    """Tracks one worker intent's lifecycle and control state."""
    intent_id: str
    phase_name: str
    state: WorkerState = WorkerState.PENDING
    steer_queue: list[SteerMessage] = field(default_factory=list)
    cancel_requested: bool = False
    pause_requested: bool = False
    started_at: float = 0.0
    finished_at: float = 0.0
    error: str = ""
    discard: bool = False        # skipped: throw away what this attempt found


MAX_PARALLEL = 8


class WorkControl:
    """Shared control plane for per-intent work management.

    The orchestrator registers workers here; the operator issues commands
    via the API; workers check for commands between tool calls.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._slots: dict[str, WorkerSlot] = {}
        self.limit: int = 0                  # operator's parallel limit; 0 = the run's default
        self._wave: list[str] = []
        self._restart = False

    def register(self, intent_id: str, phase_name: str) -> WorkerSlot:
        with self._lock:
            slot = WorkerSlot(intent_id=intent_id, phase_name=phase_name)
            self._slots[intent_id] = slot
            return slot

    def start(self, intent_id: str) -> None:
        with self._lock:
            slot = self._slots.get(intent_id)
            if slot and slot.state == WorkerState.PENDING:
                slot.state = WorkerState.RUNNING
                slot.started_at = time.time()

    def finish(self, intent_id: str, error: str = "") -> None:
        with self._lock:
            slot = self._slots.get(intent_id)
            if not slot:
                return
            slot.finished_at = time.time()
            if error:
                slot.state = WorkerState.FAILED
                slot.error = error
            elif slot.state == WorkerState.CANCELLED:
                pass  # keep cancelled
            else:
                slot.state = WorkerState.DONE

    # -- operator commands (API-facing) ------------------------------------

    def steer(self, intent_id: str, message: str) -> bool:
        """Inject a course correction without killing the worker."""
        with self._lock:
            slot = self._slots.get(intent_id)
            if not slot or slot.state not in (WorkerState.RUNNING, WorkerState.PAUSED):
                return False
            slot.steer_queue.append(SteerMessage(text=message))
            _log.info("steer %s: %s", intent_id, message[:80])
            return True

    def cancel(self, intent_id: str, discard: bool = False) -> bool:
        with self._lock:
            slot = self._slots.get(intent_id)
            if not slot or slot.state in (WorkerState.DONE, WorkerState.CANCELLED, WorkerState.FAILED):
                return False
            slot.cancel_requested = True
            slot.discard = discard
            slot.state = WorkerState.CANCELLED
            _log.info("cancel %s", intent_id)
            return True

    def pause(self, intent_id: str) -> bool:
        with self._lock:
            slot = self._slots.get(intent_id)
            if not slot or slot.state not in (WorkerState.RUNNING, WorkerState.PENDING):
                return False
            slot.pause_requested = True
            slot.state = WorkerState.PAUSED
            _log.info("pause %s", intent_id)
            return True

    def resume(self, intent_id: str) -> bool:
        with self._lock:
            slot = self._slots.get(intent_id)
            if not slot or slot.state != WorkerState.PAUSED:
                return False
            slot.pause_requested = False
            slot.state = WorkerState.RUNNING if slot.started_at else WorkerState.PENDING
            _log.info("resume %s", intent_id)
            return True

    def set_limit(self, limit: int) -> int:
        self.limit = max(1, min(int(limit), MAX_PARALLEL))
        return self.limit

    # -- waves -------------------------------------------------------------

    def set_wave(self, names: list[str]) -> None:
        with self._lock:
            self._wave = list(names)
            self._restart = False

    def wave(self, action: str) -> int:
        """pause, resume, stop or restart every objective in the running wave.
        Returns how many objectives it applied to."""
        names = list(self._wave)
        if action == "pause":
            return sum(self.pause(n) for n in names)
        if action == "resume":
            return sum(self.resume(n) for n in names)
        if action == "stop":
            return sum(self.cancel(n) for n in names)
        if action == "restart" and names:
            with self._lock:
                self._restart = True
            for n in names:
                self.cancel(n)
            return len(names)
        return 0

    def take_restart(self) -> bool:
        with self._lock:
            wanted, self._restart = self._restart, False
            return wanted

    def slot(self, intent_id: str) -> Optional[WorkerSlot]:
        with self._lock:
            return self._slots.get(intent_id)

    def names(self) -> list[str]:
        with self._lock:
            return list(self._slots)

    # -- worker-facing (called between tool calls) -------------------------

    def check(self, intent_id: str) -> dict:
        """Worker calls this between tool calls. Returns action to take.

        Returns dict with:
          action: "continue" | "steer" | "pause" | "cancel"
          steer_text: combined steering messages (if action == "steer")
        """
        with self._lock:
            slot = self._slots.get(intent_id)
            if not slot:
                return {"action": "continue"}

            if slot.cancel_requested:
                return {"action": "cancel"}

            if slot.pause_requested:
                return {"action": "pause"}

            unconsumed = [s for s in slot.steer_queue if not s.consumed]
            if unconsumed:
                texts = []
                for s in unconsumed:
                    s.consumed = True
                    texts.append(s.text)
                return {"action": "steer", "steer_text": "\n".join(texts)}

            return {"action": "continue"}

    def wait_if_paused(self, intent_id: str, timeout: float = 300) -> bool:
        """Block until resumed or timeout. Returns True if resumed."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                slot = self._slots.get(intent_id)
                if not slot or not slot.pause_requested:
                    return True
                if slot.cancel_requested:
                    return False
            time.sleep(0.3)
        return False

    # -- queries -----------------------------------------------------------

    def list_workers(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "intent_id": s.intent_id,
                    "phase_name": s.phase_name,
                    "state": s.state.value,
                    "started_at": s.started_at,
                    "finished_at": s.finished_at,
                    "pending_steers": len([m for m in s.steer_queue if not m.consumed]),
                    "error": s.error,
                }
                for s in self._slots.values()
            ]

    def get_worker(self, intent_id: str) -> Optional[dict]:
        workers = self.list_workers()
        return next((w for w in workers if w["intent_id"] == intent_id), None)

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for s in self._slots.values()
                       if s.state in (WorkerState.RUNNING, WorkerState.PAUSED))

    def clear_finished(self) -> int:
        with self._lock:
            finished = [k for k, s in self._slots.items()
                        if s.state in (WorkerState.DONE, WorkerState.CANCELLED, WorkerState.FAILED)]
            for k in finished:
                del self._slots[k]
            return len(finished)
