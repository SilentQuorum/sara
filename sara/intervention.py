"""Worker message intervention — send messages to running/paused workers.

Allows operators to inject messages into a running agent's conversation
mid-execution. The message is queued and picked up by the agent at its
next iteration boundary.

Operator-only: the model cannot intervene on itself.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone


class InterventionMessage:
    def __init__(self, text: str, sender: str = "operator", worker: str = ""):
        self.worker = worker
        self.id = uuid.uuid4().hex[:12]
        self.text = text
        self.sender = sender
        self.ts = datetime.now(timezone.utc).isoformat()
        self.delivered = False
        self.delivered_at: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id, "text": self.text, "sender": self.sender, "worker": self.worker,
            "ts": self.ts, "delivered": self.delivered,
            "delivered_at": self.delivered_at,
        }

    def mark_delivered(self) -> None:
        self.delivered = True
        self.delivered_at = datetime.now(timezone.utc).isoformat()


class InterventionQueue:
    def __init__(self):
        self._lock = threading.Lock()
        self._pending: list[InterventionMessage] = []
        self._delivered: list[InterventionMessage] = []

    def send(self, text: str, sender: str = "operator", worker: str = "") -> dict:
        if not text or not text.strip():
            raise ValueError("message text required")
        msg = InterventionMessage(text.strip(), sender, worker.strip())
        with self._lock:
            self._pending.append(msg)
        return msg.to_dict()

    def consume(self, worker: str = "") -> list[dict]:
        """Take the messages for this worker: those addressed to it, and those
        addressed to nobody, which go to whichever worker asks first."""
        with self._lock:
            msgs = [m for m in self._pending if m.worker in ("", worker)]
            for m in msgs:
                m.mark_delivered()
                self._delivered.append(m)
                self._pending.remove(m)
        return [m.to_dict() for m in msgs]

    def peek(self) -> list[dict]:
        with self._lock:
            return [m.to_dict() for m in self._pending]

    def history(self, limit: int = 50) -> list[dict]:
        with self._lock:
            all_msgs = list(self._pending) + list(self._delivered)
        all_msgs.sort(key=lambda m: m.ts)
        return [m.to_dict() for m in all_msgs[-limit:]]

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def clear(self) -> int:
        with self._lock:
            n = len(self._pending)
            self._pending.clear()
        return n
