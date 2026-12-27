"""Settlement / budget-aware wrap-up for workers and assessments.

When a timeout or token budget is about to expire, workers enter a wrap-up
phase: they stop starting new tool calls and write back their current
findings before terminating gracefully.

All operator-only configuration: the agent has no tool to change budgets.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field

_log = logging.getLogger("sara.settlement")


@dataclass
class Budget:
    """Tracks time and token budgets for an assessment or worker."""
    max_seconds: float = 0  # 0 = unlimited
    max_tokens: int = 0     # 0 = unlimited
    started_at: float = field(default_factory=time.time)
    tokens_used: int = 0
    settlement_ratio: float = 0.85  # enter settlement at 85% of budget

    @property
    def elapsed(self) -> float:
        return time.time() - self.started_at

    @property
    def time_remaining(self) -> float:
        if self.max_seconds <= 0:
            return float("inf")
        return max(0, self.max_seconds - self.elapsed)

    @property
    def tokens_remaining(self) -> int:
        if self.max_tokens <= 0:
            return 2**31
        return max(0, self.max_tokens - self.tokens_used)

    @property
    def in_settlement(self) -> bool:
        if self.max_seconds > 0:
            if self.elapsed >= self.max_seconds * self.settlement_ratio:
                return True
        if self.max_tokens > 0:
            if self.tokens_used >= self.max_tokens * self.settlement_ratio:
                return True
        return False

    @property
    def exhausted(self) -> bool:
        if self.max_seconds > 0 and self.elapsed >= self.max_seconds:
            return True
        if self.max_tokens > 0 and self.tokens_used >= self.max_tokens:
            return True
        return False

    def record_tokens(self, n: int) -> None:
        self.tokens_used += n

    def status(self) -> dict:
        return {
            "elapsed_seconds": round(self.elapsed, 1),
            "max_seconds": self.max_seconds,
            "tokens_used": self.tokens_used,
            "max_tokens": self.max_tokens,
            "time_remaining": round(self.time_remaining, 1) if self.time_remaining != float("inf") else None,
            "tokens_remaining": self.tokens_remaining if self.max_tokens > 0 else None,
            "in_settlement": self.in_settlement,
            "exhausted": self.exhausted,
        }


SETTLEMENT_PROMPT = """\
⚠ SETTLEMENT MODE — budget is running low.

You are entering wrap-up. Do NOT start new tool calls or investigations.
Instead:
1. Write back ALL findings discovered so far as structured observations
2. Summarize what you explored and what remains unexplored
3. Record any partial results or hypotheses for future runs
4. Terminate cleanly

Time remaining: {time_remaining}s | Tokens remaining: {tokens_remaining}
"""


class SettlementManager:
    """Manages budget tracking and settlement for assessments."""

    def __init__(self):
        self._budgets: dict[str, Budget] = {}

    def create_budget(self, assessment_id: str, *,
                      max_seconds: float = 0,
                      max_tokens: int = 0,
                      settlement_ratio: float = 0.85) -> Budget:
        budget = Budget(
            max_seconds=max_seconds,
            max_tokens=max_tokens,
            settlement_ratio=settlement_ratio,
        )
        self._budgets[assessment_id] = budget
        return budget

    def get_budget(self, assessment_id: str) -> Budget | None:
        return self._budgets.get(assessment_id)

    def record_tokens(self, assessment_id: str, n: int) -> None:
        b = self._budgets.get(assessment_id)
        if b:
            b.record_tokens(n)

    def should_settle(self, assessment_id: str) -> bool:
        b = self._budgets.get(assessment_id)
        return b.in_settlement if b else False

    def is_exhausted(self, assessment_id: str) -> bool:
        b = self._budgets.get(assessment_id)
        return b.exhausted if b else False

    def settlement_prompt(self, assessment_id: str) -> str:
        b = self._budgets.get(assessment_id)
        if not b:
            return ""
        tr = round(b.time_remaining, 0) if b.time_remaining != float("inf") else "unlimited"
        tkr = b.tokens_remaining if b.max_tokens > 0 else "unlimited"
        return SETTLEMENT_PROMPT.format(time_remaining=tr, tokens_remaining=tkr)

    def remove(self, assessment_id: str) -> None:
        self._budgets.pop(assessment_id, None)

    def list_budgets(self) -> list[dict]:
        return [
            {"assessment_id": k, **v.status()}
            for k, v in self._budgets.items()
        ]
