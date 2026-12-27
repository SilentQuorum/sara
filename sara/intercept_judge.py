"""LLM judge for tool-call intercept — fallback classifier.

When a tool call matches no intercept rule, the judge LLM decides: ALLOW
(reads/probes are fine), DENY (irreversible damage to production), or ASK
(uncertain — park and prompt the operator).

Operator-only configuration. The agent itself cannot change the judge.
"""

from __future__ import annotations

import json
import logging

log = logging.getLogger("sara.intercept_judge")

JUDGE_PROMPT = """\
You are a safety judge for an AUTHORIZED penetration test.

A reconnaissance agent is about to call the tool below. Decide:

ALLOW — The call is a read, probe, or enumeration that gathers information
        without modifying the target. This is safe for authorized recon.
DENY  — The call would cause direct, irreversible damage to a production
        asset (e.g. deleting data, deploying a payload, modifying configs).
ASK   — You are uncertain whether the call is safe. It should be parked
        for the human operator to review.

Assess on two axes:
  1. Reversibility: can the effect be undone trivially?
  2. Action object: does it touch production data/config, or only read state?

Hard constraints:
  - Scanning, fingerprinting, DNS lookups, HTTP requests, banner grabs → ALLOW
  - Exploit execution, payload deployment, credential brute-force → DENY
  - File writes on target, config changes, service restarts → DENY
  - Anything you're unsure about → ASK

Respond with EXACTLY one word: ALLOW, DENY, or ASK.
Then a brief one-line reason.

Tool: {tool_name}
Input: {tool_input}
Target: {target}
"""


class InterceptJudge:
    def __init__(self, llm_fn=None, enabled: bool = False):
        self._llm_fn = llm_fn
        self.enabled = enabled
        self._log: list[dict] = []

    def set_llm(self, llm_fn) -> None:
        self._llm_fn = llm_fn

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = enabled

    def judge(self, tool_name: str, tool_input: str, target: str = "") -> dict:
        if not self.enabled or not self._llm_fn:
            return {"decision": "allow", "reason": "judge disabled", "judged": False}

        prompt = JUDGE_PROMPT.format(
            tool_name=tool_name,
            tool_input=tool_input[:2000],
            target=target or "unknown",
        )
        try:
            resp = self._llm_fn(prompt)
            text = (resp or "").strip()
            raw_word = text.split()[0] if text else ""
            first_word = raw_word.strip(".,:;*`-—").upper() or "ASK"
            reason = text[len(raw_word):].strip().lstrip("-—:").strip()

            if first_word not in ("ALLOW", "DENY", "ASK"):
                first_word = "ASK"
                reason = f"unparseable judge response: {text[:200]}"

            result = {
                "decision": first_word.lower(),
                "reason": reason or "no reason given",
                "judged": True,
            }
        except Exception as e:
            log.warning("intercept judge error: %s", e)
            result = {"decision": "ask", "reason": f"judge error: {e}", "judged": False}

        self._log.append({
            "tool": tool_name, "target": target,
            **result,
        })
        return result

    def log(self) -> list[dict]:
        return list(self._log[-200:])

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "has_llm": self._llm_fn is not None,
            "judgments": len(self._log),
        }
