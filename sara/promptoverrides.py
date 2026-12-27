"""Prompt overrides — operator-editable system prompt templates per agent mode.

Stored in a JSON file. Each override is keyed by agent mode (orchestrate,
iterate, react, simple) and can contain template variables that are filled
at runtime.

Operator-only: the agent has no tool to change prompts.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from string import Template

from .fsutil import atomic_write

_log = logging.getLogger("sara.promptoverrides")

DEFAULT_VARS = {
    "target": "",
    "scope_summary": "",
    "tools_available": "",
    "time_now": "",
    "assessment_id": "",
    "worker_tag": "",
}


class PromptOverrides:
    """Manage per-agent-mode system prompt overrides."""

    def __init__(self, path: str | Path):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._data: dict[str, dict] = self._load()

    def _load(self) -> dict:
        try:
            return json.loads(self._path.read_text())
        except Exception:
            return {}

    def _save(self) -> None:
        atomic_write(self._path, json.dumps(self._data, indent=2))

    def set_override(self, mode: str, system_prompt: str,
                     wrapup_prompt: str = "",
                     wrapup_max_turns: int = 0,
                     description: str = "") -> dict:
        """Set a prompt override for an agent mode.

        Templates use $variable syntax (Python string.Template).
        Available variables: $target, $scope_summary, $tools_available,
        $time_now, $assessment_id, $worker_tag
        """
        self._data[mode] = {
            "mode": mode,
            "system_prompt": system_prompt,
            "wrapup_prompt": wrapup_prompt,
            "wrapup_max_turns": wrapup_max_turns,
            "description": description,
        }
        self._save()
        _log.info("prompt override set for mode=%s", mode)
        return self._data[mode]

    def get_override(self, mode: str) -> dict | None:
        return self._data.get(mode)

    def render_system(self, mode: str, variables: dict | None = None,
                      fallback: str = "") -> str:
        """Render the system prompt for a mode, with variable substitution.

        Falls back to the provided default if no override exists.
        """
        ovr = self._data.get(mode)
        if not ovr or not ovr.get("system_prompt"):
            return fallback
        vs = dict(DEFAULT_VARS)
        if variables:
            vs.update(variables)
        try:
            return Template(ovr["system_prompt"]).safe_substitute(vs)
        except Exception:
            return fallback

    def render_wrapup(self, mode: str, variables: dict | None = None,
                      fallback: str = "") -> str:
        ovr = self._data.get(mode)
        if not ovr or not ovr.get("wrapup_prompt"):
            return fallback
        vs = dict(DEFAULT_VARS)
        if variables:
            vs.update(variables)
        try:
            return Template(ovr["wrapup_prompt"]).safe_substitute(vs)
        except Exception:
            return fallback

    def wrapup_max_turns(self, mode: str) -> int:
        ovr = self._data.get(mode)
        return ovr.get("wrapup_max_turns", 0) if ovr else 0

    def delete_override(self, mode: str) -> bool:
        if mode in self._data:
            del self._data[mode]
            self._save()
            return True
        return False

    def list_overrides(self) -> list[dict]:
        return list(self._data.values())
