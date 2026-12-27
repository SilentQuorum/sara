"""Skills: detection-only playbooks the agent can load on demand.

Each skill is a directory under sara/skills/<name>/SKILL.md with a small
YAML-ish frontmatter (name, description) and a markdown body. The agent sees
only the name+description list by default (cheap, like the tool catalog) and
loads a skill's full body only when it decides the task needs that specific
depth of guidance — this keeps the baseline prompt small while still letting
the agent go deep on, say, WordPress or JS-bundle API recon when it matters.

Operator-only to add/remove from disk (these ship with the repo); the agent
can only READ an existing skill by name, never create or edit one — there is
no tool for that, by the same pattern as scope/policy.
"""

from __future__ import annotations

import re
from pathlib import Path

_FRONTMATTER = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.DOTALL)


def _parse(text: str) -> tuple[dict, str]:
    m = _FRONTMATTER.match(text)
    if not m:
        return {}, text
    meta: dict = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip()
    return meta, m.group(2).strip()


class SkillStore:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root else Path(__file__).resolve().parent / "skills"
        self._cache: dict[str, tuple[dict, str]] = {}
        self._load_all()

    def _load_all(self) -> None:
        if not self.root.is_dir():
            return
        for d in sorted(self.root.iterdir()):
            f = d / "SKILL.md"
            if d.is_dir() and f.is_file():
                try:
                    meta, body = _parse(f.read_text())
                except OSError:
                    continue
                name = meta.get("name") or d.name
                self._cache[name] = (meta, body)

    def list(self) -> list[dict]:
        """Name + description only — cheap enough for every prompt."""
        return [{"name": name, "description": meta.get("description", "")}
                for name, (meta, _body) in sorted(self._cache.items())]

    def names(self) -> list[str]:
        return sorted(self._cache)

    def load(self, name: str) -> str | None:
        """The full playbook body, or None if no such skill exists."""
        entry = self._cache.get(name)
        return entry[1] if entry else None
