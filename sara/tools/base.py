"""Tool base: safe subprocess runner + scope gate + evidence.

Tools never use a shell. The target argument is always checked against scope
BEFORE the binary is executed. A missing binary degrades to a clear
"not_installed" result instead of crashing.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 -- the subprocess module is used only for the vetted scanner and CLI calls
import threading
import time
from dataclasses import dataclass
from pathlib import Path

# Make tools installed self-contained by tools/install.sh (whatweb, wafw00f, any
# Go tools) discoverable without a system-wide PATH change. tools/bin lives at
# the repo root: this file is <root>/sara/tools/base.py.
_LOCAL_BIN = Path(__file__).resolve().parents[2] / "tools" / "bin"
if _LOCAL_BIN.is_dir() and str(_LOCAL_BIN) not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = f"{_LOCAL_BIN}{os.pathsep}{os.environ.get('PATH', '')}"

# -- per-thread command capture (observability) --------------------------------
# Every subprocess a tool runs passes through run_cmd(). We record the exact
# argv, exit code, stdout/stderr and duration into a THREAD-LOCAL buffer so the
# agent can surface the real logs to the dashboard. Thread-local keeps parallel
# orchestrator workers from mixing each other's commands.
_capture = threading.local()
TIMED_OUT = 124   # run_cmd's exit code for a command stopped at its time limit


def start_capture() -> None:
    _capture.cmds = []


def drain_capture() -> list[dict]:
    cmds = getattr(_capture, "cmds", None) or []
    _capture.cmds = None          # deactivate: stray commands between tools aren't captured
    return cmds


def _record_cmd(entry: dict) -> None:
    lst = getattr(_capture, "cmds", None)
    if lst is not None:          # only while a capture is active
        lst.append(entry)


@dataclass
class ToolResult:
    tool: str
    target: str
    ok: bool
    summary: str
    data: dict | None = None
    raw: str = ""

    def to_model(self) -> str:
        """Compact string handed back to the LLM (keep it small)."""
        head = f"[{self.tool}] target={self.target} ok={self.ok}\n{self.summary}"
        raw = self.raw.strip()
        # Pure-Python tools return structured data and no raw text. Without this
        # the model learns "12 interesting paths" but never which ones.
        if not raw and self.data:
            raw = json.dumps(self.data, separators=(",", ":"), default=str)
        if raw:
            if len(raw) > 4000:
                raw = raw[:4000] + "\n...[truncated]..."
            head += f"\n--- raw ---\n{raw}"
        return head


def binary_available(name: str) -> bool:
    return shutil.which(name) is not None


def run_cmd(argv: list[str], timeout: int = 120, input_text: str | None = None) -> tuple[int, str, str]:
    """Run argv (no shell). Returns (rc, stdout, stderr).

    `input_text`, when given, is fed to the process on stdin (for tools like
    waybackurls that take their target list there). No shell is ever used.

    Also records the exact command, exit code, output and duration into the
    active thread-local capture (if any) for dashboard observability.
    """
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,  # nosec B603 -- argv list, no shell; arguments come from the operator or vetted tool code
            input=input_text,
        )
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        # keep what the scanner printed before the limit (bytes, even with text=True)
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        rc, err = TIMED_OUT, f"timeout after {timeout}s"
    except FileNotFoundError:
        rc, out, err = 127, "", f"binary not found: {argv[0]}"
    _record_cmd({"cmd": " ".join(argv), "rc": rc, "out": out or "", "err": err or "",
                 "ms": int((time.monotonic() - t0) * 1000)})
    return rc, out, err


def not_installed(tool: str, target: str, binary: str, install_hint: str) -> ToolResult:
    return ToolResult(
        tool=tool,
        target=target,
        ok=False,
        summary=(
            f"{binary!r} is not installed, so this scan could not run. "
            f"Install it with: {install_hint}. Report this to the operator "
            f"and continue with available tools."
        ),
    )
