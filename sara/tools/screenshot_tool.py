"""Visual capture of a web endpoint via a locally installed headless browser.

Purely observational: loads one URL and saves a PNG so the human reviewing
the report can see what the page actually looks like (login pages, admin
panels, error pages, default install screens — things text-only recon
misses). Nothing is typed, clicked, or submitted.

Not installed by tools/install.sh — this reuses whatever Chrome/Chromium the
operator's machine already has, so the stdlib-only core never grows a heavy
browser dependency. If none is found, this degrades like any other missing
binary: a clear message, no crash.
"""

from __future__ import annotations

import re
import shutil
import os
import time
from pathlib import Path

from .base import ToolResult, run_cmd

_ROOT = Path(os.environ.get("SARA_HOME") or Path(__file__).resolve().parents[2]).resolve()
_OUT_DIR = _ROOT / "evidence" / "screenshots"

# Checked in order. Linux package names first, then common macOS app-bundle
# paths for people who installed Chrome/Chromium the normal way (not brew).
_CANDIDATES = [
    "chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]
INSTALL = "install Google Chrome or Chromium normally, or `brew install --cask google-chrome`"


def _browser() -> str | None:
    for c in _CANDIDATES:
        if c.startswith("/"):
            if Path(c).is_file():
                return c
        elif shutil.which(c):
            return c
    return None


def available() -> bool:
    """Registry availability check — several candidate binaries, not one."""
    return _browser() is not None


def _slug(target: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_.-]", "_", target)[:120]
    return f"{s}_{int(time.time())}.png"


def run(target: str, timeout: int = 25) -> ToolResult:
    browser = _browser()
    if not browser:
        return ToolResult(
            tool="screenshot", target=target, ok=False,
            summary=f"no headless browser found on PATH ({', '.join(_CANDIDATES[:4])}, ...). "
                    f"Install one to enable this tool: {INSTALL}.",
        )
    url = target if "://" in target else "https://" + target
    _OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = _OUT_DIR / _slug(target)
    argv = [
        browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--window-size=1366,900", "--virtual-time-budget=5000",
        "--disable-sync", "--no-first-run",
        f"--screenshot={out_path}", url,
    ]
    rc, out, err = run_cmd(argv, timeout=timeout)
    if rc != 0 or not out_path.exists() or out_path.stat().st_size == 0:
        return ToolResult(
            tool="screenshot", target=target, ok=False,
            summary=f"screenshot failed (rc={rc}): {(err or out or '').strip()[:300]}",
        )
    rel = out_path.relative_to(_ROOT)
    return ToolResult(
        tool="screenshot", target=target, ok=True,
        summary=f"saved {rel} ({out_path.stat().st_size} bytes)",
        data={"path": str(rel), "file": out_path.name},
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "screenshot",
        "description": (
            "Capture a PNG screenshot of one in-scope URL with a locally installed "
            "headless Chrome/Chromium. Read-only — loads the page, nothing is "
            "clicked or submitted. Useful for login pages, admin panels, default "
            "install screens and anything else worth seeing, not just reading."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL or host (in scope)."},
            },
            "required": ["target"],
        },
    },
}
