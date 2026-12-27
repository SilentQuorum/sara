"""Web content discovery wrapper (feroxbuster / ffuf / gobuster).

Active directory/endpoint enumeration against an authorized host. Uses
whichever supported tool is installed. This finds paths; it does not attack
them.
"""

from __future__ import annotations

from .base import ToolResult, binary_available, not_installed, run_cmd

# order of preference
CANDIDATES = ["feroxbuster", "ffuf", "gobuster"]
INSTALL = "brew install feroxbuster  (or ffuf / gobuster)"
import os as _os
# the wordlist tools/install.sh downloads into the repo, plus common system paths
_REPO_WORDLIST = _os.path.join(
    _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))),
    "tools", "wordlists", "common.txt")
DEFAULT_WORDLIST_HINTS = [
    _REPO_WORDLIST,
    "/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
]


def _first_wordlist(explicit: str | None) -> str | None:
    import os
    if explicit and os.path.exists(explicit):
        return explicit
    for p in DEFAULT_WORDLIST_HINTS:
        if os.path.exists(p):
            return p
    return None


def run(target: str, wordlist: str | None = None, timeout: int = 240) -> ToolResult:
    tool = next((c for c in CANDIDATES if binary_available(c)), None)
    if tool is None:
        return not_installed("content", target, "feroxbuster/ffuf/gobuster", INSTALL)
    url = target if "://" in target else "https://" + target
    wl = _first_wordlist(wordlist)
    # all three back-ends need a wordlist (feroxbuster has no built-in list)
    if not wl:
        return ToolResult("content", target, False,
                          f"{tool} needs a wordlist and none was found. "
                          f"Install seclists (brew install seclists) or pass wordlist=.")

    if tool == "feroxbuster":
        # --silent already suppresses the banner/progress; -q/--quiet conflicts with it.
        argv = ["feroxbuster", "-u", url, "--silent", "-w", wl]
    elif tool == "ffuf":
        argv = ["ffuf", "-u", url.rstrip("/") + "/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403", "-s"]
    else:  # gobuster
        argv = ["gobuster", "dir", "-u", url, "-w", wl, "-q"]

    rc, out, err = run_cmd(argv, timeout=timeout)
    hits = [l.strip() for l in out.splitlines() if l.strip()]
    return ToolResult(
        "content", target, rc == 0,
        f"{tool}: {len(hits)} path(s) discovered",
        data={"tool": tool, "wordlist": wl, "hits": hits[:200]},
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "content",
        "description": "Discover hidden paths/endpoints on an in-scope web host using feroxbuster/ffuf/gobuster.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host/URL (in scope)."},
            },
            "required": ["target"],
        },
    },
}
