"""Offline Python ANALYSIS sandbox.

Lets the agent run Python to derive MORE findings from data already collected
(correlate versions, parse banners, score risk, regex over endpoints, etc.).

This is deliberately NOT a general code-execution tool:
  * no network — macOS `sandbox-exec` denies all network, and an import
    blocklist refuses socket/ssl/http/urllib/subprocess/ctypes/... as defence
    in depth;
  * writes confined to a throwaway temp dir;
  * runs in an isolated interpreter (`-I -S`) with a wall-clock timeout and a
    bounded output.

The code receives the collected findings as a variable `findings` (a list of
observation dicts) and should `print()` what it derives. It cannot reach the
target or the network, so it can analyse but never scan or exploit.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 -- the subprocess module is used only for the vetted scanner and CLI calls
import sys
import tempfile

from .base import ToolResult

_BLOCKED = (
    "socket, ssl, http, urllib, urllib2, httplib, ftplib, smtplib, poplib, "
    "imaplib, telnetlib, nntplib, asyncio, selectors, subprocess, ctypes, "
    "multiprocessing, socketserver, requests, aiohttp, paramiko, pycurl"
)

_HARNESS = '''\
import json, sys, builtins
_BLOCK = set("%s".replace(",", " ").split())
_real = builtins.__import__
def _guard(name, *a, **k):
    if name.split(".")[0] in _BLOCK:
        raise ImportError("module %%r is blocked in the offline analysis sandbox" %% name)
    return _real(name, *a, **k)
builtins.__import__ = _guard
findings = json.load(open(sys.argv[1]))
code = open(sys.argv[2]).read()
exec(code, {"findings": findings, "__name__": "__analysis__"})
''' % _BLOCKED

# Plain harness for the OPERATOR-enabled unsandboxed path: no import guard.
_HARNESS_PLAIN = '''\
import json, sys
findings = json.load(open(sys.argv[1]))
code = open(sys.argv[2]).read()
exec(code, {"findings": findings, "__name__": "__analysis__"})
'''


def _sandbox_profile(tmpdir: str) -> str:
    """No network, no writes outside tmpdir, no reading user data, and nothing
    may be executed except the Python interpreter itself."""
    q = json.dumps   # quote a path for the profile language
    python = [os.path.realpath(sys.base_prefix), os.path.realpath(sys.base_exec_prefix)]
    runtime = " ".join(f"(subpath {q(p)})" for p in dict.fromkeys(python))
    interpreters = " ".join(f"(literal {q(p)})" for p in
                            dict.fromkeys([sys.executable, os.path.realpath(sys.executable)]))
    private = " ".join(f"(subpath {q(p)})" for p in (
        "/Users", "/Volumes", "/private/tmp", "/private/var/folders",
        "/private/var/root", os.path.realpath(os.path.expanduser("~"))))
    return (
        "(version 1)"
        "(allow default)"
        "(deny network*)"
        '(deny file-write* (subpath "/"))'
        f"(allow file-write* (subpath {q(tmpdir)}))"
        '(allow file-write-data (literal "/dev/null"))'
        f"(deny file-read-data {private})"
        f"(allow file-read-data (subpath {q(tmpdir)}) {runtime})"
        "(deny process-exec*)"
        f"(allow process-exec* {interpreters} {runtime})"
    )


def sandbox_available() -> bool:
    return shutil.which("sandbox-exec") is not None


def run(code: str, findings=None, sandbox: bool = True, timeout: int = 20) -> ToolResult:
    """Run model-written analysis code.

    sandbox=True (default): network-denied via sandbox-exec + import blocklist,
      isolated interpreter, writes confined to a temp dir.
    sandbox=False: OPERATOR-ENABLED ONLY. Full network + filesystem access and
      every import. Never selectable by the model — the caller sets this from a
      human CLI flag. Not scope-checked.
    """
    if not code or not code.strip():
        return ToolResult("analyze", "(offline)", False, "no analysis code was provided")
    if sandbox and not sandbox_available():
        # fail closed: an import blocklist alone is not a boundary
        return ToolResult("analyze", "(offline)", False,
                          "analysis refused: no OS sandbox (sandbox-exec) on this system")
    td = os.path.realpath(tempfile.mkdtemp(prefix="analyze_"))
    try:
        fp = os.path.join(td, "findings.json")
        cp = os.path.join(td, "user_code.py")
        hp = os.path.join(td, "harness.py")
        with open(fp, "w") as fh:
            json.dump(findings if findings is not None else [], fh, default=str)
        with open(cp, "w") as fh:
            fh.write(code)
        with open(hp, "w") as fh:
            fh.write(_HARNESS if sandbox else _HARNESS_PLAIN)

        env = None
        if sandbox:
            argv = [sys.executable, "-I", "-S", hp, fp, cp]
            argv = ["sandbox-exec", "-p", _sandbox_profile(td)] + argv
            boundary = "network-denied sandbox"
            # never inherit the server environment: it holds API keys
            env = {"PATH": "/usr/bin:/bin", "HOME": td, "TMPDIR": td, "LANG": "en_US.UTF-8"}
        else:
            argv = [sys.executable, hp, fp, cp]   # full access, operator opt-in
            boundary = "UNSANDBOXED (full network+fs; operator-enabled)"

        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd=td, env=env)  # nosec B603 -- argv list, no shell; arguments come from the operator or vetted tool code
        except subprocess.TimeoutExpired:
            return ToolResult("analyze", "(offline)", False, f"analysis timed out after {timeout}s")

        out, err = p.stdout.strip(), p.stderr.strip()
        ok = p.returncode == 0
        summary = f"analysis exit={p.returncode} [{boundary}]; {len(out)} chars output"
        body = out if out else f"[no stdout]\n{err}"
        return ToolResult("analyze", "(offline findings)", ok, summary, raw=body[:6000])
    finally:
        shutil.rmtree(td, ignore_errors=True)


SCHEMA = {
    "type": "function",
    "function": {
        "name": "analyze",
        "description": (
            "Run OFFLINE Python to derive more findings from data already collected. "
            "Your code gets a variable `findings` (list of observation dicts from prior "
            "tool runs) and should print() what it derives — correlations, parsed "
            "versions, risk scoring, notable endpoints. No network access: it cannot "
            "scan, connect, or exploit; it only analyses collected data."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Python source; read `findings`, print results."},
            },
            "required": ["code"],
        },
    },
}
