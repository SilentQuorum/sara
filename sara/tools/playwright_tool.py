"""Playwright tool — headless browser analysis of dynamic pages.

Loads a page in Chromium to screenshot it, extract the rendered DOM, evaluate a
read-only expression, or list its links, requests, forms and scripts.

Needs the `playwright` npm package in the project root plus its Chromium build:
    npm install playwright && npx playwright install chromium

Detection/enumeration only — no exploitation.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 -- the subprocess module is used only for the vetted scanner and CLI calls
import tempfile
import time
from pathlib import Path

from .base import ToolResult

ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "evidence" / "screenshots"
INSTALL_HINT = "Install in the project root: npm install playwright && npx playwright install chromium"
ACTIONS = ("screenshot", "dom", "evaluate", "crawl")

SCHEMA = {
    "type": "function",
    "function": {
        "name": "playwright",
        "description": ("Headless browser automation: screenshot, DOM extract, JS execute, "
                        "SPA crawl. For dynamic content that static probes miss."),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL to browse"},
                "action": {"type": "string", "description": "screenshot|dom|evaluate|crawl"},
                "script": {"type": "string",
                           "description": "JS function body to run in the page (action=evaluate)"},
                "selector": {"type": "string", "description": "CSS selector to target"},
                "wait_ms": {"type": "integer", "description": "Wait for page load (ms)"},
                "timeout": {"type": "integer", "description": "Timeout in seconds"},
            },
            "required": ["target"],
        },
    },
}

# Arguments arrive as JSON in argv and are never pasted into the script text.
_SCRIPT = """
import { chromium } from 'playwright';
const a = JSON.parse(process.argv[2]);
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage();
  const requests = new Set();
  page.on('request', r => requests.add(r.url()));
  await page.goto(a.target, { timeout: a.timeout * 1000 });
  await page.waitForTimeout(a.wait_ms);
  let out;
  if (a.action === 'screenshot') {
    await page.screenshot({ path: a.path });
    out = { title: await page.title(), url: page.url(), path: a.path };
  } else if (a.action === 'dom') {
    out = { html: (await page.locator(a.selector).first().innerHTML()).substring(0, 50000) };
  } else if (a.action === 'evaluate') {
    out = { result: await page.evaluate(body => new Function(body)(), a.script) };
  } else {
    const all = (sel, fn) => page.locator(sel).evaluateAll(fn);
    const links = await all('a[href]', els => els.map(e => e.href).filter(h => h.startsWith('http')));
    out = {
      page_links: [...new Set(links)].slice(0, 100),
      network_requests: [...requests].slice(0, 100),
      forms: (await all('form', els => els.map(e => ({ action: e.action, method: e.method })))).slice(0, 20),
      external_scripts: (await all('script[src]', els => els.map(e => e.src))).slice(0, 50),
    };
  }
  console.log(JSON.stringify(out));
} finally {
  await browser.close();
}
"""


def available() -> bool:
    return shutil.which("node") is not None and (ROOT / "node_modules" / "playwright").is_dir()


def run(target: str, action: str = "screenshot", script: str = "",
        selector: str = "", wait_ms: int = 5000, timeout: int = 30,
        **_kw) -> ToolResult:
    def fail(summary: str, raw: str = "") -> ToolResult:
        return ToolResult("playwright", target, False, summary, raw=raw)

    action = action or "screenshot"
    if not target:
        return fail("no target")
    if action not in ACTIONS:
        return fail(f"unknown action: {action}", "Valid actions: " + ", ".join(ACTIONS))
    if action == "evaluate" and not script:
        return fail("no script provided")
    if not available():
        return fail("playwright not installed", INSTALL_HINT)

    args = {"target": target if "://" in target else f"https://{target}",
            "action": action, "script": script, "selector": selector or "body",
            "wait_ms": max(0, min(int(wait_ms), 30_000)), "timeout": int(timeout)}
    if action == "screenshot":
        SHOTS.mkdir(parents=True, exist_ok=True)
        args["path"] = str(SHOTS / f"playwright-{time.time_ns()}.png")

    try:
        rc, out, err = _run_node(args, int(timeout) + 20)
        if rc != 0:
            return fail("playwright failed", (err or out)[-2000:])
        data = json.loads(out.strip().splitlines()[-1])
    except (OSError, subprocess.TimeoutExpired, ValueError, IndexError) as e:
        return fail(f"playwright error: {e}")

    if action == "screenshot":
        summary = f"Screenshot of {data['title']!r} at {data['url']} saved to {data['path']}"
    elif action == "dom":
        summary = f"DOM extracted ({len(data['html'])} chars) for selector '{args['selector']}'"
    elif action == "evaluate":
        summary = f"JS evaluated: {json.dumps(data.get('result'))[:200]}"
    else:
        summary = (f"Crawled: {len(data['page_links'])} links, "
                   f"{len(data['network_requests'])} requests, {len(data['forms'])} forms")
    return ToolResult("playwright", target, True, summary, data=data)


def _run_node(args: dict, timeout: int) -> tuple[int, str, str]:
    # The script must sit under the project root: ES module imports resolve from
    # the script's own folder, so a system temp dir cannot see node_modules.
    with tempfile.TemporaryDirectory(prefix=".pw-", dir=ROOT) as d:
        path = Path(d) / "run.mjs"
        path.write_text(_SCRIPT)
        r = subprocess.run(["node", str(path), json.dumps(args)],  # nosec B603 B607 -- argv list, no shell; arguments come from the operator or vetted tool code
                           capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr
