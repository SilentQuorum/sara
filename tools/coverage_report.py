#!/usr/bin/env python3
"""Line coverage of the test suite, using only the standard library (Python 3.12+).

    python3 tools/coverage_report.py

Counts lines run in this process. Code that only runs in a child process, such
as scripts inside the sandbox, is reported as not covered.
"""

import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = sorted(ROOT.glob("sara/**/*.py")) + [ROOT / n for n in
                                                  ("server.py", "run.py", "host_inference.py")]


def executable_lines(path: Path) -> set[int]:
    lines, todo = set(), [compile(path.read_text(), str(path), "exec")]
    while todo:
        code = todo.pop()
        lines.update(n for _, _, n in code.co_lines() if n)
        todo.extend(c for c in code.co_consts if hasattr(c, "co_lines"))
    return lines


def main() -> int:
    wanted = {str(p): set() for p in SOURCES}

    def line(code, number):
        seen = wanted.get(code.co_filename)
        if seen is not None:
            seen.add(number)
        return sys.monitoring.DISABLE      # each line only needs counting once

    mon = sys.monitoring
    mon.use_tool_id(mon.COVERAGE_ID, "coverage_report")
    mon.register_callback(mon.COVERAGE_ID, mon.events.LINE, line)
    mon.set_events(mon.COVERAGE_ID, mon.events.LINE)

    sys.path.insert(0, str(ROOT))
    started = time.monotonic()
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    result = unittest.TextTestRunner(stream=open("/dev/null", "w")).run(suite)
    mon.set_events(mon.COVERAGE_ID, 0)

    total = hit = 0
    areas: dict[str, list[int]] = {}
    for path in SOURCES:
        lines = executable_lines(path)
        covered = len(lines & wanted[str(path)])
        rel = path.relative_to(ROOT).parts
        area = "/".join(rel[:2]) + "/" if len(rel) > 2 else ("sara/" if len(rel) > 1 else rel[0])
        areas.setdefault(area, [0, 0])
        areas[area][0] += covered
        areas[area][1] += len(lines)
        hit, total = hit + covered, total + len(lines)

    for area, (c, n) in sorted(areas.items()):
        print(f"{area:22} {c:6} / {n:<6} {100 * c / n:5.1f}%")
    print(f"{'TOTAL':22} {hit:6} / {total:<6} {100 * hit / total:5.1f}%")
    print(f"{result.testsRun} tests, {len(result.failures) + len(result.errors)} failed, "
          f"{len(result.skipped)} skipped, {time.monotonic() - started:.1f}s")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
