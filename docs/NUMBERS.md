# Tests, build and run times

Back to the [README](../README.md).

Measured on 27 December 2026. Yours will differ with hardware, network, target
and model.

## Tests

| Measure | Result |
|---|---|
| Unit tests | 369, none failing, 3 skipped |
| Line coverage, whole project | 56.6% |
| Line coverage, `sara/` core | 65.7% |
| Line coverage, `sara/tools/` | 53.2% |
| Line coverage, `server.py` | 29.9% |
| Line coverage, `run.py` and `host_inference.py` | not covered |
| Test time, MacBook (Apple M1) | 15 s |

Coverage counts lines run by the test process. Reproduce it with
`python3 tools/coverage_report.py` (Python 3.12 or newer).

## Build

From GitHub Actions, on GitHub's hosted runners.

| Step | arm64 | x86-64 |
|---|---|---|
| Container image build | 39 s | 67 s |
| Container smoke test | 96 s | 106 s |

| Unit tests in CI | Python 3.10 | Python 3.13 |
|---|---|---|
| Ubuntu | 18 s | 17 s |
| macOS | 100 s | 100 s |

The image is 934 MB with the scanners bundled. Running natively needs no build.

## One assessment

| Measure | Result |
|---|---|
| Time from start to saved report | 9 min 47 s |
| Objectives run | 9 |
| Model calls | 54 |
| Tool results | 27, of which 23 succeeded |
| Findings | 13: 7 high, 4 medium, 1 low, 1 info |

This is a single run against a small local target, not a benchmark.

## Size

| Part | Lines |
|---|---|
| Agents, tools and storage (`sara/`) | about 16,400 |
| Server and command line | about 2,500 |
| Dashboard (`ui/src/`) | about 4,400 |
| Registered tools | 53 |
