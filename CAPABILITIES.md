# What SARA by SQRTech can do

A map of the features and where each one lives. For setup and everyday use,
start with the [README](README.md).

## Agents

| Mode | What it does | Code |
|---|---|---|
| Orchestrated | splits the goal into objectives, runs workers in waves, replans | `sara/orchestrator.py` |
| Iterative | repeats the goal, learning from each pass | `sara/iterate.py` |
| Single | plan, act, observe, reflect, report | `sara/react.py` |
| Simple | a plain tool loop | `sara/agent.py` |
| Pipeline | no model: discover, resolve, probe, look up CVEs | `sara/recon.py` |

The lead can follow up on findings that may combine into something worse. It
does this at most six times per run and never twice on the same evidence.
Escalation here means looking harder, never exploiting (`sara/escalation.py`).

## Findings and data

- Findings come from tool output, one per target, with first and last seen.
- An asset graph is shared across runs; a second graph records how each run
  reasoned (`sara/graph.py`).
- CVE lookups use NVD and the CISA KEV list (`sara/cve.py`).
- Read-only validation checks that an exposed file really looks like what it
  claims to be (`sara/validation.py`).
- A plan of action ranks what to fix first (`sara/planofaction.py`).
- SQLite stores runs and findings; every action is also written to an
  append-only log in `evidence/`.
- Recorded traffic: the toolkit's own requests, and the output of external
  programs.

## Operator controls

The model has no tool for any of these.

- Scope, tool approval, intercept rules and rules of engagement.
- Pause, resume, stop, skip and rerun objectives; wave controls; parallel limit.
- Guidance mid-run, and answers to the agent's questions.
- Run queue (one assessment at a time, in order), schedules and time budgets.
- Prompt overrides, including a wrap-up message near the limit.
- MCP servers, each with its own switch for whether the agent may call it.
- Saved lessons, finding groups, links between assessments.

## Safety

- Default-deny scope, checked by every tool, and a `STOP` kill switch.
- Network guards against redirects off scope.
- A network-denied sandbox for model-written code.
- Cloud models only when the operator opts in at launch.
- Token, origin and rate limits on the dashboard.
- A heartbeat that nudges a worker making no progress.

## Knowledge

- A searchable knowledge base that grows across runs.
- A playbook of techniques you can edit, export and import.
- Skills the agent can read: API recon, JavaScript API recon, infrastructure
  correlation, WordPress, vulnerability chain analysis.
- Your own Python scripts, run in the sandbox.

## Models

Ollama by default. Anthropic, OpenAI, xAI, Bedrock, OpenAI-compatible gateways,
installed agent CLIs and host inference once you opt in. Fallback backends can
be chained. Details in [docs/PROVIDERS.md](docs/PROVIDERS.md).

## Running it

A dashboard, a command line, and a Docker stack. Metrics, health checks and
structured logs are built in. The only Python requirement for the core is the
standard library.

---

Built with love and Claude at SQRTech.
