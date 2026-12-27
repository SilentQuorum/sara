# How SARA by SQRTech works

This is for two readers. If you design systems, the first half explains how the
pieces fit and why. If you operate or debug them, the second half covers
processes, storage, limits and failures. The last sections say plainly what
works and what has only been tested lightly.

For installation, see [SETUP.md](SETUP.md).

- [The idea in one page](#the-idea-in-one-page)
- [Processes and deployment](#processes-and-deployment)
- [Components](#components)
- [The life of an assessment](#the-life-of-an-assessment)
- [Orchestration](#orchestration)
- [The worker loop](#the-worker-loop)
- [The path of one tool call](#the-path-of-one-tool-call)
- [Models and data leaving the machine](#models-and-data-leaving-the-machine)
- [Security design](#security-design)
- [Data and storage](#data-and-storage)
- [Operating it](#operating-it)
- [What works and what doesn't](#what-works-and-what-doesnt)
- [Changing the code](#changing-the-code)

## The idea in one page

A language model is good at deciding what to look at next. It is bad at being
trusted. So the toolkit lets the model choose, and keeps every rule that matters
in ordinary code.

The model never runs a command. It asks for a tool by name with some arguments,
and the code decides whether that happens. It can't change the scope, loosen the
sandbox, turn on a cloud provider or approve its own requests, because no tool
for any of those exists.

Everything it looks at is recorded, and findings are built from what the tools
returned, not from what the model says about them.

```mermaid
flowchart LR
    operator([Operator])
    subgraph toolkit [SARA by SQRTech]
        ui[Dashboard]
        core[Agents and scope guard]
        tools[Tools]
        store[(Storage)]
    end
    model[[Language model]]
    target([In-scope targets])
    public([NVD, CISA KEV, public web])

    operator -->|starts, steers, stops| ui
    ui --> core
    core <-->|prompts and tool requests| model
    core --> tools
    tools -->|read-only probes| target
    tools -->|lookups| public
    core --> store
    ui --> store
```

## Processes and deployment

There is no message broker, no external database and no frontend build. One
Python process serves the dashboard, runs the agent in a thread and writes to
SQLite files. The core uses only the standard library.

### On your machine

```mermaid
flowchart TB
    subgraph host [Your machine]
        browser[Browser] -->|HTTP and server-sent events| server[server.py on 127.0.0.1:8787]
        server -->|HTTP 11434| ollama[Ollama]
        server -->|subprocess| cli[claude or another agent CLI]
        server -->|subprocess| scanners[nmap, nuclei and friends]
        server --> files[(SQLite and files)]
    end
    scanners --> target([Target])
    server --> target
    cli -.->|only after opt-in| cloud([Model provider])
```

### In Docker, with Claude on the host

The container has scanners but no model login. A second small program,
`host_inference.py`, runs on the host and lends the container the CLI you are
signed in to.

```mermaid
flowchart TB
    subgraph host [Docker host]
        browser[Browser]
        bridge[host_inference.py on 127.0.0.1:8790]
        cli[claude CLI, its own tools off]
        subgraph app [app container, non-root, no capabilities]
            server[server.py on 8787]
            scanners[Scanners]
            data[(volume sara-data at /data)]
        end
        ollama[ollama container, optional]
    end
    browser -->|127.0.0.1:8787 with token| server
    server -->|host.docker.internal:8790 with bridge token| bridge
    bridge --> cli --> cloud([Anthropic])
    server -.-> ollama
    server --> scanners
    server --> data
```

Two secrets are involved and they are not interchangeable. `SARA_TOKEN`
protects the dashboard. `SARA_HOST_TOKEN` protects the bridge.

Ports are published on `127.0.0.1` only. Inside the container, `localhost` is
the container, which surprises most people the first time.

## Components

```mermaid
flowchart TB
    subgraph edge [Entry points]
        server[server.py]
        run[run.py]
    end
    factory[agentfactory.build_agent]
    subgraph agents [Agents]
        orch[orchestrator]
        iterate[iterate]
        react[react worker]
        simple[agent, simple loop]
    end
    subgraph guards [Guards]
        policy[policy]
        scope[scope]
        netguard[netguard]
        control[workcontrol]
    end
    subgraph work [Doing the work]
        registry[tools registry]
        providers[providers and llmpool]
    end
    subgraph state [State]
        live[live event bus]
        db[db and runstore]
        graph2[graph]
        evidence[evidence log]
        caches[toolcache, traffic, knowledge]
    end

    server --> factory
    run --> factory
    factory --> orch --> react
    factory --> iterate --> react
    factory --> simple
    react --> policy --> scope --> registry --> netguard
    react --> providers
    react --> control
    react --> live
    server --> live
    server --> db
    live --> graph2
    registry --> caches
    react --> evidence
```

| Area | Modules | Job |
|---|---|---|
| Entry | `server.py`, `run.py` | HTTP API and command line |
| Agents | `orchestrator`, `iterate`, `react`, `agent`, `recon` | plan and carry out work |
| Guards | `scope`, `policy`, `intercept_judge`, `constraints`, `netguard`, `workcontrol`, `hooks` | decide what may happen, and when |
| Tools | `sara/tools/` | 53 registered tools |
| Models | `providers`, `llmpool`, `llm`, `usage` | talk to a model, fail over, count calls |
| Findings | `exposure`, `cve`, `cve_agent`, `validation`, `planofaction`, `report` | turn observations into something useful |
| State | `live`, `db`, `graph`, `runstore`, `evidence`, `kb`, `toolcache`, `trafficcapture` | keep what happened |

`server.py` is large, about 2,000 lines, and is the first candidate for
splitting up.

## The life of an assessment

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as server.py
    participant A as Agent thread
    participant M as Model
    participant T as Tools
    participant D as Storage

    B->>S: POST /start
    S->>S: validate, open a run record
    S->>A: start thread
    S-->>B: ok
    B->>S: GET /events (stays open)
    loop until the plan is done
        A->>M: transcript and tool list
        M-->>A: a tool request
        A->>T: run it if policy and scope allow
        T-->>A: result
        A-->>B: events as they happen
        A->>D: evidence and graph updates
    end
    A-->>B: draft report, waiting for review
    B->>S: POST /conclude or a follow-up
    A->>A: CVE lookup and plan of action
    A->>D: finalize the run
```

A few details matter here.

- Only one assessment runs at a time. A second request is refused, or queued if
  it asks to be.
- A run can stop at a **review gate** so you can add a note or send the agent
  after one more thing. If nobody answers in 15 minutes, it concludes anyway.
- CVE enrichment and the plan of action happen after the agent finishes. A run
  you halt skips them.
- The dashboard receives everything over one server-sent event stream. The
  server keeps the last 1,000 events in memory to replay to a reconnecting
  browser, and the whole run for the record.

## Orchestration

The lead agent is mostly plain code. It builds the first plan from the target
itself, without asking a model.

```mermaid
flowchart TD
    start([Goal]) --> split[Split into objectives]
    split --> ready[Pick objectives whose dependencies are done]
    ready --> wave[Run them side by side, up to the parallel limit]
    wave --> restart{Restart wave asked?}
    restart -->|yes| ready
    restart -->|no| merge[Merge results, drop skipped ones]
    merge --> chain[Ask the model which findings might combine]
    chain --> replan[Add or drop objectives by rule]
    replan --> more{Anything pending?}
    more -->|yes| ready
    more -->|no| report([Write one report from all observations])
```

**The first plan** is up to four objectives: discovery and DNS (domains only),
surface fingerprint, application and information disclosure, then correlation,
which waits for the others.

**Replanning** is rule based. An exposed path adds a deeper look. New in-scope
hosts add a fingerprint pass. Open ports add service checks. No version banner
removes CVE correlation. At most six objectives are added this way.

**Chain analysis** is the one place the model shapes the plan. It may propose
follow-up probes for findings of medium severity and above: up to three per
wave, six per run, and never again on evidence already probed. That last rule
exists because a model tends to rename the same idea each time and loop.

### Controlling an objective

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Running: a slot is free
    Pending --> Paused: pause
    Pending --> Cancelled: stop or skip
    Running --> Paused: pause
    Paused --> Running: resume
    Running --> Cancelled: stop or skip
    Paused --> Cancelled: stop or skip
    Running --> Done: finished
    Running --> Failed: error
    Done --> Pending: run again
    Cancelled --> Pending: run again
```

Controls are cooperative. A worker checks between steps, so a model call or a
scan already in flight finishes first. **Stop** keeps what was found. **Skip**
throws it away. A paused objective still occupies one of the parallel slots.

One failing worker is logged and doesn't take down its wave. Workers in a wave
share a set of calls already made, behind a lock, so two of them don't run the
same tool on the same host.

## The worker loop

Each objective is carried out by a `ReActAgent`.

```mermaid
flowchart TD
    begin([Goal and shared context]) --> check{STOP file or cancelled?}
    check -->|yes| finish
    check -->|paused| check
    check -->|no| budget{Out of time or steps?}
    budget -->|yes| finish
    budget -->|no| ask[Ask the model]
    ask --> kind{What came back?}
    kind -->|tool request| exec[Run the tool]
    exec --> check
    kind -->|final report| enough{Enough real recon?}
    enough -->|no, nudge| check
    enough -->|yes| finish([Hand observations to the lead])
    kind -->|just talk| nudge[Ask again, give up after three]
    nudge --> check
```

| Limit | Orchestrated | Iterative |
|---|---|---|
| Steps per agent | 6 | 14 |
| Time per worker | 420 seconds | no per-worker limit set by the dashboard |
| Reflection | none for workers | every 5 steps |

To keep the prompt small, not every tool is described to the model. Commonly
used ones are, plus any named in the goal. The model can call `load_tool` to get
another. In testing this meant about 14 to 18 of 53 per request.

The context a worker starts with can include: what earlier waves found, your
hints, lessons saved from previous runs against the same target, and findings
inherited from a linked assessment.

## The path of one tool call

```mermaid
flowchart TD
    req([Model asks for a tool]) --> pol{Operator policy}
    pol -->|deny| no([Refused])
    pol -->|ask| appr{Approved?}
    appr -->|no or timeout| no
    pol -->|allow, a rule matched| sc{Target in scope?}
    pol -->|allow, no rule| judge{Judge, if on}
    judge -->|allow| sc
    judge -->|deny| no
    judge -->|ask| appr
    appr -->|yes| sc
    sc -->|no| no
    sc -->|yes| dup{Already run this wave?}
    dup -->|yes| skip([Skipped])
    dup -->|no| args[Keep only declared arguments]
    args --> cache{Cached in the last 10 minutes?}
    cache -->|yes| obs
    cache -->|no| runit[Run: Python function or subprocess without a shell]
    runit --> rec[Record commands, traffic, evidence]
    rec --> obs([Observation back to the model])
```

Every allow and refusal is written to the guard audit log. A target that is out
of scope is refused without asking you or the judge about it.

Some tools take a different route because they have no target: `analyze` and
custom scripts run in the sandbox, `research` may only reach public addresses,
`recall`, `skill`, `ask` and `save_tool` stay inside the process. A call to an
MCP server has any host-like argument checked against scope first.

A scan cut off by its time limit keeps its partial output, is marked
`INCOMPLETE` and is not cached, so it can't pass as a clean result.

## Operator settings that shape a run

`sara/hooks.py` connects these to the workers. All are set over the API; the
model has no tool that reaches them, and none has a dashboard page yet.

| Setting | Route | What it does in a run |
|---|---|---|
| Constraints | `POST /constraints` `{"kind":"deny","text":"…"}` | added to each worker's first message |
| Intercept judge | `POST /intercept/judge` `{"enabled":true}` | asks the run's model about calls no intercept rule decides. `ask` waits for your approval. A judge error counts as `ask`. |
| Guard audit log | `GET /guard/audit` | every allow and refusal, in `evidence/guard_audit.jsonl` |
| LLM call recording | `GET /llm/records` | each call's time, size and the first 500 characters of the latest message and reply, in `evidence/llm_calls.jsonl`. On by default. |
| Worker messages | `POST /intervention` `{"text":"…","worker":""}` | delivered at a worker's next step. With no `worker`, the first to ask gets it. |
| Triggers | `POST /triggers` | on a tool call, finding, finished agent, worker time-out or interval: send a message (`steer`) or queue a `followup` |
| Source assessment | `"source":"<run id>"` in `POST /start` | the new run is given that run's findings, apart from dismissed ones |

Things to keep in mind:

- A constraint is an instruction to the model, not a lock. What must never happen
  belongs in scope or policy, which are enforced in code.
- The judge is a model too, and costs one call per tool call it checks.
- Each trigger acts once per run. A triggered follow-up can't start another.
- A run start clears messages that were never delivered.
- `run.py` applies constraints and writes the audit log. The other settings only
  work through the server.

## Models and data leaving the machine

Every provider implements the same two methods, `chat` and `ping`. The rest of
the code doesn't know which one it has.

```mermaid
flowchart LR
    agent[Agent] --> pool[Fallback pool, optional]
    pool --> gate{Local Ollama?}
    gate -->|yes| ollama[Ollama]
    gate -->|no| opt{Operator opted in at launch?}
    opt -->|no| refuse([Refused before any request])
    opt -->|yes| remote[API, gateway, Bedrock, CLI or host bridge]
```

API providers use native tool calling. Agent CLIs don't offer that, so the
transcript is written out as text and the model is asked for one JSON action,
which the toolkit parses and runs itself. The `claude` and `copilot` CLIs are
started with their own tools disabled, because text from a scanned site ends up
in their prompt.

The bridge runs two CLI calls at once by default (`--parallel`). Raising the
objective limit above that won't make model time any faster.

## Security design

```mermaid
flowchart TB
    subgraph trusted [Trusted]
        op[Operator and environment variables]
    end
    subgraph boundary [Enforced in code]
        auth[Token, host and origin checks]
        rules[Policy, scope, sandbox, egress gate]
    end
    subgraph untrusted [Not trusted]
        llm[Model output]
        tgt[Anything a target returns]
        web[Web pages and other browser tabs]
    end
    op --> auth --> rules
    llm --> rules
    tgt --> llm
    web --> auth
```

| Threat | What stops it |
|---|---|
| Model wanders off the target | default-deny scope checked on every targeted call |
| Target redirects a probe elsewhere | redirects followed only on the same host |
| Model writes hostile code | macOS sandbox with no network or file access, refused where unavailable |
| Shell injection through arguments | no shell, and targets that look like options are rejected |
| Another website drives your dashboard | loopback binding, `Host` and `Origin` checks, JSON only |
| Someone guesses the token | constant-time comparison and a failed-login limit |
| Findings leak to a cloud model | refused without an opt-in set at launch |

The limits you should know about:

- The dashboard speaks plain HTTP. Put TLS in front of it before exposing it.
- There is one operator. No accounts, roles or per-user audit trail.
- A DNS server that changes its answer between the scope check and the
  connection is not defended against.
- External scanners follow their own redirect and crawl rules once started.
- Prompt injection from a target can waste a run or skew a write-up. It can't
  widen scope or add tools.
- The **Training lab** page performs a real SQL injection against the bundled
  practice server only, after a handshake confirms it. The agent can't reach it.

## Data and storage

Everything lives under `SARA_HOME`, which is the project folder natively and
`/data` in Docker.

```mermaid
erDiagram
    ASSESSMENT ||--o{ EVENT : records
    ASSESSMENT ||--o{ FINDING : observes
    ASSESSMENT ||--o{ NODE : explores
    NODE ||--o{ EDGE : links
    NODE }o--o{ ASSET : anchors
    ASSET ||--o{ VULN_FINDING : has
    VULN_FINDING ||--o| TRIAGE : decided_by
    ASSESSMENT ||--o{ LINEAGE_EDGE : traces
```

The asset graph is shared by all assessments. The exploration graph belongs to
one run and records goal, intent, fact and finding. A triage decision is stored
against the finding itself, so it carries into later runs.

| Path | Contents |
|---|---|
| `sara.db` | runs, events, findings, both graphs, triage |
| `runs/<id>/` | `meta.json`, `events.jsonl`, `report.md` for each run |
| `evidence/` | append-only action log, guard audit, model call records, tool cache, traffic database |
| `memory/` | knowledge base, playbook, lessons, custom tools |
| `config/` | scope, policy, schedule, MCP servers and other settings |
| `reports/` | plan of action per target |

Back up the whole folder, or the Docker volume. Nothing is rotated or pruned on
its own apart from the server log.

The run queue, worker list, time budgets and metrics live in memory. A restart
loses them, and any run in progress.

## Operating it

### Health and metrics

| Endpoint | Token | Use |
|---|---|---|
| `/healthz` | no | is the process up |
| `/readyz` | yes | are scope, database and storage usable |
| `/metrics` | yes | Prometheus |

Set `SARA_LOG_FORMAT=json` for one object per line. Each line carries the
assessment id and a request id that is also returned as `X-Request-ID`. Routine
successful reads are only logged at `DEBUG`.

### Stopping things

| Want to stop | Do this |
|---|---|
| one objective | **Stop** or **Skip** on the Plan tab |
| one wave | **Stop wave** |
| the whole run | **Stop run**, which also empties the queue |
| anything, urgently | create a file named `STOP` in the data folder |

The server deletes a stale `STOP` file when it starts a run. `run.py` doesn't, so
if a command line run halts immediately, look for that file.

### When it misbehaves

| Symptom | Likely cause |
|---|---|
| `authentication required` | opened without `?token=`, or a different browser |
| host inference: connection refused | the bridge isn't running |
| model ignores its instructions | context too small, check `SARA_NUM_CTX` |
| a second run won't start | one is active, or waiting at the review gate |
| a tool is "not installed" | install it, or accept the gap |
| nothing recorded under Traffic | the result came from the cache, so nothing was sent |

The evidence log in `evidence/run-*.jsonl` is the quickest way to see what was
asked, what was allowed and why something was refused.

## What works and what doesn't

This reflects the code as of 27 December 2026.

### Checked and working

| Area | How it was checked |
|---|---|
| Unit tests, 369 with 3 skipped | run on Python 3.11 and 3.15 |
| Orchestrated run from start to report | end to end with a stand-in model, on the practice target |
| Queue, iterate mode, wrap-up prompt, tool loading | the same end-to-end script |
| A complete assessment with Claude Opus 4.6 | run natively from the dashboard through the host bridge, on the practice target |
| Claude through the host bridge from Docker | a live call and a started run, stopped by the operator after about two minutes |
| Fixed recon pipeline in Docker | run against the practice target, three ports found |
| Playwright screenshot, page, script, crawl | run natively against a local target |

### Works, with less proof

| Area | Caveat |
|---|---|
| Pause, stop, skip, wave controls, parallel limit | covered by unit tests, not exercised button by button in a live run |
| Chain probe limit | unit tested, the loop it fixes hasn't been re-observed with a real model |
| MCP client | only tried against a stand-in server |
| The seven settings above | tested on a real worker with a stand-in model. A full run has written the audit log and call records; the other five haven't been set in one |
| Cloud API providers | tested with stubbed HTTP, no live keys used here |
| Linux | the image runs on Linux, but a native Linux install hasn't been tried |

### API only

Templates, archives, categories, finding notes, the report generator and the
seven operator settings above work as API calls, with no screens.

### Known limitations

- One assessment at a time. The queue is first in, first out, and lives in
  memory.
- The fixed pipeline (`--recon`) expects a host or domain. Given a URL it probes
  nothing and doesn't say why.
- `run.py` doesn't use policy approval, objective controls, budgets, lineage or
  the other dashboard features.
- External programs' own requests aren't captured as traffic, only their
  commands and output.
- The heartbeat only nudges a stalled worker. It doesn't replan.
- Token budgets are estimated from text length.
- In Docker there is no `analyze`, no custom scripts, no screenshots and no
  Playwright.
- The dashboard loads React and friends from public CDNs, so it needs internet.
- CVE matches come from version strings and need confirming by hand.

### Not built, on purpose

Exploitation against real targets, payload delivery, persistence, command and
control, lateral movement, evasion, password cracking and intercepting other
people's traffic.

## Changing the code

**A new tool** goes in `sara/tools/`, returns a `ToolResult`, and is added to
`REGISTRY` with its schema. Give it a description in `sara/playbook.py`. If it
talks to a target, take the target as `target` so the scope gate sees it, and
make requests through `netguard`.

**A new model provider** implements `chat` and `ping` in `sara/providers.py`
and sets `is_remote`. If it isn't local, it must be.

**A new dashboard page** is described in [ui/README.md](../ui/README.md).

Run the tests before and after:

```bash
python3 -m unittest discover -s tests
```

The tests to read first cover scope, the egress opt-in and the registry. They are
the promises the rest of the design leans on.

---

Built with love and Claude at SQRTech.
