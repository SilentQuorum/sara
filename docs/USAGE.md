# Using SARA

Command line, dashboard, tools, models, containers and server settings.
For first-time setup, start with [SETUP.md](SETUP.md).

## Command line

```bash
python3 run.py --preflight                                    # check your setup

# fixed pipeline, then CVE lookup and a written assessment
python3 run.py --recon --target example.com
python3 run.py --recon --target example.com --content --nuclei
python3 run.py --recon --target 10.10.0.5 --no-active         # passive only

# let the model plan
python3 run.py --target example.com --objective "Map exposed services and flag risks"
python3 run.py --target example.com --orchestrate             # several workers
python3 run.py --target example.com --iterations 3            # learn and go again
```

Other useful flags: `--no-ports`, `--no-app`, `--no-cve`, `--no-assess`,
`--max-hosts N`, `--max-steps N`, `--model NAME`, `--simple-agent` and
`--validate-findings`.

## How a run works

**Single agent.** The model writes a short plan, then takes one tool call at a
time, reads the result and decides what to do next. Small models wander, so the
code keeps them honest: repeated calls are skipped, a report is refused until
the right tools have really run, and the report is built only from results that
actually came back.

**Orchestrated.** A lead agent splits the job into objectives and hands each to
a worker. Objectives that don't depend on each other run side by side. Between
waves the lead adds or drops objectives based on what turned up. More detail in
[docs/ORCHESTRATION.md](ORCHESTRATION.md).

**Iterative.** The same goal is run several times. Each pass records what was
found and what went nowhere, and the next pass starts from there.

## The dashboard

- **Live run** shows each thought, tool call and result, with the exact command
  and its output. You can type guidance for the agent or answer its questions.
- **Plan** (orchestrated runs) lets you pause, resume, stop, skip or rerun each
  objective, pause, restart or stop a whole wave, and choose how many objectives
  run at once (1 to 8). A pause or stop applies before the next step, so a model
  call already in flight finishes first.
- **Findings** are taken straight from tool output. Mark each one confirmed,
  false positive or accepted risk and the decision carries into later runs.
  Export as CSV, Markdown or JSON.
- **Operations** covers the run queue, time budgets, recorded traffic, lineage
  between steps, saved lessons, grouped findings, MCP tool servers and prompt
  overrides.
- **Toolkit** lists every tool and technique, and holds your own scripts.

You can also set a tool to *ask* (waits for your click) or *deny*. Those
policies, and the controls above, apply to dashboard runs and not to `run.py`.

## Tools

There are 53. The pure Python ones work on a clean machine:

- **Web:** `app`, `headers`, `webpolicy`, `wellknown`, `apispec`, `cors`,
  `methods`, `openredirect`, `hostheader`, `fingerprint`
- **Network:** `dns`, `tls`, `subdomains`, `banner`, `sshaudit`, `smb`, `snmp`,
  `smtp`
- **Passive and research:** `urls`, `research`
- **Helpers:** `scopesentry`, `recall`, `ask`, `skill`, `save_tool`

The rest wrap programs you install yourself, among them nmap, nuclei, httpx,
subfinder, katana, nikto, feroxbuster, wpscan and Playwright. A missing program
is reported as not installed and the run carries on. `tools/install.sh` installs
most of them; see [tools/README.md](../tools/README.md).

Each tool checks scope before it runs. Scanners are held to detection: nikto
runs without its injection and denial-of-service tests, wpscan never brute
forces, Burp only crawls.

For Burp Suite Pro, turn on its REST API and set `SARA_BURP_URL` (and
`SARA_BURP_KEY` if you use one).

### Your own analysis

The `analyze` tool and custom scripts run Python over data already collected.
They run in the macOS sandbox with no network, no access to your files and none
of your environment variables. Where the sandbox isn't available they are
refused. You can lift it with `--allow-unsandboxed-analysis`; the model cannot.

## Cloud models

Ollama keeps everything on your machine. Any other provider receives target
banners and findings, so it is refused until you start the toolkit with
`--allow-remote-llm` or `SARA_ALLOW_REMOTE_LLM=1`. Nothing in the dashboard
or the model can grant that. API keys are read from the environment only.

```bash
SARA_ALLOW_REMOTE_LLM=1 python3 run.py --llm cli:claude --target example.com
```

Providers and setup are in [docs/PROVIDERS.md](PROVIDERS.md).

## Running in a container

```bash
cp .env.example .env        # set SARA_TOKEN (openssl rand -hex 16)
docker compose up -d        # the first start downloads about 2 GB
```

Open `http://127.0.0.1:8787/?token=<your token>` once. Allow Docker at least
4 GB of memory. Without a GPU a model step takes about a minute.

| Task | Command |
|---|---|
| Command line run | `docker compose run --rm app python run.py --target example.com` |
| Use Ollama on the host | set `OLLAMA_HOST` in `.env`, then `docker compose up -d app` |
| Back up data | `docker compose stop app`, then `docker run --rm -v sara_sara-data:/data:ro sara tar czf - -C /data . > backup.tgz` |
| Upgrade | `git pull && docker compose up -d --build` |
| Check an image | `tools/container-smoke.sh sara` |

A few things differ inside the container:

- `analyze`, custom scripts and `screenshot` are not available.
- `localhost` means the container. To test something on the host, add
  `host.docker.internal` to the scope.

To use the Claude Code or Copilot you are already signed in to, set
`SARA_ALLOW_REMOTE_LLM=1` and `SARA_HOST_TOKEN` in `.env`, then run the
bridge on the host and choose **Host inference** in the dashboard:

```bash
python3 -m venv .venv-host && .venv-host/bin/pip install -r requirements-host.txt
.venv-host/bin/python host_inference.py
```

It listens on `127.0.0.1:8790` and only offers CLIs whose own tools can be
switched off, because text from a scanned site reaches them.

## Server settings

The dashboard listens on `127.0.0.1` and rejects requests from other origins.
To listen elsewhere you need a token and, ideally, a TLS proxy in front.

| Variable | What it does |
|---|---|
| `SARA_TOKEN` | require this token on every request |
| `SARA_ALLOWED_HOSTS` | extra accepted `Host` names, comma separated |
| `SARA_ALLOW_REMOTE_LLM=1` | allow cloud models |
| `SARA_ALLOW_UNSANDBOXED=1` | allow the dashboard to turn the sandbox off |
| `SARA_ALLOW_UI_BASE_URL=1` | accept a model base URL typed into the dashboard |
| `SARA_LOG_LEVEL` | log level, `INFO` by default |
| `SARA_LOG_FORMAT=json` | one JSON object per line |
| `SARA_LOG_FILE` | also log to a rotating file |
| `SARA_HOME` | where config, evidence, reports and the database live |

For monitoring: `/healthz`, `/readyz`, `/metrics` (Prometheus) and
`/metrics.json`.

## Where things are

```
run.py            command line
server.py         dashboard server
sara/          agents, tools, scope, storage
ui/               dashboard (see ui/README.md)
config/           your scope and settings
evidence/         logs and reports from each run
tests/            python3 -m unittest discover -s tests
```
