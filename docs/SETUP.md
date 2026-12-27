# Setting up SARA by SQRTech

You've cloned the repo. This takes you from there to a first scan of a practice
target that ships with the code, so you can learn your way around without
touching anyone else's system.

There are two ways to run it. Pick one.

| | Good for | You need |
|---|---|---|
| **On your machine** | the quickest start, and changing the code | Python 3.10 or newer |
| **In Docker** | a clean setup with the scanners already installed | Docker with about 4 GB of memory |

The steps are written for macOS and Linux. The dashboard loads its web libraries
from a public CDN, so your browser needs internet access even when everything
else is local.

## Option A: on your machine

The core has no Python packages to install.

**1. Start the practice target** in one terminal. It is a deliberately leaky web
app that only listens on your own machine.

```bash
python3 demo/vuln_target.py
```

**2. Give it a model.** The easiest is [Ollama](https://ollama.com), which keeps
everything on your computer. In a second terminal:

```bash
brew install ollama        # on Linux, follow ollama.com
ollama serve
```

and in a third:

```bash
ollama pull qwen2.5:3b     # about 2 GB
```

If you'd rather use Claude, skip this step and see [Using Claude](#using-claude).

**3. Start the dashboard.**

```bash
python3 server.py --port 8787
```

Open <http://127.0.0.1:8787/>. No token is needed because it only answers to
your own machine.

Now jump to [Your first scan](#your-first-scan).

## Option B: in Docker

**1. Make a settings file** and give it an access token.

```bash
cp .env.example .env
openssl rand -hex 16
```

Open `.env` and paste the output after `SARA_TOKEN=`. Keep this file to
yourself. Git already ignores it.

**2. Start everything.**

```bash
docker compose up -d
```

The first time, this builds the image and downloads a model of about 2 GB, so
give it a while. `docker compose logs -f model` shows the download. To use
Claude instead, don't run this; follow [Using Claude](#using-claude).

**3. Sign in.** This opens your browser with the token filled in. On Linux,
use `xdg-open` instead of `open`.

```bash
open "http://127.0.0.1:8787/?token=$(grep ^SARA_TOKEN= .env | cut -d= -f2)"
```

You only need to do it once; a cookie remembers you. If you see
`authentication required`, you opened the address without the token.

**4. Start the practice target inside the container.** `127.0.0.1` in a scan
means the container, not your laptop, so the target has to live in there too.

```bash
docker compose cp demo app:/tmp/demo
docker compose exec -d app python /tmp/demo/vuln_target.py
```

Run these again whenever the container is recreated.

## Your first scan

1. Press **New assessment**.
2. Target: `http://127.0.0.1:8000`. You should see a note that it is in scope.
3. Model provider: **Ollama (local)**, or your Claude option from below.
4. Press **Start assessment**.

**Live run** shows what the agent is thinking and doing. Its **Plan** tab is
where you pause, stop or skip work, and set how many objectives run at once.
When it finishes, look at **Findings** and **Reports**.

A small local model is slow and writes clumsily. That is normal. Without a GPU,
expect about a minute per step.

## Using Claude

This uses the [Claude Code](https://claude.com/claude-code) command line that
you are already signed in to, so there is no API key to manage.

> Using Claude sends what the scan finds to Anthropic. Only do this if you're
> allowed to share that data.

### If you run on your machine

Start the dashboard like this instead:

```bash
SARA_ALLOW_REMOTE_LLM=1 SARA_CLI_ARGS="--model claude-opus-4-6 -p" python3 server.py --port 8787
```

In **New assessment**, choose **Local agent CLI** and enter `claude`. Change the
model name to use a different one.

### If you run in Docker

The container has no access to your Claude login, so a small bridge runs on your
machine and passes requests through.

**1.** In `.env`, set these two lines. Create the second value with
`openssl rand -hex 16`, and don't reuse the access token.

```
SARA_ALLOW_REMOTE_LLM=1
SARA_HOST_TOKEN=paste-the-new-value-here
```

**2.** Start the bridge and leave it running:

```bash
python3 -m venv .venv-host
.venv-host/bin/pip install -r requirements-host.txt
.venv-host/bin/python host_inference.py
```

**3.** In another terminal, start only the app (no local model to download):

```bash
docker compose up -d app
```

Then do steps 3 and 4 of Option B. In **New assessment**, choose **Host
inference** and enter `claude/claude-opus-4-6` as the agent.

Other providers, including API keys, are covered in
[PROVIDERS.md](PROVIDERS.md).

## Scanning your own systems

Only scan what you own or have written permission to test.

Nothing is scanned unless it is in scope. Add targets on the **Scope** page, or
copy the example file and edit it:

```bash
cp config/scope.example.json config/scope.json
```

```json
{
  "allow_hosts": ["app.example.com"],
  "allow_cidrs": ["10.10.0.0/24"],
  "resolve_dns": true
}
```

In Docker, use the **Scope** page. To reach something running on your own laptop
from the container, add `host.docker.internal` and use that name as the target.

## Optional extras

**More scanners.** Without them the built-in checks still work. On a Mac with
Homebrew:

```bash
tools/install.sh
tools/install.sh --list
```

**Browser checks** with Playwright, run from the project folder:

```bash
npm install playwright
npx playwright install chromium
```

**Check your setup** at any time:

```bash
python3 run.py --preflight
```

## Stopping

- A scan: press **Stop run**, or create a file named `STOP` in the project
  folder.
- The dashboard, target or bridge: `Ctrl+C` in its terminal.
- Docker: `docker compose down`. Your data stays. Adding `-v` deletes it.

## When something goes wrong

| What you see | What to do |
|---|---|
| `authentication required` | Sign in with the address that includes `?token=`. |
| `address already in use` | Something else has the port. Use `--port 8790`, or set `SARA_PORT` in `.env` for Docker. |
| The target is refused | Add it on the **Scope** page. |
| Cloud providers are greyed out | Start with `SARA_ALLOW_REMOTE_LLM=1`. |
| Host inference: connection refused | The bridge isn't running. Start `host_inference.py`. |
| Connection to `127.0.0.1:8000` refused in Docker | Start the practice target inside the container again. |
| A blank page | Check that your browser can reach the internet. |
| `analyze` is refused | It needs the macOS sandbox, so it isn't available on Linux or in Docker. |

To run the tests:

```bash
python3 -m unittest discover -s tests
```

---

Built with love and Claude at SQRTech.
