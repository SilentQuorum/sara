# Model providers

The agent talks to every model through one small interface in
`sara/providers.py`, so changing provider doesn't change how it works.

| Provider | `--provider` | Needs |
|---|---|---|
| Ollama (default) | `ollama` | a local Ollama |
| Anthropic | `anthropic` | `ANTHROPIC_API_KEY` |
| xAI | `grok` | `XAI_API_KEY` |
| OpenAI | `openai` | `OPENAI_API_KEY` |
| Any OpenAI-compatible gateway | `openai-compatible` | `--base-url` ending in `/v1`, plus `SARA_LLM_API_KEY` or `OPENAI_API_KEY` |
| AWS Bedrock | `bedrock` | AWS credentials and `boto3` |
| Installed agent CLI | `cli` | that CLI, signed in |
| Host inference | `host` | `SARA_HOST_TOKEN` and `host_inference.py` |

Pick one with `--provider` and `--model`, with the short form `--llm name:model`,
or from the dashboard. Every cloud provider needs a model name.

## Opting in

Everything except a local Ollama sends target data to a third party. It is
refused unless you pass `--allow-remote-llm` or start with
`SARA_ALLOW_REMOTE_LLM=1`. The dashboard only shows whether this is on.
Keys come from the environment and are never stored.

## Agent CLIs

`--llm cli:claude` uses the Claude CLI you are signed in to. `copilot`,
`cursor`, `antigravity` and `gemini` work the same way. The CLI is asked to reply
with a single JSON action, and the toolkit runs the tool itself. The built-in
tools of `claude` and `copilot` are switched off.

CLI flags change between versions, so you can override them:

| Variable | Use |
|---|---|
| `SARA_CLI_BIN` | path to the program |
| `SARA_CLI_ARGS` | arguments placed before the prompt |
| `SARA_CLI_STDIN=1` | send the prompt on standard input |

To pin a model:

```bash
SARA_ALLOW_REMOTE_LLM=1 SARA_CLI_ARGS="--model claude-opus-4-6 -p" python3 server.py
```
