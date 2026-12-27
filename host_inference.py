#!/usr/bin/env python3
"""Host inference: lets the containerised app use the agent CLIs on this machine.

The container has no Claude Code, Copilot, etc. and none of their logins. This
small server runs beside them on the host and offers each one as a model behind
an OpenAI-compatible API, so the app needs no credentials of its own:

    python3 -m venv .venv-host
    .venv-host/bin/pip install -r requirements-host.txt
    .venv-host/bin/python host_inference.py

Prompts still go to each CLI's cloud provider. The app therefore treats this as
a remote backend, and it stays off until the operator opts in.
"""

from __future__ import annotations

import argparse
import hmac
import json
import logging
import os
import re
import shutil
import threading
import time
import uuid
from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel

from sara.providers import CLI_PRESETS, CliProvider, LLMError

log = logging.getLogger("host_inference")

# Prompts contain text from the systems being assessed, which may try to steer
# the agent reading it. These CLIs run with their own tools switched off, so the
# worst case is a bad answer. The others could act on this machine: opt-in only.
TOOLLESS = ("claude", "copilot")
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")   # never starts with "-"
MAX_BODY = 2_000_000
CLI_TIMEOUT = 280    # the adapter may try twice, and the app waits 600 s


class ChatRequest(BaseModel):
    model: str
    messages: list[dict]
    tools: list[dict] | None = None
    stream: bool = False


def _text(content) -> str:
    if isinstance(content, list):   # OpenAI content parts
        return "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return "" if content is None else str(content)


def _to_adapter(messages: list[dict]) -> list[dict]:
    """OpenAI messages -> the app's own shape, where a tool result carries its tool's name."""
    names, out = {}, []
    for m in messages:
        for call in m.get("tool_calls") or []:
            names[call.get("id")] = (call.get("function") or {}).get("name", "")
        row = {"role": m.get("role"), "content": _text(m.get("content"))}
        if m.get("tool_calls"):
            row["tool_calls"] = m["tool_calls"]
        if m.get("role") == "tool":
            row["name"] = names.get(m.get("tool_call_id"), "")
        out.append(row)
    return out


def create_app(token: str, enabled: tuple[str, ...] = TOOLLESS, parallel: int = 2) -> FastAPI:
    app = FastAPI(title="Host inference", docs_url=None, redoc_url=None, openapi_url=None)
    slots = threading.BoundedSemaphore(parallel)

    def installed() -> list[str]:
        return [n for n in enabled if shutil.which(CLI_PRESETS[n]["bin"])]

    def authorised(request: Request) -> None:
        given = request.headers.get("authorization", "")
        if not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "missing or wrong token")
        if int(request.headers.get("content-length") or 0) > MAX_BODY:
            raise HTTPException(413, "request too large")

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/v1/models", dependencies=[Depends(authorised)])
    def models():
        return {"object": "list", "data": [{"id": n, "object": "model", "owned_by": "host"} for n in installed()]}

    # A plain function: FastAPI runs it in a worker thread while the CLI works.
    @app.post("/v1/chat/completions", dependencies=[Depends(authorised)])
    def chat(req: ChatRequest):
        if req.stream:
            raise HTTPException(400, "streaming is not supported")
        cli, _, model = req.model.partition("/")     # "claude" or "claude/<model>"
        if cli not in installed():
            raise HTTPException(404, f"{cli!r} is not available; choose one of {installed()}")
        if model and not MODEL_NAME.fullmatch(model):
            raise HTTPException(400, "invalid model name")
        preset = CLI_PRESETS[cli]
        args = (["--model", model] if model else []) + preset["args"]
        started = time.monotonic()
        with slots:
            try:
                provider = CliProvider(cli, bin_override=preset["bin"], args=args, timeout=CLI_TIMEOUT)
                reply = provider.chat(_to_adapter(req.messages), req.tools)
            except LLMError as e:
                log.warning("%s failed: %s", req.model, e)
                # 424 and not 5xx: the adapter has already retried
                raise HTTPException(424, str(e))
        log.info("%s answered in %.1fs", req.model, time.monotonic() - started)
        message = {"role": "assistant", "content": reply["content"]}
        if reply["tool_calls"]:
            message["tool_calls"] = [
                {"id": f"call_{uuid.uuid4().hex[:12]}", "type": "function",
                 "function": {"name": c["function"]["name"], "arguments": json.dumps(c["function"]["arguments"])}}
                for c in reply["tool_calls"]]
        return {"id": f"chatcmpl-{uuid.uuid4().hex[:12]}", "object": "chat.completion",
                "created": int(time.time()), "model": req.model,
                "choices": [{"index": 0, "message": message,
                             "finish_reason": "tool_calls" if reply["tool_calls"] else "stop"}]}

    return app


def read_token(env_file: Path) -> str:
    """SARA_HOST_TOKEN from the environment, else from the .env that compose reads."""
    token = os.environ.pop("SARA_HOST_TOKEN", "")   # popped: the CLIs do not need it
    if not token and env_file.is_file():
        for line in env_file.read_text().splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "SARA_HOST_TOKEN":
                token = value.strip().strip("'\"")
    return token


def main() -> None:
    ap = argparse.ArgumentParser(description="Offer this machine's agent CLIs to the containerised app.")
    ap.add_argument("--host", default="127.0.0.1",
                    help="address to listen on; with Docker on Linux use the bridge address, usually 172.17.0.1")
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--parallel", type=int, default=2, help="CLI calls to run at once")
    others = [n for n in CLI_PRESETS if n not in TOOLLESS]
    ap.add_argument("--enable", action="append", default=[], choices=others,
                    help="also offer a CLI whose own tools cannot be switched off: "
                         "text from a scanned site could make it act on this machine")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    token = read_token(Path(__file__).with_name(".env"))
    if len(token) < 16:
        ap.error("set SARA_HOST_TOKEN (16+ characters) in .env or the environment; "
                 "create one with: openssl rand -hex 16")
    enabled = TOOLLESS + tuple(a.enable)
    log.info("offering: %s", ", ".join(n for n in enabled if shutil.which(CLI_PRESETS[n]["bin"])) or "nothing installed")
    uvicorn.run(create_app(token, enabled, max(1, a.parallel)), host=a.host, port=a.port, access_log=False)


if __name__ == "__main__":
    main()
