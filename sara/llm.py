"""Minimal Ollama chat client (stdlib only, no pip deps).

Talks to the local Ollama HTTP API at /api/chat with tool-calling. Nothing
leaves the machine: host defaults to 127.0.0.1:11434.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


# Small models sometimes repeat themselves until the context is full.
MAX_REPLY_TOKENS = 2048


class OllamaError(Exception):
    pass


class Ollama:
    def __init__(self, model: str, host: str | None = None, temperature: float = 0.2):
        self.model = model
        self.host = (host or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
        if "://" not in self.host:
            self.host = "http://" + self.host
        self.temperature = temperature
        # Ollama's own default (4096 on most machines) is smaller than one agent
        # prompt, and it drops the start of the prompt, the instructions, silently.
        self.num_ctx = int(os.environ.get("SARA_NUM_CTX") or 16384)

    def ping(self) -> list[str]:
        """Return installed model names, or raise if Ollama is unreachable."""
        try:
            req = urllib.request.Request(self.host + "/api/tags")
            with urllib.request.urlopen(req, timeout=10) as r:  # nosec B310 -- URL comes from the operator's target or config, not from the model
                data = json.loads(r.read())
            return [m.get("name", "") for m in data.get("models", [])]
        except urllib.error.URLError as e:
            raise OllamaError(
                f"Cannot reach Ollama at {self.host}. Is it running? "
                f"Start it with: ollama serve  ({e})"
            )

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx,
                        "num_predict": MAX_REPLY_TOKENS},
        }
        if tools:
            payload["tools"] = tools
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            self.host + "/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=600) as r:  # nosec B310 -- URL comes from the operator's target or config, not from the model
                data = json.loads(r.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise OllamaError(f"Ollama HTTP {e.code}: {detail}")
        except urllib.error.URLError as e:
            raise OllamaError(f"Ollama request failed: {e}")
        return data.get("message", {})
