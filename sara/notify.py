"""Outbound notification when an assessment finishes — a Slack-compatible or
generic JSON webhook. Read-only from the target's point of view: this only
ever sends a short summary of what this framework itself already found, to a
URL the OPERATOR configured. The model has no tool to set or change it, and
it is never read from a request — only from config/notify.json, written by
the operator through the dashboard's own operator-only endpoint.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from .fsutil import atomic_write


class NotifyConfig:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self._data = {}

    @property
    def webhook_url(self) -> str:
        return (self._data.get("webhook_url") or "").strip()

    def set_webhook_url(self, url: str) -> None:
        url = (url or "").strip()
        if url and not url.startswith(("https://", "http://")):
            raise ValueError("webhook URL must be http(s)")
        self._data["webhook_url"] = url
        atomic_write(self.path, json.dumps(self._data, indent=2))

    def as_dict(self) -> dict:
        # never echo the URL back in full — a webhook URL is a bearer secret
        url = self.webhook_url
        return {"configured": bool(url), "host": url.split("/")[2] if "://" in url else ""}


def send(url: str, text: str, timeout: int = 10) -> bool:
    if not url:
        return False
    payload = json.dumps({"text": text}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — operator-supplied URL  # nosec B310 -- URL comes from the operator's target or config, not from the model
            return 200 <= r.status < 300
    except (urllib.error.URLError, TimeoutError, OSError):
        return False
