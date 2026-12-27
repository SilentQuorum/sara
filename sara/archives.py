"""Assessment archives — package completed assessments for cold storage.

Packages an assessment (metadata, events, findings, report, LLM records)
into a compressed tar archive with SHA-256 integrity. Supports restore.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import tarfile
import threading
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("sara.archives")

_ARCHIVE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.tar\.gz")


class ArchiveStore:
    def __init__(self, archive_dir, db_store=None):
        self.archive_dir = Path(archive_dir)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self._db = db_store
        self._lock = threading.Lock()

    def _existing(self, name: str) -> Path | None:
        if not _ARCHIVE_NAME.fullmatch(name or ""):
            raise ValueError(f"invalid archive name: {name!r}")
        return next((p for p in self.archive_dir.glob("*.tar.gz") if p.name == name), None)

    def _add_bytes(self, tar: tarfile.TarFile, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        info.mtime = int(datetime.now(timezone.utc).timestamp())
        tar.addfile(info, io.BytesIO(data))

    def archive(self, assessment_id: str) -> dict:
        if not self._db:
            raise RuntimeError("no database store configured")
        rec = self._db.get(assessment_id)
        if not rec:
            raise ValueError(f"assessment {assessment_id!r} not found")

        events = self._db.events(assessment_id)
        findings = self._db.findings(assessment_id)
        notes = self._db.notes(assessment_id)

        archive_name = f"{assessment_id}.tar.gz"
        if not _ARCHIVE_NAME.fullmatch(archive_name):
            raise ValueError(f"invalid assessment id: {assessment_id!r}")
        archive_path = self.archive_dir / os.path.basename(archive_name)

        with self._lock:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                self._add_bytes(tar, f"{assessment_id}/meta.json",
                                json.dumps(rec["meta"], indent=2).encode())
                self._add_bytes(tar, f"{assessment_id}/report.md",
                                (rec.get("report") or "").encode())
                events_lines = "\n".join(json.dumps(e, default=str) for e in events)
                self._add_bytes(tar, f"{assessment_id}/events.jsonl",
                                events_lines.encode())
                findings_data = json.dumps(findings, indent=2, default=str)
                self._add_bytes(tar, f"{assessment_id}/findings.json",
                                findings_data.encode())
                if notes:
                    self._add_bytes(tar, f"{assessment_id}/notes.json",
                                    json.dumps(notes, indent=2).encode())

            data = buf.getvalue()
            sha = hashlib.sha256(data).hexdigest()
            archive_path.write_bytes(data)

        return {
            "id": assessment_id,
            "archive": archive_name,
            "size_bytes": len(data),
            "sha256": sha,
            "created": datetime.now(timezone.utc).isoformat(),
        }

    def restore(self, archive_name: str) -> dict:
        archive_path = self._existing(archive_name)
        if archive_path is None:
            raise ValueError(f"archive {archive_name!r} not found")

        with tarfile.open(str(archive_path), "r:gz") as tar:
            members = tar.getnames()
            meta_file = next((m for m in members if m.endswith("/meta.json")), None)
            if not meta_file:
                raise ValueError("archive has no meta.json")
            meta = json.loads(tar.extractfile(meta_file).read())

        return {
            "id": meta.get("id", archive_name.replace(".tar.gz", "")),
            "meta": meta,
            "files": members,
        }

    def list(self) -> list[dict]:
        archives = []
        for p in sorted(self.archive_dir.glob("*.tar.gz")):
            archives.append({
                "name": p.name,
                "size_bytes": p.stat().st_size,
                "created": datetime.fromtimestamp(
                    p.stat().st_mtime, tz=timezone.utc).isoformat(),
            })
        return archives

    def remove(self, archive_name: str) -> bool:
        p = self._existing(archive_name)
        if p is not None:
            p.unlink()
            return True
        return False
