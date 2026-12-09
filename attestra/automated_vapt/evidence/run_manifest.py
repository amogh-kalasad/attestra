"""SHA-256 manifest for per-run automated evidence files (Sprint 4, docx 5.1).

[[attestra/automated_vapt/evidence/run_evidence.py#persist_case_evidence]] writes PNGs under
``DATA_DIR/raw/automated-<execution id>/``. This module records each file's SHA-256 and
capture time in ``manifest.json`` next to them (reusing
[[attestra/automated_vapt/evidence/evidence_hasher.py#sha256_hex]]) so the files can be
verified after a worker restart or before a report embeds them.
"""
# @lat: [[architecture#Elite automated security testing#Evidence integrity]]

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path

from attestra.automated_vapt.evidence.evidence_hasher import sha256_hex

log = logging.getLogger(__name__)
MANIFEST_NAME = "manifest.json"


def _load(folder: Path) -> dict:
    p = folder / MANIFEST_NAME
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def record_file(folder: Path, filename: str, data: bytes, *, execution_id: int, test_id: str,
                capture_method: str) -> None:
    """Add/replace one entry; atomic replace so a crash never leaves half a manifest."""
    try:
        doc = _load(folder)
        doc.setdefault("execution_id", int(execution_id))
        doc.setdefault("algorithm", "sha256")
        files = doc.setdefault("files", {})
        files[filename] = {
            "sha256": sha256_hex(data),
            "size": len(data),
            "test_id": str(test_id)[:100],
            "capture_method": capture_method,
            "captured_at": datetime.now(UTC).isoformat(),
        }
        tmp = folder / (MANIFEST_NAME + ".tmp")
        tmp.write_text(json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
        os.replace(tmp, folder / MANIFEST_NAME)
    except Exception:  # noqa: BLE001 - manifest must never fail the run
        log.exception("could not update evidence manifest in %s", folder)


def verify_file(folder: Path, filename: str) -> str:
    """``verified`` | ``mismatch`` | ``missing`` | ``unrecorded`` (written before manifests)."""
    entry = (_load(folder).get("files") or {}).get(filename)
    path = folder / filename
    if not path.is_file():
        return "missing"
    if not entry:
        return "unrecorded"
    try:
        return "verified" if sha256_hex(path.read_bytes()) == entry.get("sha256") else "mismatch"
    except OSError:
        return "missing"
