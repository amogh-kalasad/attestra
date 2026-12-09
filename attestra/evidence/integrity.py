"""Evidence integrity verification on read and export (gap-remediation Sprint 4, docx 5.1).

Evidence is already stored content-addressed and write-once by ``services.add_evidence``
(SHA-256 of the masked bytes kept on the row, local / GridFS / S3 backends, hash-chained
audit). This module adds the read side: re-hash the stored bytes and report or refuse
on mismatch, plus a value-free integrity manifest for engagement exports. It reuses
[[attestra/automated_vapt/evidence/evidence_hasher.py#sha256_hex]].

Statuses: ``verified`` | ``mismatch`` | ``missing`` | ``unreadable`` | ``no_hash``.
Only ``verified`` means the bytes are exactly what was captured.
"""
# @lat: [[architecture#Evidence integrity]]

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from attestra.automated_vapt.evidence.evidence_hasher import sha256_hex

VERIFIED = "verified"
MISMATCH = "mismatch"
MISSING = "missing"
UNREADABLE = "unreadable"
NO_HASH = "no_hash"


class EvidenceIntegrityError(Exception):
    """Stored evidence bytes no longer match the recorded SHA-256."""


def _read(ev: Any, tenant_id: int | None) -> bytes:
    from attestra import services

    if tenant_id is not None:
        return services.read_evidence_bytes(ev.path, int(tenant_id))
    return services.read_stored_bytes(ev.path)


def verify_bytes(data: bytes, expected_sha256: str) -> str:
    expected = (expected_sha256 or "").strip().lower()
    if not expected:
        return NO_HASH
    return VERIFIED if sha256_hex(data) == expected else MISMATCH


def verify_evidence_row(ev: Any, tenant_id: int | None = None, *, reader=None) -> dict:
    """Re-hash one Evidence row's stored bytes. Never raises; never returns bytes."""
    out = {"evidence_id": getattr(ev, "id", None), "finding_id": getattr(ev, "finding_id", None),
           "sha256": getattr(ev, "sha256", "") or "", "status": NO_HASH}
    if not out["sha256"]:
        return out
    try:
        data = (reader or _read)(ev, tenant_id)
    except (LookupError, FileNotFoundError):
        out["status"] = MISSING
        return out
    except Exception:  # noqa: BLE001 - storage backends raise many types
        out["status"] = UNREADABLE
        return out
    out["status"] = verify_bytes(data, out["sha256"])
    return out


def read_verified_evidence_bytes(ev: Any, tenant_id: int | None = None, *, reader=None) -> bytes:
    """Return stored bytes only if they still hash to ``ev.sha256``; raise otherwise."""
    data = (reader or _read)(ev, tenant_id)
    status = verify_bytes(data, getattr(ev, "sha256", "") or "")
    if status != VERIFIED:
        raise EvidenceIntegrityError(
            f"evidence {getattr(ev, 'id', '?')} failed integrity check ({status}); refusing to use it")
    return data


def evidence_integrity_manifest(rows: Iterable[Any], tenant_id: int | None = None, *, reader=None) -> dict:
    """Value-free manifest for exports: per-row hash + verification status + counts."""
    entries = [verify_evidence_row(ev, tenant_id, reader=reader) for ev in rows]
    counts: dict[str, int] = {}
    for e in entries:
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    return {
        "algorithm": "sha256",
        "verified_at": datetime.now(UTC).isoformat(),
        "counts": counts,
        "all_verified": bool(entries) and all(e["status"] == VERIFIED for e in entries),
        "entries": entries,
    }
