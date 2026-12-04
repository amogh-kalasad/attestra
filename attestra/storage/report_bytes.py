"""Dual-write sealed report bytes to get_storage() and resolve downloads.

Local working copies under DATA_DIR remain the primary path for signing/reseal.
When ``ATTESTRA_REPORTS_TO_STORAGE=1``, puts also go through [[attestra/storage/__init__.py#get_storage]]
and Mongo ``html_uri`` / ``pdf_uri`` / ``docx_uri`` hold the durable URI.
"""
# @lat: [[architecture#Evidence integrity]]

from __future__ import annotations

import logging
from pathlib import Path

from attestra import config
from attestra.storage import get_storage
from attestra.storage.local import LocalStorage
from attestra.storage.resolve import get_uri_bytes, parse_sidecar_uri, read_path_bytes

log = logging.getLogger("attestra.storage.report_bytes")


def reports_to_storage_enabled() -> bool:
    return bool(getattr(config, "REPORTS_TO_STORAGE", False))


def put_report_object(*, tenant_id: int, relative_name: str, data: bytes) -> str | None:
    """Put report bytes via active storage backend; return URI or None when disabled/local-only."""
    if not reports_to_storage_enabled():
        return None
    store = get_storage()
    if isinstance(store, LocalStorage):
        # Local backend already is the working copy under DATA_DIR; no second URI needed.
        return None
    key = f"tenants/{int(tenant_id)}/reports/{relative_name}"
    try:
        return store.put(key, data)
    except Exception as exc:  # noqa: BLE001 — local report must still succeed
        log.warning("report storage put soft-fail key=%s: %s", key, exc)
        return None


def _report_attr(report, name: str) -> str:
    """Read a report field from DocView Mongo doc or ORM/attribute (additive ``*_uri`` keys)."""
    if not name:
        return ""
    doc = getattr(report, "_doc", None)
    if isinstance(doc, dict) and name in doc:
        return str(doc.get(name) or "")
    try:
        return str(getattr(report, name, None) or "")
    except AttributeError:
        return ""


def resolve_report_bytes(report, *, field: str = "path", uri_field: str | None = None) -> bytes:
    """Load report payload: local non-sidecar file, then Mongo ``*_uri``, then sidecar follow."""
    uri_field = uri_field or {"path": "html_uri", "pdf_path": "pdf_uri", "docx_path": "docx_uri"}.get(field, "")
    local = _report_attr(report, field)
    if local:
        p = Path(str(local))
        if p.is_file():
            data = p.read_bytes()
            if parse_sidecar_uri(data) is None:
                return data
            return read_path_bytes(p)
    uri = _report_attr(report, uri_field) if uri_field else ""
    if uri and str(uri).startswith(("mongo://", "s3://", "local://")):
        return get_uri_bytes(str(uri).strip())
    if local:
        p = Path(str(local))
        if p.is_file():
            return read_path_bytes(p)
    raise FileNotFoundError(f"report bytes missing for field={field}")
