"""Resolve local files and storage URI sidecars (mongo://, s3://, local://).

Non-local backends write a tiny sidecar under DATA_DIR whose text is the URI
([[attestra/services.py#_store]]). Readers must follow the URI by scheme so
legacy GridFS evidence and new S3 objects both download correctly regardless of
the current ``ATTESTRA_STORAGE`` write backend.
"""
# @lat: [[architecture#Evidence integrity]]

from __future__ import annotations

from pathlib import Path

SIDECAR_MAX = 1024
_SCHEMES = ("mongo://", "s3://", "local://")


def parse_sidecar_uri(data: bytes) -> str | None:
    """Return a storage URI when ``data`` is a tiny sidecar file; else None."""
    if not data or len(data) >= SIDECAR_MAX or b"\n" in data.strip():
        return None
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    if any(text.startswith(s) for s in _SCHEMES):
        return text
    return None


def storage_key_from_uri(uri: str) -> str:
    """Object key inside a storage URI (scheme stripped; s3 drops bucket)."""
    if uri.startswith("mongo://"):
        return uri[len("mongo://") :]
    if uri.startswith("local://"):
        return uri[len("local://") :]
    if uri.startswith("s3://"):
        rest = uri[len("s3://") :]
        _bucket, _, key = rest.partition("/")
        return key
    return uri


def assert_tenant_uri(uri: str, tenant_id: int) -> None:
    """Refuse cross-tenant object keys under ``tenants/``."""
    key = storage_key_from_uri(uri)
    prefix = f"tenants/{int(tenant_id)}/"
    if key.startswith("tenants/") and not key.startswith(prefix):
        raise LookupError("evidence not found")


def get_uri_bytes(uri: str) -> bytes:
    """Fetch bytes for a storage URI by scheme (independent of ATTESTRA_STORAGE)."""
    if uri.startswith("mongo://"):
        from attestra.storage.mongo import MongoStorage

        return MongoStorage().get(uri)
    if uri.startswith("s3://"):
        from attestra.storage.s3 import S3Storage

        return S3Storage().get(uri)
    if uri.startswith("local://"):
        from attestra.storage.local import LocalStorage

        return LocalStorage().get(uri)
    raise ValueError(f"unsupported storage URI scheme: {uri[:32]!r}")


def read_path_bytes(path: Path | str) -> bytes:
    """Read a path; follow mongo:// / s3:// / local:// sidecars when present."""
    data = Path(path).read_bytes()
    uri = parse_sidecar_uri(data)
    if uri is None:
        return data
    return get_uri_bytes(uri)


def read_tenant_path_bytes(path: Path | str, tenant_id: int) -> bytes:
    """Tenant-checked read: local file or sidecar URI under the same tenant prefix."""
    data = Path(path).read_bytes()
    uri = parse_sidecar_uri(data)
    if uri is None:
        return data
    assert_tenant_uri(uri, tenant_id)
    try:
        return get_uri_bytes(uri)
    except FileNotFoundError as exc:
        raise LookupError("evidence not found") from exc
