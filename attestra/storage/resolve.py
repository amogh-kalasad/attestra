"""Resolve local files and storage URI sidecars (mongo://, s3://, local://).

Non-local backends write a tiny sidecar under DATA_DIR whose text is the URI
([[attestra/services.py#_store]], [[attestra/jobs/durable.py#_maybe_upload_raw_artifact]]).
Readers must follow the URI by scheme so legacy GridFS evidence and new S3
objects both download correctly regardless of the current ``ATTESTRA_STORAGE``
write backend.

Sealed HTML/PDF/DOCX reports dual-write via [[attestra/storage/report_bytes.py#put_report_object]]
and keep full local bytes plus Mongo ``*_uri`` fields (no filesystem URI sidecar).
"""
# @lat: [[architecture#Evidence integrity]]

from __future__ import annotations

import os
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


def write_uri_sidecar(path: Path | str, uri: str) -> None:
    """Write ``uri`` at ``path``, replacing any existing payload file safely.

    Docker-out-of-Docker scanners (ZAP/Nuclei/testssl/Naabu) often create the
    report as uid 1000 while the worker is uid 10001, so a plain ``write_text``
    raises ``PermissionError``. Ensure the parent dir is writable, then try
    in-place write, then temp + ``os.replace``, then unlink + create.
    Used for raw-upload and evidence/import sidecars under ``ATTESTRA_STORAGE=s3``
    (or mongo). Report HTML/PDF/DOCX use Mongo ``*_uri`` instead — see
    [[attestra/storage/report_bytes.py#put_report_object]].
    """
    # @lat: [[architecture#Evidence integrity]]
    target = Path(path)
    text = str(uri).strip()
    if not any(text.startswith(s) for s in _SCHEMES):
        raise ValueError(f"sidecar URI must use a storage scheme, got {text[:32]!r}")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        parent.chmod(0o777)
    except OSError:
        pass
    try:
        if target.exists():
            target.chmod(0o666)
    except OSError:
        pass
    try:
        target.write_text(text, encoding="utf-8")
    except OSError:
        tmp = parent / f".{target.name}.sidecar.tmp.{os.getpid()}"
        try:
            tmp.write_text(text, encoding="utf-8")
            try:
                os.replace(tmp, target)
            except OSError:
                try:
                    target.unlink(missing_ok=True)
                except TypeError:
                    if target.exists():
                        target.unlink()
                except OSError:
                    pass
                tmp.replace(target)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
    try:
        target.chmod(0o666)
    except OSError:
        pass


# Back-compat alias used by jobs/tests.
replace_path_with_uri_sidecar = write_uri_sidecar


def write_local_bytes(path: Path | str, data: bytes, *, mode: int = 0o444) -> Path:
    """Write ``data`` to ``path`` with temp+replace fallback when in-place write fails.

    Report HTML (and similar sealed files) live under ``DATA_DIR/tenants/<id>/…``.
    On EC2 DooD the host tree is often root-owned while the API runs as uid 10001,
    so a plain ``Path.write_bytes`` raises ``PermissionError``. Mirrors the
    resilience of [[attestra/storage/resolve.py#write_uri_sidecar]] for binary payloads.
    """
    # @lat: [[reports#Generation]]
    target = Path(path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        parent.chmod(0o775)
    except OSError:
        pass
    try:
        if target.exists():
            target.chmod(0o666)
    except OSError:
        pass

    def _finalize() -> None:
        try:
            target.chmod(mode)
        except OSError:
            pass

    try:
        target.write_bytes(data)
        _finalize()
        return target
    except OSError:
        tmp = parent / f".{target.name}.tmp.{os.getpid()}"
        try:
            tmp.write_bytes(data)
            try:
                os.replace(tmp, target)
            except OSError:
                try:
                    target.unlink(missing_ok=True)
                except TypeError:
                    if target.exists():
                        target.unlink()
                except OSError:
                    pass
                tmp.replace(target)
            _finalize()
            return target
        except OSError as exc:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
            raise PermissionError(
                f"cannot write {target}: {exc}. "
                "On Docker/EC2, chown the host data dir to the container user "
                "(usually uid 10001), e.g. sudo chown -R 10001:10001 /opt/attestra/data"
            ) from exc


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
