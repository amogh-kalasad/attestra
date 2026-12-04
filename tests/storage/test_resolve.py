"""Unit tests for storage URI sidecars and report byte resolve."""
# @lat: [[architecture#Evidence integrity]]

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from attestra.storage.resolve import (
    assert_tenant_uri,
    parse_sidecar_uri,
    read_path_bytes,
    storage_key_from_uri,
    write_uri_sidecar,
)


def test_parse_sidecar_uri_accepts_schemes():
    assert parse_sidecar_uri(b"s3://attestra-prod-s3/tenants/1/raw/ab.bin") == (
        "s3://attestra-prod-s3/tenants/1/raw/ab.bin"
    )
    assert parse_sidecar_uri(b"mongo://tenants/1/evidence/x") == "mongo://tenants/1/evidence/x"
    assert parse_sidecar_uri(b"local://tenants/1/evidence/x") == "local://tenants/1/evidence/x"


def test_parse_sidecar_uri_rejects_payloads():
    assert parse_sidecar_uri(b"") is None
    assert parse_sidecar_uri(b'{"findings":[]}') is None
    assert parse_sidecar_uri(b"s3://bucket/key\nextra") is None
    assert parse_sidecar_uri(b"https://example.com/x") is None
    assert parse_sidecar_uri(b"x" * 2000) is None


def test_storage_key_from_uri():
    assert storage_key_from_uri("mongo://tenants/1/a") == "tenants/1/a"
    assert storage_key_from_uri("s3://attestra-prod-s3/tenants/1/a") == "tenants/1/a"
    assert storage_key_from_uri("local://tenants/1/a") == "tenants/1/a"


def test_assert_tenant_uri_blocks_cross_tenant():
    assert_tenant_uri("s3://b/tenants/1/raw/x", 1)
    with pytest.raises(LookupError):
        assert_tenant_uri("s3://b/tenants/2/raw/x", 1)


def test_read_path_bytes_plain_file(tmp_path: Path):
    p = tmp_path / "raw.json"
    p.write_bytes(b'{"ok":true}')
    assert read_path_bytes(p) == b'{"ok":true}'


def test_read_path_bytes_follows_local_sidecar(tmp_path: Path, monkeypatch):
    from attestra.storage import local as local_mod

    store = local_mod.LocalStorage()
    # Point LocalStorage root at tmp so put/get stay isolated.
    monkeypatch.setattr("attestra.config.DATA_DIR", tmp_path)
    monkeypatch.setattr(store, "root", tmp_path)

    key = "tenants/9/evidence/hello.bin"
    uri = store.put(key, b"payload-bytes")
    sidecar = tmp_path / "pointer.txt"
    sidecar.write_text(uri, encoding="utf-8")

    # get_uri_bytes uses a fresh LocalStorage(); ensure DATA_DIR matches.
    assert read_path_bytes(sidecar) == b"payload-bytes"


def test_resolve_report_bytes_prefers_local(tmp_path: Path):
    from types import SimpleNamespace

    from attestra.storage.report_bytes import resolve_report_bytes

    html = tmp_path / "eng1-technical-v1.html"
    html.write_bytes(b"<html>sealed</html>")
    report = SimpleNamespace(path=str(html), html_uri="")
    assert resolve_report_bytes(report, field="path") == b"<html>sealed</html>"


def test_resolve_report_bytes_uses_html_uri_from_doc(tmp_path: Path, monkeypatch):
    from attestra.storage import local as local_mod
    from attestra.storage.report_bytes import resolve_report_bytes

    monkeypatch.setattr("attestra.config.DATA_DIR", tmp_path)
    store = local_mod.LocalStorage()
    monkeypatch.setattr(store, "root", tmp_path)
    uri = store.put("tenants/1/reports/r.html", b"<html>from-uri</html>")

    class _R:
        path = str(tmp_path / "missing.html")
        _doc = {"path": path, "html_uri": uri}

    assert resolve_report_bytes(_R(), field="path") == b"<html>from-uri</html>"


def test_write_uri_sidecar_replaces_readonly_payload(tmp_path: Path):
    # @lat: [[architecture#Evidence integrity]]
    report = tmp_path / "nuclei-out.jsonl"
    report.write_text('{"template":"x"}', encoding="utf-8")
    os.chmod(report, 0o444)
    os.chmod(tmp_path, 0o777)
    uri = "s3://attestra-prod-s3/tenants/2/raw/abcd_nuclei-out.jsonl"
    write_uri_sidecar(report, uri)
    assert report.read_text(encoding="utf-8") == uri


def test_write_uri_sidecar_rejects_non_storage_scheme(tmp_path: Path):
    with pytest.raises(ValueError, match="storage scheme"):
        write_uri_sidecar(tmp_path / "x.json", "https://example.com/x")


def test_put_report_object_disabled_returns_none(monkeypatch):
    from attestra.storage import report_bytes as rb

    monkeypatch.setattr(rb, "reports_to_storage_enabled", lambda: False)
    assert rb.put_report_object(tenant_id=1, relative_name="r.html", data=b"<html/>") is None


def test_put_report_object_puts_via_storage(monkeypatch):
    from attestra.storage import report_bytes as rb

    monkeypatch.setattr(rb, "reports_to_storage_enabled", lambda: True)

    class _Store:
        def put(self, key, data):
            assert key == "tenants/3/reports/eng1-technical-v1.html"
            assert data == b"<html>sealed</html>"
            return f"s3://bucket/{key}"

    monkeypatch.setattr(rb, "get_storage", lambda: _Store())
    monkeypatch.setattr(rb, "LocalStorage", type("LocalStorage", (), {}))
    uri = rb.put_report_object(
        tenant_id=3, relative_name="eng1-technical-v1.html", data=b"<html>sealed</html>"
    )
    assert uri == "s3://bucket/tenants/3/reports/eng1-technical-v1.html"
