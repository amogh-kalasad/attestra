"""VAPT regression: F-3/F-7 (self-hosted /docs), F-8 (no private IPs), F-19 (no suspicious comments), F-1 (no inline style)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "attestra" / "web"
TEMPLATES = sorted(WEB.joinpath("templates").glob("**/*.html"))  # *.bak_* files are not shipped templates
STATIC_TEXT = sorted(p for ext in ("*.js", "*.css") for p in WEB.joinpath("static").glob(f"**/{ext}"))

RFC1918 = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?!\d)"
)
EXTERNAL_TAG = re.compile(
    r"<(?:script|link|img|iframe|source|video|audio)\b[^>]*?\b(?:src|href)\s*=\s*[\"'](?:https?:)?//", re.I
)
CSS_EXTERNAL = re.compile(r"@import\s+(?:url\()?[\"']?(?:https?:)?//|url\(\s*[\"']?https?://", re.I)

# SHA-256 of the vendored third-party files (byte-identical to the npm tarballs: swagger-ui-dist 5.36.0).
VENDOR_SHA256 = {
    "swagger-ui-bundle-5.36.0.js": "b164c5a22535e40dae08c00271674a67e437ec195098c55fcedf8ffac7ac3c88",
    "swagger-ui-5.36.0.css": "7eb9f5a125e4bc9b3f0b71869b66d1a3d7c501f972f53d44ef91c2ae6c5bda5e",
}


def test_templates_found():
    assert len(TEMPLATES) > 10 and STATIC_TEXT


@pytest.mark.parametrize("path", STATIC_TEXT + TEMPLATES, ids=lambda p: p.name)
def test_no_private_ip_addresses(path: Path):
    """F-8: no RFC 1918 address in anything served to the browser."""
    text = path.read_text(encoding="utf-8", errors="replace")
    assert RFC1918.findall(text) == [], f"{path.name} contains a private IP address"


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_templates_load_no_external_script_or_style(path: Path):
    """F-3/F-7: no third-party script, stylesheet or image host in a template."""
    text = path.read_text(encoding="utf-8")
    assert EXTERNAL_TAG.search(text) is None, f"{path.name} references an external host"
    assert CSS_EXTERNAL.search(text) is None


@pytest.mark.parametrize("path", [p for p in STATIC_TEXT if p.suffix == ".css"], ids=lambda p: p.name)
def test_css_has_no_external_imports(path: Path):
    assert CSS_EXTERNAL.search(path.read_text(encoding="utf-8")) is None


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_templates_have_no_rendered_html_comments(path: Path):
    """F-19: dev notes must be Jinja ``{# #}`` comments (never sent to the browser)."""
    assert "<!--" not in path.read_text(encoding="utf-8"), f"{path.name} has an HTML comment"


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_templates_have_no_inline_style(path: Path):
    """F-1: no style="" attribute or <style> block, so the CSP can use style-src 'self'."""
    text = path.read_text(encoding="utf-8")
    assert re.search(r"\sstyle\s*=\s*[\"']", text) is None, f"{path.name} has an inline style attribute"
    assert re.search(r"<style\b", text, re.I) is None, f"{path.name} has a <style> block"


def test_vendored_docs_assets_are_unmodified():
    vendor = WEB / "static" / "vendor"
    for name, digest in VENDOR_SHA256.items():
        assert hashlib.sha256((vendor / name).read_bytes()).hexdigest() == digest, name


def test_docs_page_uses_only_local_assets():
    from fastapi.testclient import TestClient

    from attestra.api import app

    c = TestClient(app)
    r = c.get("/docs")
    assert r.status_code == 200
    body = r.text
    refs = re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", body)
    assert refs, "docs page has no asset references"
    for ref in refs:
        assert ref.startswith("/"), f"external reference on /docs: {ref}"
        assert not ref.startswith("//")
    assert "cdn.jsdelivr.net" not in body and "fastapi.tiangolo.com" not in body
    assert not re.search(r"<script(?![^>]*\bsrc=)", body), "inline script on /docs"
    for ref in refs:
        asset = c.get(ref)
        assert asset.status_code == 200, ref
    assert c.get("/docs/oauth2-redirect").status_code == 200
    assert c.get("/docs-assets/../api.py").status_code in (404, 422)
    assert c.get("/docs-assets/nope.js").status_code == 404
    assert c.get("/redoc").status_code in (404, 401, 303)