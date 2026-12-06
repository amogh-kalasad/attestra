"""Signed-report Document integrity footer (SHA-256 + signature in sealed HTML)."""
# @lat: [[tests#Phase 10 report genuineness#Integrity footer published after sign]]

from __future__ import annotations

import hashlib

from attestra.reports.integrity import (
    append_integrity,
    build_integrity_html,
    extract_integrity_block,
    strip_integrity_block,
)
from attestra.reports.plain import strip_report_branding


def _sample_html(*, with_integrity: bool = False) -> bytes:
    body = b"""<!doctype html><html><body>
<main><h1>Technical report</h1><p>Finding: XSS</p></main>
<footer>
  Generated 2026-01-01 by lead with Attestra 1.0.0.
  While this generation is unsigned, QA approval and the cryptographic signature are recorded in Attestra and are not yet printed below.
  After QA and final sign-off, a Document integrity footer with SHA-256 and signature is published into this sealed file (and PDF/DOCX exports).
  Verify with <span class="mono">attestra verify-report</span>. Confidential.
</footer>
</body></html>"""
    if not with_integrity:
        return body
    block = build_integrity_html(
        sha256="a" * 64,
        signature="ed25519:" + "b" * 64,
        algorithm="ed25519",
        qa_by="qa@example.com",
        approved_by="lead@example.com",
        signed_at="2026-12-05 12:00 UTC",
    )
    return append_integrity(body, block)


# @lat: [[tests#Phase 10 report genuineness#Integrity footer published after sign]]
def test_strip_append_roundtrip_hash_stable():
    payload = _sample_html()
    sha = hashlib.sha256(payload).hexdigest()
    block = build_integrity_html(
        sha256=sha,
        signature="hmac-sha256:deadbeef",
        algorithm="hmac-sha256",
        qa_by="reviewer",
        approved_by="signer",
        signed_at="2026-12-05 00:00 UTC",
    )
    sealed = append_integrity(payload, block)
    assert b'id="report-integrity"' in sealed
    assert sha.encode() in sealed
    assert b"hmac-sha256:deadbeef" in sealed
    assert hashlib.sha256(strip_integrity_block(sealed)).hexdigest() == sha
    assert extract_integrity_block(sealed) is not None
    # Idempotent strip / append
    assert strip_integrity_block(strip_integrity_block(sealed)) == strip_integrity_block(sealed)
    again = append_integrity(sealed, block)
    assert again.count(b'id="report-integrity"') == 1


# @lat: [[tests#Phase 10 report genuineness#Plain branding keeps integrity footer]]
def test_plain_branding_keeps_integrity_footer():
    sealed = _sample_html(with_integrity=True)
    out = strip_report_branding(sealed)
    assert b'id="report-integrity"' in out
    assert b"Document integrity" in out
    assert (b"a" * 64) in out
    assert b"qa@example.com" in out
    assert b"lead@example.com" in out
    assert b"Finding: XSS" in out
    # Brand / powered-by chrome replaced; integrity kept
    assert b"with Attestra" not in out
    assert b"Plain content view" in out or b"plain" in out.lower()


def test_plain_branding_unsigned_still_replaces_footer():
    out = strip_report_branding(_sample_html(with_integrity=False))
    assert b'id="report-integrity"' not in out
    assert b"Finding: XSS" in out
    assert b"Plain content view" in out or b"plain" in out.lower()
