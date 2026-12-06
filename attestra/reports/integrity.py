"""Sealed-report integrity footer (SHA-256 + signature published after sign).

The signed hash covers polished sealed HTML **without** ``#report-integrity``.
After signing, that block is appended so downloads (HTML/PDF/DOCX, branded or
plain) show the values; [[attestra/reports/render.py#verify_report]] strips it
before hashing.
"""
# @lat: [[reports#Sign-off record]]

from __future__ import annotations

import re
from html import escape

INTEGRITY_ID = "report-integrity"

_INTEGRITY_RE = re.compile(
    rb'(?is)<footer\b[^>]*\bid\s*=\s*["\']report-integrity["\'][^>]*>.*?</footer>\s*'
)
_BODY_CLOSE = re.compile(rb"(?is)</body\s*>")


def strip_integrity_block(html: bytes) -> bytes:
    """Remove ``#report-integrity`` so hashing matches ``report.sha256``."""
    if not html:
        return html
    return _INTEGRITY_RE.sub(b"", html)


def build_integrity_html(
    *,
    sha256: str,
    signature: str,
    algorithm: str,
    qa_by: str = "",
    approved_by: str = "",
    signed_at: str = "",
) -> bytes:
    """HTML footer block published into the sealed file after sign."""
    sha = escape((sha256 or "").strip())
    sig = escape((signature or "").strip())
    algo = escape((algorithm or "").strip() or "ed25519")
    qa = escape((qa_by or "").strip() or "—")
    signer = escape((approved_by or "").strip() or "—")
    when = escape((signed_at or "").strip() or "—")
    block = f"""<footer id="{INTEGRITY_ID}" class="report-integrity">
  <div class="report-integrity-title"><b>Document integrity</b></div>
  <p>This sealed HTML was QA-reviewed and signed in Attestra. The SHA-256 and signature below cover this file <em>excluding</em> this integrity footer (so the hash can appear in the download). Verify with <span class="mono">attestra verify-report</span>.</p>
  <table class="kv report-integrity-table">
    <tr><th scope="row">Status</th><td>Signed</td></tr>
    <tr><th scope="row">QA reviewer</th><td>{qa}</td></tr>
    <tr><th scope="row">Signed by</th><td>{signer}</td></tr>
    <tr><th scope="row">Signed at</th><td>{when}</td></tr>
    <tr><th scope="row">Algorithm</th><td class="mono">{algo}</td></tr>
    <tr><th scope="row">SHA-256</th><td class="mono">{sha}</td></tr>
    <tr><th scope="row">Signature</th><td class="mono" style="word-break:break-all">{sig}</td></tr>
  </table>
  <p class="meta">Confidential.</p>
</footer>
"""
    return block.encode("utf-8")


def append_integrity(payload: bytes, block: bytes) -> bytes:
    """Insert integrity footer before ``</body>``, or append if no body close."""
    clean = strip_integrity_block(payload)
    if _BODY_CLOSE.search(clean):
        return _BODY_CLOSE.sub(block + b"</body>", clean, count=1)
    return clean.rstrip() + b"\n" + block


def extract_integrity_block(html: bytes) -> bytes | None:
    """Return the integrity footer bytes if present."""
    m = _INTEGRITY_RE.search(html or b"")
    return m.group(0) if m else None
