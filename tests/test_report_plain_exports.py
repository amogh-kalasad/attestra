"""Unbranded (plain) PDF / Word downloads for every report kind."""

from __future__ import annotations

import io
import re

import pytest


def _login(client):
    client.headers.pop("Authorization", None)
    assert client.post("/login", data={"username": "lead", "password": "test-pass-lead"},
                       follow_redirects=False).status_code == 303


def _docx_all_text(data: bytes) -> str:
    """Body, header and footer text of a .docx (python-docx)."""
    from docx import Document

    doc = Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for sec in doc.sections:
        for hf in (sec.header, sec.footer, sec.first_page_header, sec.first_page_footer):
            parts += [p.text for p in hf.paragraphs]
    for t in doc.tables:
        parts += [c.text for row in t.rows for c in row.cells]
    return "\n".join(parts)


def _pdf_text(data: bytes) -> str:
    from pypdf import PdfReader

    return "\n".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(data)).pages)


def _assert_unbranded(text: str, kind: str) -> None:
    """No wordmark or powered-by line. The high-level report has no product mention at all;
    the technical report body still names the tool that ran checks (same as the plain HTML)."""
    assert not re.search(r"\bATTESTRA\b", text)  # cover / header wordmark
    assert not re.search(r"(?i)generated\s+[^.\n]{0,120}\bwith\s+attestra", text)  # powered-by footer
    if kind == "high_level":
        assert not re.search(r"(?i)\battestra\b", text)
    # The branded sign-off footer (generated-by line, unsigned/QA explanation, page-number
    # hint) is shown on branded copies only.
    flat = re.sub(r"\s+", " ", text)
    for phrase in _BRANDED_FOOTER_PHRASES:
        assert phrase not in flat, phrase


_BRANDED_FOOTER_PHRASES = (
    "While this generation is unsigned",
    "not yet printed below",
    "Page numbers appear when printed",
)


def _all_kinds():
    from attestra.reports.render import KINDS

    return list(KINDS)


# @lat: [[tests#Phase 4 report tests#Plain PDF and Word downloads]]
@pytest.mark.parametrize("kind", _all_kinds())
def test_plain_pdf_and_docx_downloads(client, loaded, kind):
    from html import unescape
    from pathlib import Path

    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        extra = {"framework": "pci_dss_4"} if kind == "compliance" else {}
        r = generate_report(s, loaded, kind=kind, actor="tester", **extra)
        rid, sealed = r.id, Path(r.path).read_text(encoding="utf-8")
    _login(client)
    if kind not in ("closure_letter", "attestation_letter"):
        assert "Page numbers appear when printed" in sealed  # branded original keeps the footer
    assert "While this generation is unsigned" in sealed

    # The plain view banner offers the unbranded PDF / Word downloads.
    page = client.get(f"/reports/{rid}?branding=plain")
    assert page.status_code == 200
    assert f"/reports/{rid}/export/pdf?branding=plain" in page.text
    assert f"/reports/{rid}/export/docx?branding=plain" in page.text
    flat_page = re.sub(r"\s+", " ", unescape(page.text))
    for phrase in _BRANDED_FOOTER_PHRASES:
        assert phrase not in flat_page, phrase

    pdf = client.get(f"/reports/{rid}/export/pdf?branding=plain")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    assert re.search(rf"-{kind}-(?:[a-z0-9_]+-)?v1-plain\.pdf", pdf.headers["content-disposition"])
    _assert_unbranded(_pdf_text(pdf.content), kind)

    docx = client.get(f"/reports/{rid}/export/docx?branding=plain")
    assert docx.status_code == 200 and docx.content[:2] == b"PK"
    assert "-plain.docx" in docx.headers["content-disposition"]
    _assert_unbranded(_docx_all_text(docx.content), kind)
    from docx import Document

    assert Document(io.BytesIO(docx.content)).core_properties.author == ""


def test_plain_export_does_not_replace_branded_export(client, loaded):
    from attestra import db
    from attestra.reports import generate_report
    from attestra.reports.render import get_report

    with db.session() as s:
        rid = generate_report(s, loaded, kind="executive", actor="tester").id
    _login(client)

    branded = client.get(f"/reports/{rid}/export/docx")
    assert branded.status_code == 200
    assert "ATTESTRA" in _docx_all_text(branded.content)  # branded copy keeps the wordmark
    with db.session() as s:
        before = (get_report(s, rid).docx_sha256, get_report(s, rid).pdf_sha256)

    assert client.get(f"/reports/{rid}/export/docx?branding=plain").status_code == 200
    assert client.get(f"/reports/{rid}/export/pdf?branding=plain").status_code == 200
    with db.session() as s:
        after = (get_report(s, rid).docx_sha256, get_report(s, rid).pdf_sha256)
    assert after == before  # plain copies are generated on the fly, never stored


def test_plain_export_unknown_format_404(client, loaded):
    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        rid = generate_report(s, loaded, kind="executive", actor="tester").id
    _login(client)
    assert client.get(f"/reports/{rid}/export/exe?branding=plain").status_code == 404
