"""PDF layout rules (xhtml2pdf path): URL wrapping, column widths, headers, badges, letters."""

from __future__ import annotations

import re

URL = "https://shop.example.com/api/v1/deserialize"  # 43 characters


def _body(inner: str) -> str:
    return f"<html><head></head><body>{inner}</body></html>"


# @lat: [[tests#Phase 4 report tests#PDF layout rules]]
def test_breakable_keeps_urls_whole_where_they_fit():
    from attestra.reports.pdf import _breakable

    prose = _breakable(_body(f"<p>Affected endpoint. {URL}</p>"))
    assert URL in prose  # ordinary text: no stray space inside the URL

    kv = _breakable(_body(f"<table><tr><th>Location</th><td>{URL}</td></tr></table>"))
    assert URL in kv  # wide two-column table keeps it intact

    cols = "".join(f"<th>h{i}</th>" for i in range(6))
    narrow = _breakable(_body(f"<table><tr>{cols}</tr><tr><td>{URL}</td></tr></table>"))
    assert URL not in narrow and "https://shop.example.com/ api/v1/deserialize" in narrow


def test_breakable_ignores_thead_tags_when_tracking_cells():
    from attestra.reports.pdf import _breakable

    html = _body(f"<table><thead><tr><th>a</th><th>b</th></tr></thead></table><p>{URL}</p>")
    assert URL in _breakable(html)  # </thead> must not be read as </th>


def test_columns_fit_their_longest_word():
    from attestra.reports.pdf import _CELL_PAD_PT, _CHAR_PT, _TABLE_WIDTH_PT, _fit_longest_words

    pct = [5.0, 5.0, 45.0, 45.0]
    out = _fit_longest_words(pct, [3, 13, 20, 20], [False] * 4, [False] * 4)
    need = 100 * (13 * _CHAR_PT + _CELL_PAD_PT) / _TABLE_WIDTH_PT  # "Configuration"
    assert out[1] >= need - 0.01
    assert abs(sum(out) - 100.0) < 0.01


def test_data_tables_repeat_header_row():
    from attestra.reports.pdf import _zebra_tables

    out = _zebra_tables("<table><tr><th>A</th></tr><tr><td>1</td></tr><tr><td>2</td></tr></table>")
    assert 'repeat="1"' in out


def test_badge_keeps_space_before_following_text():
    from attestra.reports.pdf import _badges

    out = _badges('<span class="sev sev-critical">Critical</span> · Status')
    assert re.search(r'<img class="badge"[^>]*/>&#160;', out)


def test_owasp_pdf_has_single_disclaimer(loaded):
    from pathlib import Path

    from attestra import db
    from attestra.reports import generate_report
    from attestra.reports.pdf import prepare_html

    with db.session() as s:
        r = generate_report(s, loaded, kind="owasp_top10", actor="tester")
        html = Path(r.path).read_text(encoding="utf-8")
    out = prepare_html(html, kind="owasp_top10", draft=True)
    assert len(re.findall(r"(?i)<h2[^>]*>\s*Disclaimer\s*</h2>", out)) == 1


def test_letter_header_uses_display_name(loaded):
    from pathlib import Path

    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        r = generate_report(s, loaded, kind="attestation_letter", actor="tester")
        html = Path(r.path).read_text(encoding="utf-8")
    assert "Attestation letter v1" in html
    assert "Attestation_letter" not in html
