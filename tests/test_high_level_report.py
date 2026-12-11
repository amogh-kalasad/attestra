"""High-level report: summary + short findings list, no evidence, informational counted only."""

from __future__ import annotations

import re
from html import unescape
from pathlib import Path
from types import SimpleNamespace

ROW_RE = re.compile(r'<td class="hl-id">(F-\d+)</td>\s*<td>(.*?)</td>', re.S)


def _body(html: str) -> str:
    """Report markup after the inline stylesheet (CSS names evidence classes too)."""
    return html.split("</style>", 1)[-1]


def _finding(fid, severity, *, status="new", validation="", recommendation=""):
    return SimpleNamespace(
        id=fid, severity=severity, status=status, validation_status=validation,
        recommendation=recommendation,
    )


# @lat: [[tests#Phase 4 report tests#High-level report]]
def test_high_level_kind_registered():
    from attestra.reports.render import KINDS
    from attestra.reports.template_config import kind_config

    assert "high_level" in KINDS
    assert kind_config("high_level")["label"] == "Findings Summary Report"


def test_high_level_context_counts_informational_only():
    from attestra.finding_validation.statuses import INFORMATIONAL
    from attestra.reports.render import _high_level_context

    reportable = [
        _finding(1, "low"),
        _finding(2, "info"),
        _finding(3, "critical", status="fixed"),
        _finding(4, "high", validation=INFORMATIONAL),  # informational validation class
        _finding(5, "high"),
    ]
    ctx = _high_level_context(reportable)

    assert [f.id for f in ctx["hl_findings"]] == [3, 5, 1]  # severity order, then report order
    assert ctx["hl_total"] == 3
    assert ctx["hl_open"] == 2  # the critical one is fixed
    assert ctx["hl_informational"] == 2
    assert ctx["hl_by_sev"]["critical"] == 1 and ctx["hl_open_by_sev"]["critical"] == 0
    assert ctx["hl_total"] + ctx["hl_informational"] == len(reportable)


def test_short_fix_first_sentence_capped():
    from attestra.reports.render import _short_fix

    assert _short_fix("Upgrade the library. Then restart the service.") == "Upgrade the library."
    assert _short_fix("") == ""
    # Scanner phase/strategy labels are skipped so the cell shows the actual advice.
    assert _short_fix(
        "Phase: Architecture and Design. Use a vetted library or framework. More text."
    ) == "Use a vetted library or framework."
    assert _short_fix("Phase: Implementation") == ""
    long = _short_fix("x" * 400)
    assert len(long) <= 160 and long.endswith("…")


def test_high_level_report_has_summary_and_no_evidence(loaded):
    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        r = generate_report(s, loaded, kind="high_level", actor="tester")
        html = Path(r.path).read_text(encoding="utf-8")
    body = _body(html)

    assert "findings summary report" in body.lower()  # cover title
    assert 'id="summary"' in body and 'id="findings"' in body
    assert "counted only, not listed" in body  # informational shown as a count in text
    assert '<div class="kpi"><span class="sev sev-info">' not in body  # no Info KPI tile
    assert ROW_RE.search(body), "expected at least one finding row"
    # No evidence images, PoC pairs, per-finding cards or compliance tables.
    for marker in ('class="http-pair"', "<figure", 'class="fig-caption"', "Compliance readiness",
                   'class="finding ', "<svg"):
        assert marker not in body, marker


SECTION_IDS = [
    ("document-control", "Document control"), ("scope", "Scope and authorization"),
    ("methodology", "Methodology and data sources"), ("standards", "Standards and test types"),
    ("risk-legend", "Risk Rating Legend"), ("summary", "Executive summary"),
    ("findings-overview", "Findings overview"), ("findings", "Detailed findings"),
    ("automated-testing-evidence", "Automated testing evidence"),
    ("disclaimer", "Assumptions, limitations and confidentiality"),
    ("retesting", "Retesting information"), ("conclusion", "Conclusion"),
]


def test_high_level_has_contents_and_all_sections_in_order(loaded):
    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        r = generate_report(s, loaded, kind="high_level", actor="tester")
        body = _body(Path(r.path).read_text(encoding="utf-8"))

    toc = re.search(r'<nav class="toc" id="toc">(.*?)</nav>', body, re.S).group(1)
    assert re.findall(r'href="#([a-z-]+)"', toc) == [sid for sid, _ in SECTION_IDS]
    positions = []
    for n, (sid, title) in enumerate(SECTION_IDS, 1):
        m = re.search(rf'<h2 id="{sid}">{n}\. {re.escape(title)}</h2>', body)
        assert m, (sid, title)
        positions.append(m.start())
    assert positions == sorted(positions)
    # Signing rewrites these exact Document control placeholders (same as the technical report).
    from attestra.reports.render import _polish_signed_placeholders

    signed = _polish_signed_placeholders(body, qa_by="qa.reviewer", approved_by="lead.signer")
    dc = signed.split('id="document-control"', 1)[1].split("</table>", 1)[0]
    assert "Signed (this generation)" in dc and "qa.reviewer" in dc and "lead.signer" in dc
    assert "Pending QA (DRAFT)" not in dc and "Pending approval (DRAFT)" not in dc


def test_high_level_automated_summary_counts_without_images():
    from attestra.reports.render import _high_level_automated_summary

    runs = [{"id": 7, "target": "https://app.example", "status": "COMPLETED", "ended_at": "2026-12-01",
             "cases": [{"status": "PASSED", "evidence": ["img"]}, {"status": "FINDING"},
                       {"status": "FAILED"}, {"status": "SKIPPED"}, {"status": "DEFERRED"}]}]
    (row,) = _high_level_automated_summary(runs)
    assert (row["total"], row["passed"], row["issues"], row["not_tested"]) == (5, 1, 2, 2)
    assert "evidence" not in row and "cases" not in row
    assert _high_level_automated_summary([]) == []


def test_weasyprint_contents_lists_sections_with_page_numbers():
    from attestra.reports.pdf import prepare_html

    html = ('<html><head><style></style></head><body><section class="cover" id="cover"><h1>x</h1></section>'
            '<nav class="toc" id="toc"><h2>Contents</h2></nav>'
            '<h2 id="scope">1. Scope</h2><p>a</p><h2 id="findings">2. Detailed findings</h2><p>b</p>'
            '<h2 id="conclusion">3. Conclusion</h2></body></html>')
    out = prepare_html(html, kind="high_level", draft=False, for_engine="weasyprint")
    toc = re.search(r'<ul class="pdf-toc">(.*?)</ul>', out, re.S).group(1)
    assert re.findall(r'href="#([a-z]+)"', toc) == ["scope", "findings", "conclusion"]
    assert "target-counter(attr(href), page)" in out


def test_high_level_ids_match_technical_report(loaded):
    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        hl = generate_report(s, loaded, kind="high_level", actor="tester")
        tech = generate_report(s, loaded, kind="technical", actor="tester")
        hl_body = _body(Path(hl.path).read_text(encoding="utf-8"))
        tech_body = unescape(Path(tech.path).read_text(encoding="utf-8"))

    rows = ROW_RE.findall(hl_body)
    assert rows
    for fid, title in rows:
        title = unescape(title).strip()
        # Same F-number and title appear together in the technical report.
        assert re.search(re.escape(fid) + r"\b.{0,400}?" + re.escape(title), tech_body, re.S), (fid, title)


def test_high_level_passes_report_qa_severity_totals(loaded):
    """KPI tiles show open counts, so report QA's severity check agrees even with closed rows."""
    from attestra import db, services
    from attestra.models import Finding
    from attestra.reports import generate_report
    from attestra.reports.qa.runner import run_report_qa

    with db.session() as s:
        ranked = [f for f in services.list_findings(s, loaded) if f.severity != "info"]
        assert ranked
        s.get(Finding, ranked[0].id).status = "fixed"  # a closed finding must not count as open
    with db.session() as s:
        r = generate_report(s, loaded, kind="high_level", actor="tester")
        result = run_report_qa(s, r.id)
    codes = [i.code for i in result.issues]
    assert "severity_total_mismatch" not in codes, [i.message for i in result.issues]


def test_high_level_findings_table_fits_pdf_page():
    """Fixed column widths + in-cell wrapping keep the list inside the page (WeasyPrint)."""
    from attestra.reports.pdf import prepare_html

    base = (Path(__file__).resolve().parents[1] / "attestra" / "reports" / "templates"
            / "_base.html.j2").read_text(encoding="utf-8")
    assert ".high-level-findings { table-layout: fixed;" in base
    assert ".high-level-findings .hl-id { white-space: nowrap;" in base
    out = prepare_html("<html><head><style></style></head><body><p>x</p></body></html>",
                       kind="high_level", draft=False, for_engine="weasyprint")
    assert "td, th { overflow-wrap: anywhere; }" in out


def test_high_level_exports_pdf_and_docx(loaded):
    from attestra import db
    from attestra.reports import generate_report
    from attestra.reports.export import export_report_formats

    with db.session() as s:
        r = generate_report(s, loaded, kind="high_level", actor="tester")
        out = export_report_formats(r)
    assert Path(out["pdf_path"]).read_bytes()[:4] == b"%PDF"
    assert Path(out["docx_path"]).read_bytes()[:2] == b"PK"


def test_high_level_plain_view_strips_branding(loaded):
    from attestra import db
    from attestra.reports import generate_report
    from attestra.reports.plain import strip_report_branding

    with db.session() as s:
        r = generate_report(s, loaded, kind="high_level", actor="tester")
        sealed = Path(r.path).read_bytes()
    plain = strip_report_branding(sealed).decode("utf-8")

    assert 'class="cover-logo"' not in plain
    assert not re.search(r"with\s+Attestra", plain)
    assert ROW_RE.search(_body(plain)), "plain copy keeps the findings list"
