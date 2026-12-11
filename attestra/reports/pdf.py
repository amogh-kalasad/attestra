"""Styled PDF rendering for frozen HTML reports.

The sealed HTML report is never changed. For the PDF we take a copy of it and
add print-only parts: a cover page break, a contents page with page numbers,
a severity legend and a disclaimer when the report kind has none, a
"Page X of Y" footer, and a DRAFT watermark while the report is not signed.

Engines, in order:
1. WeasyPrint, when it is installed and its native libraries load (Linux / Docker).
2. xhtml2pdf (pure Python, declared as a core dependency, works on Windows).
The caller falls back to a plain-text PDF when both are missing.
"""
# @lat: [[reports#Exports]]

from __future__ import annotations

import base64
import os
import re
from datetime import UTC, datetime, timedelta, timezone
from html import escape
from io import BytesIO
from pathlib import Path

from attestra.reports.presentation_tokens import ACCENT, NAVY, QUIET, SEV, SEV_HEX, SURFACE, pdf_css

LETTER_KINDS = ("closure_letter", "attestation_letter")

FONT_DIR = Path(__file__).parent / "fonts"
FONT = "Inter"  # bundled, SIL Open Font Licence; see fonts/LICENSES.md
MONO = "AttestraMono"  # DejaVu Sans Mono, bundled


def _font_css() -> str:
    """@font-face rules for the bundled fonts (forward slashes keep Windows paths valid in CSS)."""
    faces = [
        (FONT, "Inter-Regular.ttf", "normal", "normal"),
        (FONT, "Inter-Bold.ttf", "bold", "normal"),
        (FONT, "Inter-Italic.ttf", "normal", "italic"),
        (FONT, "Inter-BoldItalic.ttf", "bold", "italic"),
        (MONO, "DejaVuSansMono.ttf", "normal", "normal"),
        (MONO, "DejaVuSansMono.ttf", "bold", "normal"),
    ]
    out = []
    for fam, file, weight, style in faces:
        path = (FONT_DIR / file).as_posix()
        if (FONT_DIR / file).exists():
            out.append(f'@font-face {{ font-family: {fam}; src: url("{path}"); font-weight: {weight}; font-style: {style}; }}')
    return "\n".join(out)


def _register_badge_font() -> str:
    """Register Inter Bold with ReportLab for SVG badges and the watermark; fall back to Helvetica."""
    try:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        if "Inter-Bold" not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont("Inter-Bold", str(FONT_DIR / "Inter-Bold.ttf")))
        try:  # svglib keeps its own font map; without this SVG text falls back to Helvetica
            from svglib.fonts import register_font

            register_font("Inter-Bold", str(FONT_DIR / "Inter-Bold.ttf"), rlgFontName="Inter-Bold")
        except Exception:
            pass
        return "Inter-Bold"
    except Exception:
        return "Helvetica-Bold"


SEVERITY_LEGEND = (
    ("critical", "9.0 – 10.0", "Exploitable now with severe impact. Fix immediately."),
    ("high", "7.0 – 8.9", "Serious weakness likely to be exploited. Fix within days."),
    ("medium", "4.0 – 6.9", "Exploitable under some conditions. Fix in the next release cycle."),
    ("low", "0.1 – 3.9", "Limited impact. Fix as part of normal hardening."),
    ("info", "0.0", "Observation or best-practice note; no direct risk."),
)

DISCLAIMER = (
    "This report reflects the state of the in-scope assets during the testing window only. "
    "Security testing is a point-in-time exercise and cannot prove the absence of vulnerabilities; "
    "assets, configurations and threats change after the window closes. Findings rely on the tools, "
    "evidence and access available to the testers. Compliance statuses are proposals until a named "
    "assessor confirms them. This document is confidential and intended only for the named client."
)

# xhtml2pdf understands CSS 2.1 only (no custom properties, flexbox or transforms).
# Built from presentation_tokens so HTML/PDF/DOCX share one enterprise palette.
PDF_CSS = pdf_css(font=FONT, mono=MONO)


def _legend_html() -> str:
    rows = "".join(
        f'<tr><td><span class="sev sev-{k}">{k.capitalize()}</span></td><td>{rng}</td><td>{escape(desc)}</td></tr>'
        for k, rng, desc in SEVERITY_LEGEND
    )
    return (
        '<h2 id="pdf-severity-legend">Severity Legend</h2>'
        "<p><b>Technical severity</b> follows CVSS bands (severity of record). "
        "<b>Priority / business risk score</b> ranks remediation and is not a second CVSS.</p>"
        "<table><tr><th>Severity</th><th>CVSS v3 Range</th><th>Meaning</th></tr>"
        f"{rows}</table>"
    )


_PRE = re.compile(r"(?is)(<pre[^>]*>)(.*?)(</pre>)")


def _wrap_pre(html: str, width: int = 90) -> str:
    """Code snippets keep their lines but wrap at the page width instead of running off the page."""
    import textwrap
    from html import unescape

    def wrap(m: re.Match) -> str:
        lines = []
        for line in unescape(m.group(2)).splitlines() or [""]:
            lines.extend(textwrap.wrap(line, width, break_long_words=True, break_on_hyphens=False,
                                       drop_whitespace=False, replace_whitespace=False) or [""])
        return m.group(1) + escape("\n".join(lines)) + m.group(3)

    return _PRE.sub(wrap, html)



_PREWRAP = re.compile(
    r'(?is)<(p|li|div)\b([^>]*?)\s*style="white-space:\s*pre-wrap;?"([^>]*)>'
    r'((?:(?!</?(?:div|p|li)\b).)*)</\1>')
_TICKS = re.compile(r"`([^`\n]+)`")


def _prewrap_to_br(html: str) -> str:
    """xhtml2pdf treats pre-wrap as pre (never wraps). Keep the author's line
    breaks as <br/>, drop the style, and render `code` as monospace.
    """

    def fix(m: re.Match) -> str:
        tag, a, b, inner = m.group(1), m.group(2), m.group(3), m.group(4)
        inner = _TICKS.sub(r'<span class="mono">\1</span>', inner)
        inner = re.sub(r"\r?\n", "<br />", inner)
        return f"<{tag}{a}{b}>{inner}</{tag}>"

    return _PREWRAP.sub(fix, html)


_TAG_OR_TEXT = re.compile(r"(<[^>]*>)|([^<]+)")


# Longest unbroken run (characters) allowed per context before _breakable inserts wrap points.
# xhtml2pdf only wraps at real spaces (U+200B renders as a box), so every inserted break is a
# visible space: insert them only where the text cannot fit, never in ordinary prose.
_BREAK_PROSE = 80  # body paragraphs / list items: roughly one A4 line of text
_BREAK_CELL_BY_COLS = {1: 64, 2: 64, 3: 44}  # wide key/value tables keep URLs whole
_BREAK_CELL_NARROW = 28  # 4+ column tables (locations, hashes in narrow columns)
_WORD = re.compile(r"[^\s<>&]+")
_FIRST_ROW = re.compile(r"(?is)<tr\b.*?</tr>")


def _chunk_long_word(w: str, limit: int) -> str:
    """Split one unbroken string into space-separated pieces of at most ``limit`` characters."""
    if re.fullmatch(r"[0-9a-fA-F]+", w):  # hashes: groups of 16
        return " ".join(w[i : i + 16] for i in range(0, len(w), 16))
    # URLs, paths, CVSS vectors: break after separators.
    parts = re.findall(r"[^/?&=:,;]*[/?&=:,;]?", w)
    lines, cur = [], ""
    for part in filter(None, parts):
        while len(part) > limit:
            if cur:
                lines.append(cur)
                cur = ""
            lines.append(part[:limit])
            part = part[limit:]
        if len(cur) + len(part) > limit and cur:
            lines.append(cur)
            cur = ""
        cur += part
    if cur:
        lines.append(cur)
    return " ".join(lines)


_HEX_DIGEST = re.compile(r"[0-9a-fA-F]{40,}")


def _wrap_word(w: str, limit: int) -> str:
    """Hex digests are always shown in 16-character groups; other words split only past ``limit``."""
    if _HEX_DIGEST.fullmatch(w) or len(w) > limit:
        return _chunk_long_word(w, limit)
    return w


def _breakable(html: str) -> str:
    """Let long unbroken strings (hashes, URLs, vectors) wrap instead of being clipped in table cells.

    The allowed run length depends on where the text sits (prose, wide or narrow table), so a
    URL that fits on its line is printed intact instead of with a stray space.
    """
    head, sep, body = html.partition("<body")
    if not sep:
        return html
    out: list[str] = []
    tables: list[int] = []  # column count of each open table (innermost last)
    cell_depth = 0
    for m in _TAG_OR_TEXT.finditer(body):
        tag, text = m.group(1), m.group(2)
        if tag:
            low = tag[:7].lower()
            if low.startswith("<table"):
                row = _FIRST_ROW.search(body, m.end())
                tables.append(len(re.findall(r"(?i)<t[dh]\b", row.group(0))) if row else 1)
            elif low.startswith("</table") and tables:
                tables.pop()
            elif low.startswith(("<td", "<th")) and (len(tag) == 3 or not tag[3].isalnum()):
                cell_depth += 1
            elif low.startswith(("</td", "</th")) and not tag[4].isalnum() and cell_depth:
                cell_depth -= 1
            out.append(tag)
            continue
        if cell_depth and tables:
            limit = _BREAK_CELL_BY_COLS.get(tables[-1], _BREAK_CELL_NARROW)
        else:
            limit = _BREAK_PROSE
        out.append(_WORD.sub(lambda w: _wrap_word(w.group(0), limit), text))
    return head + sep + "".join(out)


_KPIS = re.compile(r'(?is)<div class="kpis">\s*((?:<div class="kpi">.*?</div>\s*)+)</div>')
_KPI = re.compile(r'(?is)<div class="kpi">(.*?)<b>(.*?)</b>(.*?)</div>')


def _kpis_to_table(html: str) -> str:
    """Summary tiles use flexbox in the HTML; xhtml2pdf needs a one-row table instead."""

    def tiles(m: re.Match) -> str:
        cells = []
        for label, num, suffix in _KPI.findall(m.group(1)):
            cells.append(
                f'<td><p class="kpi-label">{label.strip()}</p><p class="kpi-num">{num.strip()}</p>'
                f'<p class="kpi-sub">{suffix.strip()}</p></td>'
            )
        spaced = '<td class="gap" width="6"></td>'.join(cells)
        return f'<table class="kpis" cellspacing="0"><tr>{spaced}</tr></table>'

    return _KPIS.sub(tiles, html)


_TABLE = re.compile(
    r'(?is)<table(?![^>]*(?:class="(?:kpis|chart-keep|cover-band|cover-meta|cover-foot|cover-spacer|pdf-footer-table|finding-meta|'
    r'finding-facts|finding-refs|overview-sev-summary)"))([^>]*)>(.*?)</table>'
)
_ROW = re.compile(r"(?is)<tr[^>]*>(.*?)</tr>")
_CELL = re.compile(r"(?is)<t([dh])([^>]*)>(.*?)</t[dh]>")


def _hashish_cell(cell: str, text: str) -> bool:
    """True when a cell looks like a SHA/hash (should wrap, not crush title columns)."""
    stripped = text.strip().replace("…", "").replace("...", "")
    compact = re.sub(r"[\s\-]", "", stripped)
    if re.search(r"(?i)\bsha-?256\b|\bsha256\b", text):
        return True
    # After _breakable, digests may already contain spaces every 16 chars.
    if re.search(r'(?i)class="mono"', cell) and re.fullmatch(r"[0-9a-fA-F]{32,}", compact):
        return True
    if len(compact) >= 40 and re.fullmatch(r"[0-9a-fA-F….\s-]+", text.strip()):
        return True
    return False


# Table geometry from presentation_tokens.pdf_css: A4 width minus 1.4cm margins, 8.5pt cell
# text, 6pt padding each side. Used to give every column room for its longest single word,
# because xhtml2pdf never breaks inside a word and an overlong word overprints the next cell.
_TABLE_WIDTH_PT = 515.0
_CELL_PAD_PT = 14.0
_CHAR_PT, _MONO_CHAR_PT = 5.0, 5.4
_MAX_WORD_FLOOR_PCT = 34.0


def _fit_longest_words(pct: list[float], longest: list[int], mono: list[bool], hashes: list[bool]) -> list[float]:
    """Raise columns below their longest-word width; take the room from the other columns."""
    n = len(pct)
    need = [0.0] * n
    for i in range(n):
        if hashes[i] or not longest[i]:
            continue  # hash digests are already split into 16-character groups
        width = longest[i] * (_MONO_CHAR_PT if mono[i] else _CHAR_PT) + _CELL_PAD_PT
        need[i] = min(_MAX_WORD_FLOOR_PCT, 100.0 * width / _TABLE_WIDTH_PT)
    if sum(need) >= 100.0:  # cannot satisfy every floor: share the page by need
        total = sum(need)
        return [100.0 * x / total for x in need]
    fixed: dict[int, float] = {}
    out = list(pct)
    for _ in range(n):
        free = [i for i in range(n) if i not in fixed]
        room = 100.0 - sum(fixed.values())
        base = sum(pct[i] for i in free) or 1.0
        scaled = {i: pct[i] * room / base for i in free}
        short = [i for i in free if scaled[i] < need[i]]
        if not short:
            for i, v in scaled.items():
                out[i] = v
            for i, v in fixed.items():
                out[i] = v
            return out
        for i in short:
            fixed[i] = need[i]
    return out


def _size_columns(html: str) -> str:
    """xhtml2pdf splits columns evenly; size them by content so long text gets room and hashes don't dominate."""

    def size(m: re.Match) -> str:
        attrs, body = m.group(1), m.group(2)
        rows = [_CELL.findall(r) for r in _ROW.findall(body)]
        if not rows or any("colspan" in c[1] for r in rows for c in r):
            return m.group(0)
        n = max(len(r) for r in rows)
        if n < 2:
            return m.group(0)
        weight = [0.0] * n
        hash_col = [False] * n
        titleish = [False] * n
        col_longest = [0] * n  # longest unbreakable word per column (characters)
        col_mono = [False] * n
        # Header labels such as SHA-256 mark hash columns even when truncated in body cells.
        for i, (_, _, cell) in enumerate(rows[0]):
            hdr = re.sub(r"<[^>]+>|&[#\w]+;", " ", cell).strip()
            if re.search(r"(?i)\bsha-?256\b|\bhash\b", hdr):
                hash_col[i] = True
            if re.search(r"(?i)\b(title|file|name|check|reason|detail|notes?)\b", hdr):
                titleish[i] = True
        for r in rows:
            for i, (_, _, cell) in enumerate(r):
                text = re.sub(r"<[^>]+>|&[#\w]+;", " ", cell)
                stripped = text.strip()
                longest = max((len(w) for w in text.split()), default=0)
                col_longest[i] = max(col_longest[i], longest)
                if re.search(r'(?i)class="[^"]*\bmono\b|<code\b', cell):
                    col_mono[i] = True
                img_w = sum(int(x) for x in re.findall(r'<img[^>]*width="(\d+)"', cell))
                if hash_col[i] or _hashish_cell(cell, text):
                    hash_col[i] = True
                    # Cap hash weight so title/file columns keep room; .mono wraps the digest.
                    weight[i] = max(weight[i], min(14.0, 7.0 + longest * 0.2))
                    continue
                weight[i] = max(weight[i], min(len(stripped), 120) ** 0.7, longest * 1.1, img_w / 5)
                if len(stripped) > 40 and " " in stripped:
                    weight[i] = max(weight[i], min(len(stripped), 160) ** 0.75)
                if titleish[i] and len(stripped) > 20:
                    weight[i] = max(weight[i], min(len(stripped), 140) ** 0.78)
        total = sum(weight) or 1.0
        # Slightly higher floors keep short code/ID columns readable without starving text cols.
        pct = [max(8.5 if w < 10 else 8.0, 100.0 * w / total) for w in weight]
        scale = 100.0 / sum(pct)
        pct = [p * scale for p in pct]
        # Soft-cap hash columns after scaling (~16%); prefer giving excess to title/text columns.
        hash_cap = 16.0
        excess = 0.0
        for i, is_hash in enumerate(hash_col):
            if is_hash and pct[i] > hash_cap:
                excess += pct[i] - hash_cap
                pct[i] = hash_cap
        receivers = [i for i, is_hash in enumerate(hash_col) if not is_hash]
        prefer = [i for i in receivers if titleish[i]] or receivers
        if excess and prefer:
            bump = excess / len(prefer)
            for i in prefer:
                pct[i] += bump
        elif excess:
            s = sum(pct) or 1.0
            pct = [100.0 * p / s for p in pct]
        pct = _fit_longest_words(pct, col_longest, col_mono, hash_col)
        pct = [round(p, 1) for p in pct]
        drift = round(100.0 - sum(pct), 1)
        if drift and prefer:
            pct[prefer[0]] = round(pct[prefer[0]] + drift, 1)
        elif drift and pct:
            pct[0] = round(pct[0] + drift, 1)
        first = _ROW.search(body)
        cells = iter(pct)

        def add_width(c: re.Match) -> str:
            w = next(cells, None)
            if w is None or "width" in c.group(2):
                return c.group(0)
            return f'<t{c.group(1)}{c.group(2)} width="{w}%">{c.group(3)}</t{c.group(1)}>'

        row = first.group(0)
        new_row = _CELL.sub(add_width, row)
        body = body[: first.start()] + new_row + body[first.end():]
        return f"<table{attrs}>{body}</table>"

    return _TABLE.sub(size, html)


_BADGE = re.compile(r'(?is)<span class="sev(?: sev-(\w+))?"(?: style="([^"]*)")?>(.*?)</span>')


def _badges(html: str) -> str:
    """Severity / exposure pills as fixed-size SVG badges: text centred both ways (xhtml2pdf can't pad spans)."""

    def badge(m: re.Match) -> str:
        from html import unescape

        sev, style, inner = m.group(1), m.group(2) or "", m.group(3)
        label = unescape(re.sub(r"<[^>]+>", "", inner)).strip()
        if not label:
            return m.group(0)
        if sev:
            fill, ink, label = "#" + SEV_HEX.get(sev.lower(), "6b7280"), "#ffffff", label.capitalize()
        else:
            bg = re.search(r"background:\s*(#[0-9a-fA-F]{3,6})", style)
            fg = re.search(r"(?<!-)color:\s*(#[0-9a-fA-F]{3,6})", style)
            fill, ink = (bg.group(1) if bg else "#6b7280"), (fg.group(1) if fg else "#ffffff")
        width = max(52, int(len(label) * 4.9) + 12)  # one size for all severities; longer pills grow
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="14" viewBox="0 0 {width} 14">'
            f'<rect width="{width}" height="14" rx="3" fill="{fill}"/>'
            f'<text x="{width / 2}" y="10" font-family="{_register_badge_font()}" font-size="8" fill="{ink}" '
            f'text-anchor="middle">{escape(label)}</text></svg>'
        )
        uri = "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
        # xhtml2pdf drops the collapsible space after an inline image ("Critical· Status");
        # a trailing no-break space keeps the gap before following text.
        return f'<img class="badge" src="{uri}" width="{width}" height="14" alt="{escape(label)}"/>&#160;'

    return _BADGE.sub(badge, html)


def _watermark(pdf: bytes) -> bytes:
    """Stamp a light, centred, diagonal DRAFT on every page (xhtml2pdf cannot rotate text)."""
    from pypdf import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas

    reader = PdfReader(BytesIO(pdf))
    # Clone so pages keep their identity: internal links (Contents, List of figures,
    # finding anchors) and outlines still point at pages that exist in the output.
    writer = PdfWriter(clone_from=reader)
    stamps: dict[tuple[float, float], bytes] = {}
    for page in writer.pages:
        w, h = float(page.mediabox.width), float(page.mediabox.height)
        if (w, h) not in stamps:
            buf = BytesIO()
            c = canvas.Canvas(buf, pagesize=(w, h))
            # Subtle grey-blue DRAFT under content (extractable text; does not obscure body).
            c.setFillColorRGB(0.96, 0.97, 0.98)
            size = min(w, h) * 0.11
            c.setFont(_register_badge_font(), size)
            c.translate(w / 2, h / 2)
            c.rotate(45)
            c.drawCentredString(0, -size * 0.35, "DRAFT")
            c.save()
            stamps[(w, h)] = buf.getvalue()
        # Put the stamp underneath the report content (over=False): pypdf isolates each content
        # stream, so the report's own graphics state (clips, transforms) cannot hide or skew it.
        stamp = PdfReader(BytesIO(stamps[(w, h)])).pages[0]
        page.merge_page(stamp, over=False)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


_SMALL = {"a", "an", "and", "as", "at", "by", "for", "in", "of", "on", "or", "per", "the", "to", "vs", "via", "with"}
# Exact cell / label values that are enum keys rendered as text; shown in Title Case.
_ENUM_TEXT = {
    "proposed", "confirmed", "process control", "new", "triaged", "validated", "fixed", "verified", "reopened",
    "accepted", "risk accepted", "false positive", "not tested", "passed", "failed", "pass", "fail", "draft",
    "submitted", "signed", "rejected", "met", "no exceptions", "partial", "not met", "not assessed",
    "not applicable", "full", "partial mapping", "requested", "open", "closed", "yes", "no", "internet",
    "internal", "production", "staging", "development", "controls", "open findings", "excluded",
    "warn", "warning", "error", "skipped", "info", "not scanned", "in progress", "web app", "repo", "image",
}


def title_case(text: str) -> str:
    """Display Title Case that keeps acronyms, versions, identifiers and code-like tokens unchanged."""
    words = text.split(" ")
    out = []
    for i, w in enumerate(words):
        core = w.strip("()[]:,.;\"'")
        if not core or any(c.isdigit() for c in core) or any(c.isupper() for c in core) or "_" in core \
                or "/" in core or "." in core or "@" in core:
            out.append(w)
        elif i and core.lower() in _SMALL and not (out and out[-1].endswith(":")):
            out.append(w.lower())
        else:
            j = w.index(core[0])
            out.append(w[:j] + w[j].upper() + w[j + 1 :])
    return " ".join(out)


def _display_case(html: str) -> str:
    """Title Case for headings, table headers, status/severity labels and enum-valued cells (display only)."""
    from html import unescape

    def text_only(fn):
        def sub(m: re.Match) -> str:
            parts = re.split(r"(<[^>]+>)", m.group(2))
            return m.group(1) + "".join(p if p.startswith("<") else escape(fn(unescape(p))) for p in parts) + m.group(3)

        return sub

    out = re.sub(r"(?is)(<h[12][^>]*>)(.*?)(</h[12]>)", text_only(title_case), html)
    out = re.sub(r"(?is)(<th[^>]*>)(.*?)(</th>)", text_only(title_case), out)
    out = re.sub(r'(?is)(<span class="(?:st|sev)[^"]*"[^>]*>)(.*?)(</span>)', text_only(title_case), out)

    def enum_cell(m: re.Match) -> str:
        inner = m.group(2)
        plain = re.sub(r"\s+", " ", unescape(inner)).strip()
        if plain.lower().replace("_", " ") in _ENUM_TEXT and "_" in plain:
            return m.group(1) + inner.replace(plain, escape(title_case(plain.replace("_", " ")))) + m.group(3)
        if plain.lower() in _ENUM_TEXT or re.fullmatch(r"(?:not )?tested|[a-z]+ \(this generation\)", plain):
            return m.group(1) + inner.replace(plain, escape(title_case(plain))) + m.group(3)
        return m.group(0)

    out = re.sub(r"(?is)(<(?:td|span class=\"meta\"|div class=\"meta\")[^>]*>|<td[^>]*>\s*<b>)([^<]{1,40})(</(?:td|b|span|div)>)", enum_cell, out)
    # KPI tile captions ("controls", "open", "excluded") follow the number.
    out = re.sub(r"(?is)(</b>)([a-z ]{2,20})(</div>)", lambda m: m.group(1) + title_case(m.group(2)) + m.group(3), out)
    return out


def _title_of(html: str) -> str:
    m = re.search(r"(?is)<title>(.*?)</title>", html)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else "Attestra report"


def _running_header_label(html: str, title: str) -> str:
    """Quiet running label: short engagement name from the cover (not a second title block)."""
    cover = re.search(r'(?is)<section[^>]*id="cover"[^>]*>(.*?)</section>', html)
    label = title
    if cover:
        # Cover order: brand meta, h1 title, then engagement <p> before Client meta.
        paras = re.findall(r"(?is)<p(?![^>]*class=)[^>]*>(.*?)</p>", cover.group(1))
        for raw in paras:
            text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", raw)).strip()
            if text and not text.lower().startswith("client:") and len(text) < 120:
                label = text
                break
    # Keep the running header compact so it does not compete with section titles.
    if len(label) > 72:
        label = label[:69].rstrip() + "…"
    return label


def _strip_cover_body_footer(html: str) -> str:
    """Remove cover-spacer / cover-foot from the xhtml2pdf copy.

    Those body tables pinned a second navy strip (“brand · Security assessment report”)
    that xhtml2pdf left mid-cover under empty spacer space. Cover chrome is only the
    page-1 `.cover-band` (brand left / Confidential right); no running header bar.
    """
    out = re.sub(
        r'(?is)<table\b[^>]*class="[^"]*\bcover-spacer\b[^"]*"[^>]*>.*?</table>\s*',
        "",
        html,
        count=1,
    )
    out = re.sub(
        r'(?is)<table\b[^>]*class="[^"]*\bcover-foot\b[^"]*"[^>]*>.*?</table>\s*',
        "",
        out,
        count=1,
    )
    return out



_FINDING_BLOCK = re.compile(
    r'(?is)(<div class="finding)(" id="finding-\d+">.*?<span class="sev sev-)(\w+)(">)'
)


def _annotate_finding_severity(html: str) -> str:
    """Add finding-{severity} class for left-border accents without changing sealed source data."""

    def add(m: re.Match) -> str:
        sev = m.group(3).lower()
        if sev not in SEV_HEX:
            return m.group(0)
        return f'{m.group(1)} finding-{sev}{m.group(2)}{m.group(3)}{m.group(4)}'

    return _FINDING_BLOCK.sub(add, html)


def _framework_display_names() -> dict[str, str]:
    try:
        from attestra.compliance.engine import load_library

        fws = load_library().frameworks
        return {k: str(v.get("name") or k) for k, v in fws.items()}
    except Exception:
        return {}


def _framework_names(html: str) -> str:
    """Show framework display names instead of raw ids in visible text (display only)."""
    names = _framework_display_names()
    if not names:
        return html
    pat = re.compile(r"(?<![\w/=\-\"'])(" + "|".join(map(re.escape, sorted(names, key=len, reverse=True))) + r")(?![\w\-\"'])")
    parts = re.split(r"(<[^>]+>)", html)
    in_skip = False
    for i, part in enumerate(parts):
        if part.startswith("<"):
            low = part[:8].lower()
            if low.startswith(("<style", "<script", "<title")):
                in_skip = True
            elif low.startswith(("</style", "</script", "</title")):
                in_skip = False
            continue
        if not in_skip and part:
            parts[i] = pat.sub(lambda m: names[m.group(1)], part)
    return "".join(parts)


_TS = re.compile(r"\b(\d{4}-\d{2}-\d{2})[ T](\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?(?:\s*UTC)?")


def _display_tz():
    """Same display zone as the web UI ([[attestra/web/ui.py#_display_tz]])."""
    name = os.environ.get("ATTESTRA_DISPLAY_TZ", "Asia/Kolkata")
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - no tz database on this host
        if name == "Asia/Kolkata":
            return timezone(timedelta(hours=5, minutes=30), "IST")
        return UTC


def _human_times(html: str) -> str:
    """Render ISO timestamps as '21 Oct 2026, 11:06 IST' in ATTESTRA_DISPLAY_TZ."""
    display = _display_tz()

    def fix(m: re.Match) -> str:
        try:
            dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}:{m.group(3)}")
            tz = m.group(4)
            if tz in (None, "Z") or tz.replace(":", "") in ("+0000", "-0000"):
                dt = dt.replace(tzinfo=UTC)
            else:
                dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}:{m.group(3)}{tz}")
            local = dt.astimezone(display)
            label = local.strftime("%Z") or "UTC"
            return f"{local.strftime('%d %b %Y, %H:%M').lstrip('0')} {label}"
        except Exception:
            return m.group(0)

    head, sep, body = html.partition("<body")
    return head + sep + _TS.sub(fix, body) if sep else html


def _svg_to_img(m: re.Match) -> str:
    import base64

    svg = m.group(0)
    if "xmlns=" not in svg[:200]:
        svg = svg.replace("<svg", '<svg xmlns="http://www.w3.org/2000/svg"', 1)
    w = re.search(r'(?i)<svg[^>]*\swidth="([\d.]+)', svg)
    h = re.search(r'(?i)<svg[^>]*\sheight="([\d.]+)', svg)
    vb = re.search(r'(?i)viewBox="[\d.\s-]+?\s([\d.]+)\s+([\d.]+)"', svg)
    width = float(w.group(1)) if w else float(vb.group(1)) if vb else 480
    height = float(h.group(1)) if h else float(vb.group(2)) if vb else 160
    if not w:
        svg = svg.replace("<svg", f'<svg width="{width}" height="{height}"', 1)
    # Cap width so trend/severity charts stay readable without dominating the page.
    scale = min(1.0, 520 / width)
    data = base64.b64encode(svg.encode("utf-8")).decode()
    return f'<img src="data:image/svg+xml;base64,{data}" width="{int(width * scale)}" height="{int(height * scale)}">'


_SEV_KPI = re.compile(
    r'(?is)sev-(\w+)[^>]*>.*?</(?:span|p|img)>\s*</p>\s*<p class="kpi-num">\s*(\d+)\s*</p>'
)
_KPIS_TABLE = re.compile(r'(?is)<table class="kpis"[^>]*>.*?</table>')


def _severity_bar_svg(counts: dict[str, int]) -> str:
    """Horizontal bars from KPI severity counts already present in the HTML (display only)."""
    order = [s for s in ("critical", "high", "medium", "low", "info") if s in counts]
    if not order:
        return ""
    max_v = max(max(counts.values()), 1)
    row_h, label_w, bar_max, pad = 16, 64, 280, 6
    width = label_w + bar_max + 48
    height = pad + len(order) * row_h + pad
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'role="img" aria-label="Open findings by severity">'
    ]
    for i, sev in enumerate(order):
        y = pad + i * row_h
        n = counts.get(sev, 0)
        bw = int((n / max_v) * bar_max) if n else 0
        fill = SEV.get(sev, "#6b7280")
        parts.append(
            f'<text x="0" y="{y + 11}" font-family="{_register_badge_font()}" font-size="9" '
            f'fill="{QUIET}">{escape(sev.capitalize())}</text>'
        )
        if bw:
            parts.append(
                f'<rect x="{label_w}" y="{y + 2}" width="{bw}" height="10" rx="2" fill="{fill}"/>'
            )
        parts.append(
            f'<text x="{label_w + bw + 6}" y="{y + 11}" font-family="{_register_badge_font()}" '
            f'font-size="9" fill="{NAVY}">{n}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _post_kpi_window(after: str, limit: int = 2500) -> tuple[str, int]:
    """Return (window, end_offset) after KPIs until the next real section heading.

    A lone "Trend …" h2 between KPIs and the chart is treated as part of the posture unit
    so caption+chart are not orphaned onto the next page/section.
    """
    scan = after[:limit]
    stop = re.search(r"(?is)<h2\b", scan)
    if not stop:
        return scan, len(scan)
    head = scan[stop.start() : stop.start() + 96]
    if re.search(r"(?is)<h2[^>]*>\s*Trend\b", head):
        stop2 = re.search(r"(?is)<h2\b", scan[stop.end() :])
        end = stop.end() + stop2.start() if stop2 else len(scan)
        return scan[:end], end
    return scan[: stop.start()], stop.start()


def _chart_block_html(counts: dict[str, int]) -> str:
    svg = _severity_bar_svg(counts)
    if not svg:
        return ""
    uri = "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
    # One-cell table: xhtml2pdf never splits a table row, so caption and chart share a page.
    return (
        f'<div class="chart-block"><table class="chart-keep" cellpadding="0" cellspacing="0"><tr><td>'
        f'<p class="fig-caption chart-caption">Open findings by severity</p>'
        f'<img src="{uri}" width="392" height="{6 + 16 * len(counts) + 6}" '
        f'alt="Open findings by severity"/></td></tr></table></div>'
    )


def _kpi_severity_counts(kpi_html: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for sev, num in _SEV_KPI.findall(kpi_html):
        key = sev.lower()
        if key in SEV_HEX:
            counts[key] = int(num)
    if not counts:
        for sev, num in re.findall(
            r'(?is)sev-(\w+)[^>]*>.*?kpi-num">\s*(\d+)\s*<', kpi_html
        ):
            if sev.lower() in SEV_HEX:
                counts[sev.lower()] = int(num)
    return counts


def _inject_severity_bars(html: str) -> str:
    """Keep Summary KPIs + severity caption/chart in one ``.summary-posture`` unit.

    Prefers an existing trend chart; otherwise injects horizontal bars from KPI counts.
    When sealed HTML already wraps the strip, chart markup stays inside that wrapper;
    otherwise a cohesive ``.summary-posture`` block is built around KPIs + chart.
    """
    chunks: list[str] = []
    pos = 0
    for m in _KPIS_TABLE.finditer(html):
        before = html[max(0, m.start() - 140) : m.start()]
        in_posture = bool(re.search(r'(?is)<div\s+class="summary-posture"[^>]*>\s*$', before))
        after = html[m.end() :]
        window, win_end = _post_kpi_window(after)
        has_chart = bool(
            re.search(
                r'(?is)class="chart-block"|<svg\b|data:image/svg\+xml|'
                r"Findings by severity|Open findings by severity",
                window,
            )
        )
        needs_caption = has_chart and (
            "Open findings by severity" not in window and "Findings by severity" not in window
        )
        caption = (
            '<p class="fig-caption chart-caption">Open findings by severity '
            "(this engagement vs prior when available).</p>"
        )

        if in_posture:
            chunks.append(html[pos : m.end()])
            if has_chart:
                if needs_caption:
                    chunks.append(caption)
                pos = m.end()
            else:
                chart = _chart_block_html(_kpi_severity_counts(m.group(0)))
                if chart:
                    chunks.append(chart)
                pos = m.end()
            continue

        # Sealed HTML without .summary-posture: wrap KPIs + chart as one unit.
        chunks.append(html[pos : m.start()])
        chunks.append('<div class="summary-posture">')
        chunks.append(m.group(0))
        if has_chart:
            if needs_caption:
                chunks.append(caption)
            # Keep existing chart (and optional Trend heading) inside the wrapper.
            chunks.append(after[:win_end])
            chunks.append("</div>")
            pos = m.end() + win_end
        else:
            chart = _chart_block_html(_kpi_severity_counts(m.group(0)))
            if chart:
                chunks.append(chart)
            chunks.append("</div>")
            pos = m.end()
    chunks.append(html[pos:])
    return "".join(chunks)


_DATA_TABLE = re.compile(
    r'(?is)<table(?![^>]*(?:class="(?:kpis|chart-keep|finding-meta|finding-facts|finding-refs|cover-band|cover-meta|cover-foot|cover-spacer|pdf-footer-table|overview-sev-summary)"))([^>]*)>(.*?)</table>'
)


def _zebra_tables(html: str) -> str:
    """Alternate row shading for data tables (xhtml2pdf has no reliable nth-child)."""

    def zebra(m: re.Match) -> str:
        attrs, body = m.group(1), m.group(2)
        rows = list(_ROW.finditer(body))
        if len(rows) < 2:
            return m.group(0)
        parts: list[str] = []
        cursor = 0
        data_i = 0
        for i, row in enumerate(rows):
            parts.append(body[cursor : row.start()])
            row_html = row.group(0)
            is_header = i == 0 and "<th" in row.group(1).lower()
            if is_header:
                parts.append(row_html)
            else:
                if data_i % 2 == 1 and "row-alt" not in row_html and "bgcolor" not in row_html.lower():
                    # Subtle SURFACE tint; class kept for CSS engines that honour it.
                    if re.match(r"(?is)<tr\s*>", row_html):
                        row_html = re.sub(
                            r"(?is)<tr\s*>",
                            f'<tr class="row-alt" bgcolor="{SURFACE}">',
                            row_html,
                            count=1,
                        )
                    else:
                        row_html = re.sub(
                            r"(?is)<tr\b",
                            f'<tr class="row-alt" bgcolor="{SURFACE}"',
                            row_html,
                            count=1,
                        )
                parts.append(row_html)
                data_i += 1
            cursor = row.end()
        parts.append(body[cursor:])
        has_header = "<th" in rows[0].group(1).lower()
        if has_header and "repeat=" not in attrs.lower():
            # Repeat the header row on continuation pages; reportlab will not split a table
            # with only its header left on a page, so the header is never orphaned.
            attrs = f'{attrs} repeat="1"'
        return f"<table{attrs}>{''.join(parts)}</table>"

    return _DATA_TABLE.sub(zebra, html)


def _plain(html_frag: str) -> str:
    from html import unescape

    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", "", html_frag or ""))).strip()


_H2_WITH_ID = re.compile(r'(?is)<h2\b[^>]*\bid="([^"]+)"[^>]*>(.*?)</h2>')


def _weasyprint_toc(html: str) -> str:
    """Contents list for the WeasyPrint copy, built from the report's ``<h2 id>`` headings.

    WeasyPrint has no ``pdf:toc``; page numbers come from CSS ``target-counter`` (see
    ``prepare_html``). Headings already carry their section numbers, so the list is unnumbered.
    """
    items = []
    for m in _H2_WITH_ID.finditer(html):
        hid, text = m.group(1), _plain(m.group(2))
        if text and hid != "toc":
            items.append(f'<li><a href="#{escape(hid, quote=True)}">{escape(text)}</a></li>')
    head = '<h2 class="toc-title">Contents</h2>'
    return head + ('<ul class="pdf-toc">' + "".join(items) + "</ul>" if items else "")


def _inject_overview_sev_summary(html: str) -> str:
    """Add compact severity counts + densify overview table on the PDF copy (large lists)."""
    if "overview-sev-summary" in html:
        # Still ensure overview table class for denser CSS.
        return re.sub(
            r'(?is)(<h2[^>]*id="findings-overview"[^>]*>.*?</h2>\s*)<table(?![^>]*overview-table)',
            r'\1<table class="overview-table"',
            html,
            count=1,
        )

    def inject(m: re.Match) -> str:
        head, table = m.group(1), m.group(2)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for sev in re.findall(r'(?is)class="sev sev-(\w+)"', table):
            key = sev.lower()
            if key in counts:
                counts[key] += 1
        n = sum(counts.values())
        if n == 0:
            # Fallback: count data rows
            n = max(0, len(re.findall(r"(?is)<tr\b", table)) - 1)
        order = [s for s in ("critical", "high", "medium", "low", "info") if counts.get(s, 0) or True]
        # Always show all five severities for a stable strip.
        order = ["critical", "high", "medium", "low", "info"]
        ths = "".join(
            f'<th><span class="sev sev-{s}">{escape(s.capitalize())}</span></th>' for s in order
        )
        tds = "".join(f"<td>{counts[s]}</td>" for s in order)
        strip = (
            f'<table class="overview-sev-summary"><tr>{ths}</tr><tr>{tds}</tr></table>'
        )
        note = (
            f'<p class="meta">{n} findings listed below; details in Detailed findings.</p>'
            if n >= 25
            else ""
        )
        tbl = table
        if "overview-table" not in tbl[:80]:
            tbl = re.sub(r"(?is)^<table\b", '<table class="overview-table"', tbl, count=1)
        return f"{head}{strip}{note}{tbl}"

    return re.sub(
        r'(?is)(<h2[^>]*id="findings-overview"[^>]*>.*?</h2>\s*)(<table\b.*?</table>)',
        inject,
        html,
        count=1,
    )


def _upgrade_cover(html: str) -> str:
    """Rewrite legacy cover markup to the standard band/meta/foot layout (PDF copy only)."""
    if 'class="cover-band"' in html or "class='cover-band'" in html:
        return html

    def rebuild(m: re.Match) -> str:
        open_tag, inner, close = m.group(1), m.group(2), m.group(3)
        try:
            logo_m = re.search(r"(?is)(<img\b[^>]*>)", inner)
            logo = ""
            if logo_m:
                tag = logo_m.group(1)
                if "cover-logo" not in tag:
                    tag = re.sub(r"(?i)<img\b", '<img class="cover-logo"', tag, count=1)
                logo = tag + " "
            brand_m = re.search(r'(?is)<span[^>]*class="[^"]*\bbrand\b[^"]*"[^>]*>(.*?)</span>', inner)
            brand = _plain(brand_m.group(1)) if brand_m else "ATTESTRA"
            tenant = ""
            if brand_m:
                tenant_m = re.search(r"(?is)\s*[·•|]\s*([^<]+)", inner[brand_m.end() :])
                if tenant_m:
                    tenant = _plain(tenant_m.group(1))
            if not tenant:
                meta_div = re.search(r'(?is)<div[^>]*class="[^"]*\bmeta\b[^"]*"[^>]*>(.*?)</div>', inner)
                if meta_div:
                    parts = re.split(r"\s*[·•|]\s*", _plain(meta_div.group(1)), maxsplit=1)
                    if len(parts) == 2:
                        tenant = parts[1].strip()
            h1_m = re.search(r"(?is)<h1[^>]*>(.*?)</h1>", inner)
            doc_title = _plain(h1_m.group(1)) if h1_m else "Security assessment report"
            eng_name = ""
            for raw in re.findall(r"(?is)<p(?![^>]*class=)[^>]*>(.*?)</p>", inner):
                text = _plain(raw)
                if text and not text.lower().startswith("client:"):
                    eng_name = text
                    break
            metas = [
                _plain(x)
                for x in re.findall(r'(?is)<p[^>]*class="[^"]*\bmeta\b[^"]*"[^>]*>(.*?)</p>', inner)
            ]
            client = expert = assessment = eng_no = window = version = date = "—"
            for line in metas:
                low = line.lower()
                if low.startswith("client:") or low.startswith("client name:"):
                    raw_client = line.split(":", 1)[1].strip() or client
                    # Legacy mashed "Client name · Expert <email>" → two fields.
                    if "·" in raw_client or "•" in raw_client:
                        left, right = re.split(r"\s*[·•]\s*", raw_client, maxsplit=1)
                        client = left.strip() or client
                        expert = right.strip() or expert
                    else:
                        client = raw_client
                if low.startswith("vapt expert:"):
                    expert = line.split(":", 1)[1].strip() or expert
                if "assessment type:" in low:
                    if "·" in line or "•" in line:
                        for bit in re.split(r"\s*[·•]\s*", line):
                            b = bit.strip()
                            bl = b.lower()
                            if bl.startswith("assessment type:"):
                                assessment = b.split(":", 1)[1].strip() or assessment
                            elif bl.startswith("date:"):
                                date = b.split(":", 1)[1].strip() or date
                            elif bl.startswith("document version"):
                                version = b.split("version", 1)[-1].strip() or version
                    else:
                        assessment = line.split(":", 1)[1].strip() if ":" in line else assessment
                elif re.search(r"(?i)\bdate:\s*", line):
                    dm = re.search(r"(?i)\bdate:\s*([^·•]+)", line)
                    if dm:
                        date = dm.group(1).strip() or date
                if re.search(r"(?i)document version\s*", line) and version == "—":
                    vm = re.search(r"(?i)document version\s*([^\s·•]+)", line)
                    if vm:
                        version = vm.group(1).strip() or version
                if "engagement #" in low:
                    for b in re.split(r"\s*[·•]\s*", line):
                        bl = b.strip().lower()
                        if bl.startswith("engagement"):
                            eng_no = b.split("#", 1)[-1].strip() if "#" in b else eng_no
                        elif bl.startswith("window:"):
                            window = b.split(":", 1)[1].strip() or window
            return (
                f"{open_tag}"
                f'<table class="cover-band" width="100%" cellpadding="0" cellspacing="0"><tr>'
                f'<td class="cover-band-cell">{logo}'
                f'<span class="cover-band-brand">{escape(brand or "ATTESTRA")}</span></td>'
                f'<td class="cover-band-cell cover-band-end">Confidential</td>'
                f"</tr></table>"
                f'<div class="meta cover-brand"><span class="brand">{escape(brand or "ATTESTRA")}</span>'
                f'{(" · " + escape(tenant)) if tenant else ""}</div>'
                f"<h1>{escape(doc_title)}</h1>"
                f"<p>{escape(eng_name)}</p>"
                f'<table class="cover-meta">'
                f"<tr><th>Client name</th><td>{escape(client)}</td>"
                f"<th>Assessment type</th><td>{escape(assessment)}</td></tr>"
                f"<tr><th>VAPT Expert</th><td>{escape(expert)}</td>"
                f"<th>Engagement #</th><td>{escape(eng_no)}</td></tr>"
                f"<tr><th>Window</th><td>{escape(window)}</td>"
                f"<th>Version</th><td>{escape(version)}</td></tr>"
                f"<tr><th>Date</th><td colspan=\"3\">{escape(date)}</td></tr>"
                f"</table>"
                f"{_COVER_SPACER_HTML}"
                f'<table class="cover-foot" width="100%" cellpadding="0" cellspacing="0">'
                f'<tr><td class="cover-foot-cell">{escape(brand or "ATTESTRA")} · Security assessment report</td></tr></table>'
                f"{close}"
            )
        except Exception:
            return m.group(0)

    return re.sub(
        r'(?is)(<section\b[^>]*\bid="cover"[^>]*>)(.*?)(</section>)',
        rebuild,
        html,
        count=1,
    )


_COVER_SPACER_HTML = (
    '<table class="cover-spacer" width="100%" cellpadding="0" cellspacing="0" aria-hidden="true">'
    '<tr><td class="cover-spacer-cell">'
    '<img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" '
    'width="1" height="420" alt=""/></td></tr></table>'
)


def _ensure_cover_spacer(html: str) -> str:
    """Ensure a PDF-sized cover spacer before the foot strip (PDF copy only)."""
    if 'class="cover-foot"' not in html and "class='cover-foot'" not in html:
        return html
    # Normalize any existing spacer (screen template may use a short img) to the PDF height.
    if 'class="cover-spacer"' in html or "class='cover-spacer'" in html:
        return re.sub(
            r'(?is)<table\b[^>]*class="[^"]*\bcover-spacer\b[^"]*"[^>]*>.*?</table>',
            _COVER_SPACER_HTML,
            html,
            count=1,
        )
    return re.sub(
        r'(?is)(<table\b[^>]*class="[^"]*\bcover-foot\b[^"]*"[^>]*>)',
        _COVER_SPACER_HTML + r"\1",
        html,
        count=1,
    )


def _split_mashed_cover_client(html: str) -> str:
    """Split legacy cover-meta Client cell ``Name · Expert <email>`` into two rows.

    No-op when the cover already has a VAPT Expert row (new template).
    """
    if re.search(r"(?is)<th[^>]*>\s*VAPT Expert\s*</th>", html):
        return html

    def repl(m: re.Match) -> str:
        td_html = m.group(1)
        rest = m.group(2) or ""
        plain = re.sub(r"(?is)<[^>]+>", " ", td_html)
        plain = (
            re.sub(r"\s+", " ", plain)
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&#183;", "·")
            .strip()
        )
        if not re.search(r"[·•]", plain):
            return f"<th>Client name</th><td>{td_html}</td>{rest}"
        left, right = re.split(r"\s*[·•]\s*", plain, maxsplit=1)
        return (
            f"<th>Client name</th><td>{escape(left.strip())}</td>{rest}"
            f"<tr><th>VAPT Expert</th><td>{escape(right.strip())}</td>"
            f"<th></th><td></td></tr>"
        )

    return re.sub(
        r"(?is)<th[^>]*>\s*Client\s*</th>\s*<td[^>]*>(.*?)</td>"
        r"(\s*<th[^>]*>.*?</th>\s*<td[^>]*>.*?</td>)?",
        repl,
        html,
        count=1,
    )


def prepare_html(html: str, *, kind: str, draft: bool, for_engine: str = "xhtml2pdf") -> str:
    """Return a print-ready copy of the sealed report HTML (the input is not modified)."""
    out = _human_times(_framework_names(html))
    # Drop the screen-only watermark and hint; the PDF adds its own.
    out = re.sub(r'(?is)<div class="draft-mark"[^>]*>.*?</div>', "", out)
    out = re.sub(r"(?is)<br>\s*Page numbers appear when printed[^<]*", "", out)
    # Legacy sealed covers get standard chrome on this copy only (disk HTML stays frozen).
    out = _upgrade_cover(out)
    out = _split_mashed_cover_client(out)
    # Spacer+foot only for engines that keep a body cover-foot; xhtml2pdf strips them.
    if for_engine != "xhtml2pdf":
        out = _ensure_cover_spacer(out)
    out = _inject_overview_sev_summary(out)
    head, sep, body = out.partition("<body")
    out = head + sep + _display_case(body) if sep else out
    if for_engine == "xhtml2pdf":
        out = _strip_cover_body_footer(out)
        out = re.sub(r"(?is)<style.*?</style>", f"<style>{_font_css()}{PDF_CSS}</style>", out, count=1)
        # xhtml2pdf cannot draw inline SVG, but it renders SVG <img> data URIs via svglib.
        out = re.sub(r"(?is)<svg.*?</svg>", _svg_to_img, out)
        out = _prewrap_to_br(out)
        out = _wrap_pre(out)
        out = _breakable(out)
        out = _kpis_to_table(out)
        # After KPI conversion, while sev spans remain (before _badges).
        out = _inject_severity_bars(out)
    letter = kind in LETTER_KINDS
    extras = []
    if not letter:
        # Replace the HTML link list with a plain Contents heading in normal flow (extractable).
        out = re.sub(r'(?is)<nav class="toc"[^>]*>.*?</nav>', "", out)
        long_enough = len(re.findall(r"(?i)<h2", out)) >= 3
        if for_engine == "xhtml2pdf":
            # One break after the cover, then Contents. Do NOT force a second break after
            # <pdf:toc /> — that left an orphan nearly-blank page when the TOC only spilled
            # one or two lines (e.g. "B. Scan runs") onto the next sheet.
            extras.append(
                '<pdf:nextpage /><h2 class="toc-title">Contents</h2><div><pdf:toc /></div>'
                if long_enough
                else "<pdf:nextpage />"  # short reports: cover, then straight to the content
            )
        elif for_engine in ("weasyprint", "minimal") and long_enough:
            # Keep the word "Contents" visible without pdf:toc (DOCX builds its own TOC).
            # Real Contents list with page numbers (target-counter in the WeasyPrint CSS below).
            extras.append(_weasyprint_toc(out) if for_engine == "weasyprint" else '<h2 class="toc-title">Contents</h2>')
        if 'id="risk-legend"' not in out:
            extras.append(_legend_html())
    if extras:
        block = "".join(extras)
        m = re.search(r"(?is)</section>", out)  # end of the cover section
        if m and 'id="cover"' in out[: m.end()]:
            out = out[: m.end()] + block + out[m.end():]
        else:
            out = re.sub(r"(?is)(<body[^>]*>)", r"\1" + block.replace("\\", r"\\"), out, count=1)
    if 'id="disclaimer"' not in out:
        disc = f'<h2 id="pdf-disclaimer">Disclaimer</h2><p>{escape(DISCLAIMER)}</p>'
        out = re.sub(r"(?is)<footer>", disc + "<footer>", out, count=1) if "<footer>" in out else out.replace(
            "</body>", disc + "</body>"
        )
    if for_engine == "xhtml2pdf":
        # Page footer only — no running “Security assessment report” header on any page.
        # Cover navy bar is body `.cover-band` on page 1 (ATTESTRA | Confidential).
        # Tag finding cards with severity accent classes when the sealed HTML only has .finding.
        out = _annotate_finding_severity(out)
        # Legend / disclaimer tables get badges, zebra, and column sizing.
        out = _badges(out)
        out = _zebra_tables(out)
        out = _size_columns(out)
        # Footer chrome last so zebra/size_columns never touch the split footer table.
        # Left: Confidential, Page X of Y.
        chrome = (
            '<div id="pdf-footer">'
            '<table class="pdf-footer-table" width="100%" cellpadding="0" cellspacing="0">'
            "<tr>"
            '<td class="pdf-footer-left" align="left" width="100%">'
            "Confidential &#183; Page <pdf:pagenumber> of <pdf:pagecount></td>"
            "</tr></table></div>"
        )
        out = re.sub(r"(?is)(<body[^>]*>)", r"\1" + chrome, out, count=1)
    elif for_engine == "weasyprint":
        extra_css = (
            f"@page {{ size: A4; margin: 18mm 14mm 20mm; "
            f"@top-center {{ content: string(report-title); font-size: 8px; color: {QUIET}; }} "
            f"@bottom-center {{ content: 'Page ' counter(page) ' of ' counter(pages); font-size: 9px; color: {QUIET}; }} }}"
            f".cover {{ page-break-after: always; border-bottom: none; }}"
            f"h1, h2, h3 {{ color: {NAVY}; }}"
            f".brand {{ color: {ACCENT}; }}"
            # Auto table layout sizes columns to their longest unbreakable word, so one long
            # token (TLS cipher name, URL) pushed tables past the right page edge and clipped
            # text. ``anywhere`` lets cells wrap such tokens; normal words still break at spaces.
            "td, th { overflow-wrap: anywhere; }"
            "table { max-width: 100%; }"
            ".pdf-toc { list-style: none; padding: 0; margin: 0 0 12px; page-break-after: always; }"
            ".pdf-toc li { margin: 4px 0; }"
            ".pdf-toc a { color: inherit; text-decoration: none; }"
            ".pdf-toc a::after { content: leader('.') target-counter(attr(href), page); }"
        )
        if draft:
            extra_css += (
                ".pdf-draft { position: fixed; top: 40%; left: 12%; font-size: 96px; font-weight: 800;"
                " color: rgba(15,39,68,.08); transform: rotate(-30deg); }"
            )
            out = re.sub(r"(?is)(<body[^>]*>)", r'\1<div class="pdf-draft">DRAFT</div>', out, count=1)
        out = out.replace("</head>", f"<style>{extra_css}</style></head>", 1)
    elif for_engine == "minimal" and draft:
        # Plain-text fallback PDF: keep DRAFT as extractable body text (no CSS transform).
        out = re.sub(r"(?is)(<body[^>]*>)", r"\1<p>DRAFT</p>", out, count=1)
    return out


def _weasyprint(html: str, base_url: str) -> bytes | None:
    try:
        from weasyprint import HTML
    except Exception:  # not installed, or GTK/Pango missing (typical on Windows)
        return None
    try:
        return HTML(string=html, base_url=base_url).write_pdf()
    except Exception:
        return None


def _relax_pdf_keep_together(html: str) -> str:
    """Neutralize keep-together hints so xhtml2pdf can split oversized blocks across pages.

    reportlab raises LayoutError when a KeepInFrame (from ``-pdf-keep-with-next``,
    ``page-break-inside: avoid``, or a bordered finding/pre box) is taller than the
    ~740pt body frame.
    """
    out = re.sub(r"-pdf-keep-with-next:\s*true", "-pdf-keep-with-next: false", html, flags=re.I)
    out = re.sub(r"page-break-inside:\s*avoid", "page-break-inside: auto", out, flags=re.I)
    out = re.sub(r"page-break-after:\s*avoid", "page-break-after: auto", out, flags=re.I)
    out = re.sub(r"\.finding\s*\{[^}]*\}", ".finding { margin: 6pt 0; }", out, count=1)
    out = re.sub(r"\.finding-head\s*\{[^}]*\}", ".finding-head { margin: 0 0 2pt 0; }", out, count=1)
    out = re.sub(
        r"\.summary-posture\s*\{[^}]*\}",
        ".summary-posture { margin: 2pt 0 6pt 0; }",
        out,
        count=1,
    )
    out = re.sub(
        r"pre\.http-pair\s*\{[^}]*\}",
        "pre.http-pair { background-color: #f4f6f9; padding: 6pt 8pt; }",
        out,
        count=1,
    )
    out = re.sub(
        r"\.site-grades-intro\s*\{[^}]*\}",
        ".site-grades-intro { margin: 0 0 6pt 0; }",
        out,
        count=1,
    )
    return out


def _xhtml2pdf(html: str) -> bytes | None:
    try:
        from xhtml2pdf import pisa
    except Exception:
        return None

    def _try(payload: str) -> bytes | None:
        buf = BytesIO()
        kw = {}
        try:
            from xhtml2pdf.config.resources import ResourceAccessPolicy

            kw["resource_policy"] = ResourceAccessPolicy(
                base_dir=Path.cwd(), extra_roots=(FONT_DIR,)
            )
        except Exception:
            pass  # older xhtml2pdf without resource policies
        result = pisa.CreatePDF(payload, dest=buf, encoding="utf-8", **kw)
        if result.err:
            return None
        return buf.getvalue() or None

    try:
        data = _try(html)
        if data:
            return data
    except Exception:
        data = None
    # Retry with plain flowing blocks so long findings/tables split across pages.
    try:
        return _try(_relax_pdf_keep_together(html))
    except Exception:
        # Caller falls back to the minimal text PDF — never 500 the export route.
        return None


def pdf_engine_status() -> dict:
    """Probe which PDF engine can be imported/loaded (no secrets).

    Intended for ``/api/health`` and admin UI. Expected shape::

        {"available": bool, "engine": "weasyprint"|"xhtml2pdf"|"none", "message": str}

    Preference matches ``render_pdf``: weasyprint first, then xhtml2pdf.
    """
    try:
        from weasyprint import HTML  # noqa: F401

        return {
            "available": True,
            "engine": "weasyprint",
            "message": "PDF engine available: weasyprint.",
        }
    except Exception:
        pass
    try:
        from xhtml2pdf import pisa  # noqa: F401

        return {
            "available": True,
            "engine": "xhtml2pdf",
            "message": "PDF engine available: xhtml2pdf.",
        }
    except Exception:
        pass
    return {
        "available": False,
        "engine": "none",
        "message": "PDF engine missing: install xhtml2pdf (core) or weasyprint (docs extra).",
    }


def render_pdf(html: str, *, kind: str, draft: bool, base_url: str = "") -> tuple[bytes | None, str]:
    """Render the report HTML to PDF bytes. Returns (data, engine) or (None, "")."""
    data = _weasyprint(prepare_html(html, kind=kind, draft=draft, for_engine="weasyprint"), base_url)
    if data:
        return data, "weasyprint"
    data = _xhtml2pdf(prepare_html(html, kind=kind, draft=draft, for_engine="xhtml2pdf"))
    if data:
        if draft:
            try:
                data = _watermark(data)
            except Exception:  # never lose the export over the watermark
                pass
        return data, "xhtml2pdf"
    return None, ""
