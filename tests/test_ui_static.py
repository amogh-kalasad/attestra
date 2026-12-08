from fastapi.testclient import TestClient

from attestra.api import app


def test_ui_stylesheet_and_fonts_are_served_same_origin():
    c = TestClient(app)
    r = c.get("/static/attestra.css")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/css")
    # Navy light theme: Inter (UI), Manrope (login headings/branding), JetBrains Mono (code); IBM Plex Sans kept as a fallback face.
    for font in ("IBMPlexSans-VF.woff2", "JetBrainsMono-VF.woff2", "Inter.woff2", "Manrope-VF.woff2"):
        assert f"/static/fonts/{font}" in r.text
        f = c.get(f"/static/fonts/{font}")
        assert f.status_code == 200 and f.headers["content-type"] == "font/woff2"
    j = c.get("/static/attestra.js")
    assert j.status_code == 200
    assert j.headers["content-type"].startswith("application/javascript")
    assert "MutationObserver" in j.text


def test_static_route_only_serves_allow_listed_files():
    c = TestClient(app)
    assert c.get("/static/../ui.py").status_code == 404
    assert c.get("/static/fonts/nope.woff2").status_code == 404


def test_welcome_hero_jpg_is_served_for_email():
    # @lat: [[tests#test_ui_static.py#Welcome hero JPG is served for email]]
    c = TestClient(app)
    r = c.get("/static/email/welcome-hero.jpg")
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/jpeg"
    assert len(r.content) > 10_000
    assert c.get("/static/email/nope.jpg").status_code == 404


def test_csrf_js_is_served_for_browser_helpers():
    # @lat: [[tests#test_ui_static.py#CSRF helper JS is served]]
    c = TestClient(app)
    r = c.get("/static/csrf.js")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/javascript")
    assert b"X-CSRF-Token" in r.content


def test_carbon_mono_page_layers_are_merged_into_the_shared_assets():
    # Phase 7: the per-worker carbon-pages-{a..e} layers were folded into attestra.css / attestra.js.
    c = TestClient(app)
    css = c.get("/static/attestra.css").text
    js = c.get("/static/attestra.js").text
    for x in "ABCDE":
        assert f"Page layer W-{x}" in css
        assert f"Page scripts W-{x}" in js
    for x in "abcde":
        assert c.get(f"/static/carbon-pages-{x}.css").status_code == 404
        assert c.get(f"/static/carbon-pages-{x}.js").status_code == 404


def test_light_theme_tokens_and_merged_page_layers_are_served():
    # Light theme: foundation tokens and the three page-group layers (L-A/L-B/L-C) live in attestra.css (v23);
    # the temporary light-pages-{a,b,c}.css files were merged by the Lead and are no longer served.
    c = TestClient(app)
    css = c.get("/static/attestra.css").text
    assert "color-scheme: light" in css or "color-scheme:light" in css
    assert "--field-line" in css
    assert "color-scheme:dark" not in css.replace(" ", "")
    for x in "ABC":
        assert f"---- L-{x} ----" in css
    assert ".lg-card" in css  # light login card
    for x in "abcd":
        assert c.get(f"/static/light-pages-{x}.css").status_code == 404
