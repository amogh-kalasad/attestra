from fastapi.testclient import TestClient

from attestra.api import app


def test_ui_stylesheet_and_fonts_are_served_same_origin():
    # @lat: [[tests#test_ui_static.py#Stylesheet and fonts are served same origin]]
    c = TestClient(app)
    r = c.get("/static/attestra.css")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/css")
    # Brand typography: Inter (UI + numeric/tnum), Space Grotesk (display/brand), Work Sans 600 (secondary), JetBrains Mono (code); IBM Plex Sans fallback.
    for font in (
        "IBMPlexSans-VF.woff2",
        "JetBrainsMono-VF.woff2",
        "Inter.woff2",
        "SpaceGrotesk-VF.woff2",
        "WorkSans-600.woff2",
    ):
        assert f"/static/fonts/{font}" in r.text
        f = c.get(f"/static/fonts/{font}")
        assert f.status_code == 200 and f.headers["content-type"] == "font/woff2"
    assert "--font-primary" in r.text and "--font-display" in r.text and "--font-secondary" in r.text
    assert "--font-numeric" in r.text and "tabular-nums" in r.text
    assert "Space Grotesk" in r.text and "Work Sans" in r.text
    assert "Manrope" not in r.text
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
    for marker in (
        "W-A page styles",
        "W-B page styles",
        "W-C page styles",
        "W-D page styles",
        "Shared W-E utilities",
    ):
        assert marker in css
    # JS keeps worker-owned helpers inline after the merge (password check, discovery, submit loading).
    assert "W-A _password_check" in js or "_password_check" in js
    assert "W-C _discovery_candidates" in js or "discovery" in js.lower()
    assert "W-D pages" in js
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


def test_attested_navy_brand_assets_are_served():
    # @lat: [[tests#test_ui_static.py#Attested Navy brand assets are served]]
    c = TestClient(app)
    for name, ctype in (
        ("brand/attestra-mark.svg", "image/svg+xml"),
        ("brand/favicon-32.png", "image/png"),
        ("brand/apple-touch-icon.png", "image/png"),
        ("brand/attestra-mark-48.png", "image/png"),
        ("brand/login-brand-shield.png", "image/png"),
        ("brand/login-brand-scene.svg", "image/svg+xml"),
        ("brand/login-brand-scene.png", "image/png"),
        ("brand/login-brand-panel.png", "image/png"),
    ):
        r = c.get(f"/static/{name}")
        assert r.status_code == 200, name
        assert r.headers["content-type"].startswith(ctype), name
        assert len(r.content) > 40, name
    assert c.get("/static/brand/nope.svg").status_code == 404
    fav = c.get("/favicon.ico")
    assert fav.status_code == 200
    assert fav.headers["content-type"].startswith("image/png")
    assert fav.content == c.get("/static/brand/favicon-32.png").content


def test_attested_navy_dual_nav_shell_markers_are_present():
    # @lat: [[tests#test_ui_static.py#Attested Navy dual-nav shell markers are present]]
    c = TestClient(app)
    css = c.get("/static/attestra.css").text
    js = c.get("/static/attestra.js").text
    login = c.get("/login").text
    assert "#0E2238" in css and "#244A73" in css and "#3CC6D0" in css
    assert "--ico-gap-tight:0.5rem" in css
    assert "--ico-gap:0.75rem" in css
    assert "--ico-gap-loose:0.875rem" in css
    dock_menu = css[css.find(".dock .menu-pop a,") : css.find(".dock .menu-pop a,") + 400]
    assert "display: flex" in dock_menu and "gap: var(--ico-gap-loose)" in dock_menu
    assert ".app-rail" in css and ".dock-slot" in css
    assert 'body[data-layout="horizontal"]' in css or "body[data-layout=\"horizontal\"]" in css
    assert "--dock-h:0px" in css.replace(" ", "") or "--dock-h: 0px" in css
    assert "--dock-h:81px" in css.replace(" ", "") or "--dock-h: 81px" in css
    assert "SoundManager" in js
    assert "playConfirm" in js
    assert "placeRailPop" in js
    assert "pointerover" not in js
    assert "--layout-ease:140ms" in css.replace(" ", "") or "--layout-ease: 140ms" in css
    assert ".rail-menu:not([open]) > .menu-pop" in css.replace(" ", "") or "rail-menu:not([open])" in css
    assert "attestra.layout.mode" in js
    assert "attestra.sound.enabled" in js
    assert 'querySelectorAll(".layout-switcher")' in js
    assert 'querySelectorAll(".sound-toggle")' in js
    assert "/static/brand/attestra-mark.svg" in login
    assert "/static/brand/login-brand-shield.png" in login
    assert "lg-art" in login
    assert "var(--brand-soft)" in css
    assert "Welcome to Attestra" in login
    assert "lg-brand" in login
    assert "lg-foot" in login
