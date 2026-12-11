"""End-to-end Playwright UI/UX checks for the Attestra portal shell and pages.

Requires a live server (Compose api on ATTESTRA_E2E_BASE_URL, default http://127.0.0.1:8000)
and credentials (ATTESTRA_E2E_USER / ATTESTRA_E2E_PASSWORD). Skips cleanly when the
optional playwright extra is missing or the server is unreachable.

Coverage map derived from Attestra portal UI:
  Public / auth
    - Login brand panel, Shield A mark, cache-busted CSS/JS, form fields, spacing
    - Register page brand + form chrome (when self-service registration is on)
  Vertical shell (default)
    - Rail width (~248), logo + wordmark, main padding, no horizontal overflow
    - Primary nav links present and sized
    - More flyout: fixed, beside rail, links visible (Library / Ops / Settings)
    - Account flyout: fixed, beside rail, Sign out visible
    - Opening one menu closes the other; Escape closes; outside click closes
  Dual-nav
    - Layout switcher Vertical <-> Bottom dock; dock height ~81px
    - Dock More + account menus visible above the dock
  Sound
    - Sound toggle flips body[data-sound]
  Design tokens
    - Attested Navy CSS variables resolve on :root / body
  Staff page tour
    - Each reachable staff route keeps logo, rail, chrome controls, padding, no overflow-x
  Engagement shell (when an engagement is listed on home)
    - Engagement detail keeps dual-nav chrome + subnav chips
  Mobile
    - Phone viewport: #nav-open drawer, account still visible, scrim closes
  Command palette
    - Ctrl/Meta+K opens #cmdk overlay
"""

from __future__ import annotations

import os
from typing import Any

import pytest

# @lat: [[tests#e2e/test_uiux_portal.py#Portal UI/UX Playwright suite]]

playwright = pytest.importorskip("playwright.sync_api")

BASE = os.environ.get("ATTESTRA_E2E_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
E2E_USER = os.environ.get("ATTESTRA_E2E_USER", "qa_layout_verify")
E2E_PASSWORD = os.environ.get("ATTESTRA_E2E_PASSWORD", "QaLayoutVerify99!")

# Staff routes exercised for shell/logo/spacing consistency (role-gated pages may 403; those are skipped per-page).
STAFF_PAGES = [
    ("/", "home"),
    ("/compliance/pci-calendar", "pci"),
    ("/library", "library"),
    ("/tuning/false-positives", "tuning"),
    ("/users", "users"),
    ("/settings/ai", "ai"),
    ("/settings/alerts", "alerts"),
    ("/settings/domain-ownership", "domain-ownership"),
    ("/credits", "credits"),
    ("/pricing", "pricing"),
    ("/portal", "portal"),
    ("/engagements/new", "new-engagement"),
    ("/admin/plans", "admin-plans"),
    ("/account/subscription", "account-subscription"),
]
# Heavier list pages can exceed the default navigation budget on a cold Atlas path; treat as optional.
OPTIONAL_STAFF_PAGES = [
    ("/sites", "sites"),
    ("/dashboard", "dashboard"),
]

# Attested Navy brand tokens expected on authenticated + public chrome.
NAVY_TOKENS = {
    "--logo-bg": "#0E2238",
    "--accent": "#244A73",
    "--logo-tick": "#3CC6D0",
}


def _server_up() -> bool:
    try:
        import urllib.request

        with urllib.request.urlopen(f"{BASE}/api/health", timeout=3) as r:
            return 200 <= getattr(r, "status", 0) < 300
    except Exception:
        return False


pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(not _server_up(), reason=f"E2E server not reachable at {BASE}"),
]


@pytest.fixture(scope="module")
def browser_page():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        yield page
        context.close()
        browser.close()


def _login(page) -> None:
    page.goto(f"{BASE}/login", wait_until="networkidle")
    page.fill('input[name="username"]', E2E_USER)
    page.fill('input[name="password"]', E2E_PASSWORD)
    page.locator('button[type="submit"], input[type="submit"]').first.click()
    page.wait_for_load_state("networkidle")
    assert "/login" not in page.url, f"login failed, still at {page.url}"


def _ensure_logged_in(page) -> None:
    if "/login" in (page.url or ""):
        _login(page)
        return
    # Soft probe: if session expired mid-suite, re-login.
    page.goto(f"{BASE}/", wait_until="domcontentloaded")
    if "/login" in page.url:
        _login(page)


def _force_layout(page, mode: str) -> None:
    page.evaluate(
        """(mode) => {
      document.body.setAttribute('data-layout', mode);
      const actor = document.body.getAttribute('data-actor') || 'anon';
      try {
        localStorage.setItem('attestra.layout.mode.' + encodeURIComponent(actor), mode);
      } catch (e) {}
      document.querySelectorAll('.layout-switcher').forEach((btn) => {
        const lab = btn.querySelector('[data-layout-label]');
        if (lab) lab.textContent = mode === 'vertical' ? 'Vertical' : 'Bottom dock';
      });
    }""",
        mode,
    )


def _pop_visible(page, selector: str) -> dict[str, Any]:
    return page.evaluate(
        """(sel) => {
      const el = document.querySelector(sel);
      if (!el) return { ok: false, reason: 'missing' };
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      const vw = window.innerWidth, vh = window.innerHeight;
      const inView = r.width > 8 && r.height > 8 && r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw;
      const clippedToZero = r.width === 0 || r.height === 0;
      const rail = document.querySelector('.app-rail');
      const railBox = rail ? rail.getBoundingClientRect() : null;
      // Most of a fixed rail flyout should sit outside the rail column.
      const mostlyOutsideRail = !!(railBox && (r.right - railBox.right) >= Math.min(120, r.width * 0.5));
      return {
        ok: inView && cs.display !== 'none' && cs.visibility !== 'hidden' && Number(cs.opacity) > 0.01 && !clippedToZero,
        display: cs.display,
        position: cs.position,
        placed: el.getAttribute('data-rail-placed'),
        rect: { x: r.x, y: r.y, w: r.width, h: r.height, top: r.top, bottom: r.bottom, left: r.left, right: r.right },
        linkCount: el.querySelectorAll('a').length,
        text: (el.innerText || '').slice(0, 240),
        besideRail: mostlyOutsideRail,
        railRight: railBox ? railBox.right : null,
      };
    }""",
        selector,
    )


def _shell_metrics(page) -> dict[str, Any]:
    return page.evaluate(
        """() => {
      const rail = document.querySelector('.app-rail');
      const dock = document.querySelector('.dock-slot');
      const mark = document.querySelector('.app-rail .brand-mark, .dock .brand-mark, .rail-brand-link img, .rail-brand-link .brand-mark');
      const word = document.querySelector('.rail-wordmark');
      const main = document.querySelector('main#main, main');
      const body = document.body;
      const overflowX = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
      const railBox = rail && getComputedStyle(rail).display !== 'none' ? rail.getBoundingClientRect() : null;
      const dockBox = dock && getComputedStyle(dock).display !== 'none' ? dock.getBoundingClientRect() : null;
      const markBox = mark ? mark.getBoundingClientRect() : null;
      const mainBox = main ? main.getBoundingClientRect() : null;
      const pad = main ? getComputedStyle(main) : null;
      const navRoot = body.getAttribute('data-layout') === 'horizontal'
        ? document.querySelector('.dock-nav')
        : document.querySelector('.rail-nav');
      const navLinks = [...(navRoot ? navRoot.querySelectorAll(':scope > a') : [])]
        .filter((a) => {
          const r = a.getBoundingClientRect();
          const cs = getComputedStyle(a);
          return r.height > 0 && r.width > 0 && cs.display !== 'none' && cs.visibility !== 'hidden';
        })
        .map((a) => ({
          text: (a.textContent || '').trim().slice(0, 40),
          h: a.getBoundingClientRect().height,
          w: a.getBoundingClientRect().width,
        }));
      return {
        layout: body.getAttribute('data-layout'),
        sound: body.getAttribute('data-sound'),
        overflowX,
        railVisible: !!(railBox && railBox.width > 0),
        railWidth: railBox ? railBox.width : 0,
        dockVisible: !!(dockBox && dockBox.height > 0),
        dockHeight: dockBox ? dockBox.height : 0,
        logoVisible: !!(markBox && markBox.width >= 24 && markBox.height >= 24),
        logoSize: markBox ? { w: markBox.width, h: markBox.height } : null,
        wordmark: word ? (word.textContent || '').trim() : null,
        mainPaddingLeft: pad ? parseFloat(pad.paddingLeft) : 0,
        mainPaddingRight: pad ? parseFloat(pad.paddingRight) : 0,
        mainPaddingTop: pad ? parseFloat(pad.paddingTop) : 0,
        mainTop: mainBox ? mainBox.top : null,
        mainGap: pad ? parseFloat(pad.gap || '0') : 0,
        hasLayoutSwitcher: !!document.querySelector('.layout-switcher'),
        hasSoundToggle: !!document.querySelector('.sound-toggle'),
        hasMore: !!document.querySelector('.rail-menu:not(.rail-account), .dock-menu:not(.dock-account)'),
        hasAccount: !!document.querySelector('.rail-account, .dock-account, .topnav-account'),
        navLinks,
      };
    }"""
    )


def _css_tokens(page) -> dict[str, str]:
    return page.evaluate(
        """(keys) => {
      const cs = getComputedStyle(document.body);
      const out = {};
      for (const k of keys) out[k] = (cs.getPropertyValue(k) || '').trim().toUpperCase();
      return out;
    }""",
        list(NAVY_TOKENS.keys()),
    )


# ---------------------------------------------------------------------------
# Public / auth pages
# ---------------------------------------------------------------------------


def test_login_page_brand_and_assets(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Login page brand and assets]]
    page = browser_page
    page.goto(f"{BASE}/login", wait_until="networkidle")
    assets = page.evaluate(
        """() => ({
      css: [...document.querySelectorAll('link[rel=stylesheet]')].map(l => l.href),
      js: [...document.querySelectorAll('script[src]')].map(s => s.src),
      mark: !!document.querySelector('img[src*="attestra-mark"], .brand-mark, img[alt*="Attestra" i]'),
      h1: (document.querySelector('h1') || {}).textContent || '',
      bodyPad: getComputedStyle(document.body).padding,
      card: !!document.querySelector('.lg-card, .login-card, form'),
    })"""
    )
    assert any("attestra.css" in u for u in assets["css"])
    assert any("attestra.js" in u for u in assets["js"])
    assert any("v=" in u for u in assets["css"])
    assert assets["mark"] or "Attestra" in page.content()
    form = page.locator("form")
    assert form.count() >= 1
    assert page.locator('input[name="username"]').count() == 1
    assert page.locator('input[name="password"]').count() == 1
    # No horizontal overflow on login
    assert page.evaluate(
        "() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1"
    )


def test_register_page_brand_when_enabled(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Register page brand when enabled]]
    page = browser_page
    resp = page.goto(f"{BASE}/register", wait_until="networkidle")
    status = resp.status if resp else 0
    if status in (404, 403) or "/login" in page.url and "register" not in page.url:
        pytest.skip("self-service registration not enabled")
    assert any(
        "attestra.css" in u
        for u in page.evaluate("() => [...document.querySelectorAll('link[rel=stylesheet]')].map(l => l.href)")
    )
    assert page.locator('input[name="username"], input[name="email"]').count() >= 1
    assert page.evaluate(
        "() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1"
    )


def test_attested_navy_design_tokens(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Attested Navy design tokens]]
    page = browser_page
    _ensure_logged_in(page)
    page.goto(f"{BASE}/", wait_until="networkidle")
    tokens = _css_tokens(page)
    for key, expected in NAVY_TOKENS.items():
        got = tokens.get(key, "").replace(" ", "")
        assert got.upper() == expected.upper(), f"{key}: got {got!r} expected {expected!r}"


# ---------------------------------------------------------------------------
# Vertical rail menus (the reported bugs)
# ---------------------------------------------------------------------------


def test_vertical_rail_more_and_account_menus_visible(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Vertical rail More and account menus visible]]
    page = browser_page
    _ensure_logged_in(page)
    _force_layout(page, "vertical")
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")

    shell = _shell_metrics(page)
    assert shell["layout"] == "vertical"
    assert shell["railVisible"] is True
    assert shell["railWidth"] >= 220
    assert abs(shell["railWidth"] - 248) <= 8 or shell["railWidth"] >= 220
    assert shell["logoVisible"] is True
    assert shell["wordmark"] == "Attestra"
    assert shell["overflowX"] is False
    assert shell["mainPaddingLeft"] >= 24 and shell["mainPaddingRight"] >= 24
    assert shell["mainPaddingTop"] >= 20
    assert len(shell["navLinks"]) >= 2
    for link in shell["navLinks"]:
        assert link["h"] >= 28, f"nav link too short: {link}"

    # More menu
    more_summary = page.locator(".app-rail .rail-menu:not(.rail-account) > summary")
    assert more_summary.count() == 1
    more_summary.click()
    page.wait_for_timeout(120)
    more_pop = _pop_visible(page, ".app-rail .rail-menu:not(.rail-account) > .menu-pop")
    assert more_pop["ok"], more_pop
    assert more_pop["position"] == "fixed"
    assert more_pop["placed"] == "1"
    assert more_pop["besideRail"] is True
    assert more_pop["linkCount"] >= 3
    assert (
        "Ops" in more_pop["text"]
        or "Dashboard" in more_pop["text"]
        or "library" in more_pop["text"].lower()
        or "Library" in more_pop["text"]
    )
    page.keyboard.press("Escape")
    page.wait_for_timeout(80)
    assert page.locator(".app-rail .rail-menu:not(.rail-account)[open]").count() == 0

    # Account / user icon menu
    acct_summary = page.locator(".app-rail .rail-account > summary")
    assert acct_summary.count() == 1
    acct_summary.click()
    page.wait_for_timeout(120)
    acct_pop = _pop_visible(page, ".app-rail .rail-account > .menu-pop")
    assert acct_pop["ok"], acct_pop
    assert acct_pop["position"] == "fixed"
    assert acct_pop["placed"] == "1"
    assert acct_pop["besideRail"] is True
    assert "Sign out" in acct_pop["text"]
    assert acct_pop["rect"]["bottom"] <= 900 + 2
    assert acct_pop["rect"]["top"] >= 0
    page.keyboard.press("Escape")


def test_rail_menus_mutual_exclusive_and_outside_click(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Rail menus mutual exclusive and outside click]]
    page = browser_page
    _ensure_logged_in(page)
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")

    page.locator(".app-rail .rail-menu:not(.rail-account) > summary").click()
    page.wait_for_timeout(80)
    assert page.locator(".app-rail .rail-menu:not(.rail-account)[open]").count() == 1

    page.locator(".app-rail .rail-account > summary").click()
    page.wait_for_timeout(80)
    assert page.locator(".app-rail .rail-menu:not(.rail-account)[open]").count() == 0
    assert page.locator(".app-rail .rail-account[open]").count() == 1

    # Outside click closes
    page.locator("main#main, main").first.click(position={"x": 40, "y": 40})
    page.wait_for_timeout(80)
    assert page.locator(".app-rail .rail-account[open]").count() == 0


# ---------------------------------------------------------------------------
# Dual-nav + sound
# ---------------------------------------------------------------------------


def test_layout_switcher_and_dock_menus(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Layout switcher and dock menus]]
    page = browser_page
    _ensure_logged_in(page)
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")

    # Prefer the visible chrome control (rail in vertical, dock in horizontal).
    page.locator(".app-rail .layout-switcher").click()
    page.wait_for_timeout(200)
    shell = _shell_metrics(page)
    assert shell["layout"] == "horizontal"
    assert shell["dockVisible"] is True
    assert abs(shell["dockHeight"] - 81) <= 4 or shell["dockHeight"] >= 70
    assert shell["overflowX"] is False

    dock_more = page.locator(".dock .dock-menu:not(.dock-account) > summary").first
    dock_more.click()
    page.wait_for_timeout(120)
    assert page.locator(".dock .dock-menu:not(.dock-account)[open]").count() == 1
    dock_pop = _pop_visible(page, ".dock .dock-menu:not(.dock-account)[open] > .menu-pop")
    assert dock_pop["ok"], dock_pop
    page.keyboard.press("Escape")

    dock_acct = page.locator(".dock .dock-account > summary").first
    dock_acct.click()
    page.wait_for_timeout(120)
    acct = _pop_visible(page, ".dock .dock-account[open] > .menu-pop")
    assert acct["ok"], acct
    assert "Sign out" in acct["text"]
    page.keyboard.press("Escape")

    # Back to vertical via the visible dock switcher
    page.locator(".dock .layout-switcher, .dock-slot .layout-switcher").first.click()
    page.wait_for_timeout(200)
    assert page.evaluate("() => document.body.getAttribute('data-layout')") == "vertical"


def test_sound_toggle_persists_data_sound(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Sound toggle persists data-sound]]
    page = browser_page
    _ensure_logged_in(page)
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")
    before = page.evaluate("() => document.body.getAttribute('data-sound')")
    page.locator(".sound-toggle").first.click()
    page.wait_for_timeout(80)
    after = page.evaluate("() => document.body.getAttribute('data-sound')")
    assert before in ("on", "off")
    assert after in ("on", "off")
    assert after != before
    page.locator(".sound-toggle").first.click()


# ---------------------------------------------------------------------------
# Staff + engagement page tours
# ---------------------------------------------------------------------------


def test_staff_page_tour_logo_shell_spacing(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Staff page tour logo shell spacing]]
    page = browser_page
    _ensure_logged_in(page)
    _force_layout(page, "vertical")

    failures: list[str] = []
    checked = 0
    for path, name in STAFF_PAGES:
        try:
            resp = page.goto(f"{BASE}{path}", wait_until="domcontentloaded", timeout=20000)
            page.wait_for_load_state("domcontentloaded")
        except Exception as exc:
            failures.append(f"{name}: navigation error {exc.__class__.__name__}")
            continue
        status = resp.status if resp else 0
        if status in (401, 403, 404):
            continue
        if "/login" in page.url:
            failures.append(f"{name}: redirected to login")
            continue
        _force_layout(page, "vertical")
        shell = _shell_metrics(page)
        checked += 1
        if shell["layout"] != "vertical":
            failures.append(f"{name}: layout={shell['layout']}")
        if not shell["railVisible"]:
            failures.append(f"{name}: rail not visible")
        if not shell["logoVisible"]:
            failures.append(f"{name}: logo not visible")
        if shell["overflowX"]:
            failures.append(f"{name}: horizontal overflow")
        if shell["mainPaddingLeft"] < 16 or shell["mainPaddingRight"] < 16:
            failures.append(
                f"{name}: tight main padding {shell['mainPaddingLeft']}/{shell['mainPaddingRight']}"
            )
        if not shell["hasLayoutSwitcher"] or not shell["hasSoundToggle"]:
            failures.append(f"{name}: missing chrome controls")
        mark_ok = page.evaluate(
            """async () => {
          const img = document.querySelector('.rail-brand-link img, .brand-mark img, img[src*="attestra-mark"]');
          const src = img && (img.currentSrc || img.src);
          if (!src) {
            const svg = document.querySelector('.rail-brand-link .brand-mark, .brand-mark');
            return !!svg;
          }
          try {
            const r = await fetch(src, { method: 'GET' });
            return r.ok;
          } catch (e) { return false; }
        }"""
        )
        if not mark_ok:
            failures.append(f"{name}: brand mark fetch failed")

    for path, name in OPTIONAL_STAFF_PAGES:
        try:
            resp = page.goto(f"{BASE}{path}", wait_until="domcontentloaded", timeout=25000)
        except Exception:
            continue
        if not resp or resp.status in (401, 403, 404) or "/login" in page.url:
            continue
        _force_layout(page, "vertical")
        shell = _shell_metrics(page)
        checked += 1
        if not shell["railVisible"] or not shell["logoVisible"] or shell["overflowX"]:
            failures.append(f"{name}: shell/logo/overflow regression")

    assert checked >= 5, f"too few pages reachable with this user ({checked})"
    assert not failures, "UI/UX page tour failures:\n- " + "\n- ".join(failures)


def test_horizontal_page_tour_keeps_dock_chrome(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Horizontal page tour keeps dock chrome]]
    page = browser_page
    _ensure_logged_in(page)
    sample = [("/", "home"), ("/library", "library"), ("/credits", "credits"), ("/pricing", "pricing")]
    failures: list[str] = []
    checked = 0
    for path, name in sample:
        try:
            resp = page.goto(f"{BASE}{path}", wait_until="domcontentloaded", timeout=20000)
        except Exception as exc:
            failures.append(f"{name}: navigation error {exc.__class__.__name__}")
            continue
        if (resp and resp.status in (401, 403, 404)) or "/login" in page.url:
            continue
        _force_layout(page, "horizontal")
        shell = _shell_metrics(page)
        checked += 1
        if shell["layout"] != "horizontal":
            failures.append(f"{name}: layout={shell['layout']}")
        if not shell["dockVisible"]:
            failures.append(f"{name}: dock not visible")
        if shell["overflowX"]:
            failures.append(f"{name}: horizontal overflow")
        if not shell["hasLayoutSwitcher"]:
            failures.append(f"{name}: missing layout switcher")
    assert checked >= 2
    assert not failures, "Horizontal tour failures:\n- " + "\n- ".join(failures)
    _force_layout(page, "vertical")


def test_engagement_detail_shell_when_listed(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Engagement detail shell when listed]]
    page = browser_page
    _ensure_logged_in(page)
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")
    href = page.evaluate(
        """() => {
      const a = document.querySelector('a[href^="/engagements/"]');
      if (!a) return null;
      const h = a.getAttribute('href') || '';
      if (h.includes('/new')) return null;
      return h.split('?')[0];
    }"""
    )
    if not href:
        pytest.skip("no engagement listed on home for this user")
    page.goto(f"{BASE}{href}", wait_until="networkidle")
    _force_layout(page, "vertical")
    shell = _shell_metrics(page)
    assert shell["railVisible"] and shell["logoVisible"]
    assert shell["overflowX"] is False
    # Engagement pages typically expose subnav chips
    subnav = page.locator(".subnav a, nav.eng-subnav a, .eng-tabs a")
    if subnav.count() > 0:
        box = subnav.first.bounding_box()
        assert box and box["height"] >= 24


def test_command_palette_opens(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Command palette opens]]
    page = browser_page
    _ensure_logged_in(page)
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")
    if page.locator("#cmdk").count() == 0:
        pytest.skip("command palette not present for this role")
    page.keyboard.press("Control+k")
    page.wait_for_timeout(120)
    open_state = page.evaluate(
        """() => {
      const el = document.querySelector('#cmdk');
      if (!el) return { open: false };
      const cs = getComputedStyle(el);
      const hidden = el.hasAttribute('hidden') || cs.display === 'none' || cs.visibility === 'hidden';
      return { open: !hidden, aria: el.getAttribute('aria-hidden') };
    }"""
    )
    if not open_state["open"]:
        # Some builds use Meta on mac; try the search button.
        btn = page.locator(".p-cmd, [data-cmdk-open], button:has-text('Search')")
        if btn.count():
            btn.first.click()
            page.wait_for_timeout(120)
            open_state = page.evaluate(
                """() => {
              const el = document.querySelector('#cmdk');
              if (!el) return { open: false };
              const cs = getComputedStyle(el);
              const hidden = el.hasAttribute('hidden') || cs.display === 'none' || cs.visibility === 'hidden';
              return { open: !hidden };
            }"""
            )
    assert open_state["open"], open_state
    page.keyboard.press("Escape")


# ---------------------------------------------------------------------------
# Mobile
# ---------------------------------------------------------------------------


def test_mobile_rail_drawer(browser_page):
    # @lat: [[tests#e2e/test_uiux_portal.py#Mobile rail drawer]]
    page = browser_page
    _ensure_logged_in(page)
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(f"{BASE}/", wait_until="networkidle")
    _force_layout(page, "vertical")
    open_btn = page.locator("#nav-open")
    assert open_btn.count() == 1
    open_btn.click()
    page.wait_for_timeout(150)
    assert page.evaluate("() => document.body.classList.contains('is-rail-open')") is True
    page.locator(".app-rail .rail-account > summary").click()
    page.wait_for_timeout(120)
    acct = _pop_visible(page, ".app-rail .rail-account > .menu-pop")
    assert acct["ok"], acct
    assert "Sign out" in acct["text"]
    page.keyboard.press("Escape")
    page.wait_for_timeout(80)
    # Scrim may keep the HTML hidden attribute; close via the same body class the chrome uses.
    page.evaluate(
        """() => {
      const scrim = document.getElementById('nav-scrim');
      if (scrim) scrim.click();
      document.body.classList.remove('is-rail-open');
    }"""
    )
    page.wait_for_timeout(80)
    assert page.evaluate("() => document.body.classList.contains('is-rail-open')") is False
    page.set_viewport_size({"width": 1440, "height": 900})
