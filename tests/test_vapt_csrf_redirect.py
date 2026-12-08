"""VAPT F-2 (anti-CSRF) and F-22 (open redirect) regression tests. No database needed."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient
from jinja2 import DictLoader
from starlette.templating import Jinja2Templates

from attestra import csrf
from attestra.auth import session as sess
from attestra.safe_redirect import safe_next_path


@pytest.fixture(autouse=True)
def _csrf_enforced(monkeypatch):
    monkeypatch.setenv("ATTESTRA_CSRF_ENFORCE", "1")  # conftest disables it for the legacy UI tests


# ------------------------------------------------------------------ F-22


@pytest.mark.parametrize(
    "value",
    [
        "/",
        "/dashboard",
        "/engagements/1?tab=scope#x",
        "/engagements/1/findings/2",
    ],
)
def test_safe_next_accepts_relative_paths(value):
    assert safe_next_path(value) == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "dashboard",
        "https://evil.com",
        "http://evil.com/x",
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "\\\\evil.com",
        "/\t/evil.com",
        "/\n/evil.com",
        "/\r\nSet-Cookie: a=b",
        "/%2f/evil.com",
        "/%5cevil.com",
        "javascript:alert(1)",
        "/ok\x00",
        "/" + "a" * 5000,
        " /dashboard",
        "mailto:a@b.c",
    ],
)
def test_safe_next_rejects_everything_else(value):
    assert safe_next_path(value) == "/"


def test_ui_safe_next_and_login_form_encode_output():
    from attestra.web import ui

    assert ui._safe_next("//evil.com") == "/"
    assert ui._safe_next("/engagements/3") == "/engagements/3"
    r = ui._login_redirect("https://evil.com/x")
    assert r.headers["location"].startswith("/login")
    assert "evil" not in r.headers["location"].split("error=")[0]


# ------------------------------------------------------------------ F-2 on a minimal app

TEMPLATES = {
    "page.html": '<form method="post" action="/submit"><input name="a"></form>'
    '<form action="/x" method=POST class="c"{% if 1 > 0 %} data-x="1"{% endif %}></form>'
    '<form method="get" action="/search"></form><meta name="t" content="{{ csrf_token() }}">',
}


def _mini_app() -> FastAPI:
    app = FastAPI(dependencies=[Depends(csrf.csrf_protect)])
    app.add_middleware(csrf.CsrfCookieMiddleware)
    templates = Jinja2Templates(env=__import__("jinja2").Environment(loader=DictLoader(TEMPLATES), autoescape=True))
    csrf.install_templates(templates.env)

    @app.get("/page", response_class=HTMLResponse)
    def page(request: Request):
        return templates.TemplateResponse(request, "page.html", {})

    @app.post("/submit")
    def submit(a: str = Form("")):
        return {"ok": True}

    @app.post("/json")
    async def json_endpoint(request: Request):
        return {"ok": True}

    @app.post("/api/billing/webhooks/stripe")
    async def hook():
        return {"ok": True}

    return app


def _session_cookie(uid: int = 7) -> str:
    return sess.issue_session(uid, "alice")


def test_forms_get_hidden_token_and_get_form_does_not():
    c = TestClient(_mini_app())
    html = c.get("/page").text
    assert html.count('name="csrf_token"') == 2  # both POST forms, not the GET search form
    assert 'method="get" action="/search"><input' not in html
    assert csrf.CSRF_COOKIE in c.cookies  # anonymous visitor gets the binding cookie


def test_anonymous_post_requires_token_and_accepts_the_rendered_one():
    c = TestClient(_mini_app())
    assert c.post("/submit", data={"a": "1"}).status_code == 403  # no cookie, form body, no token
    html = c.get("/page").text
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    assert c.post("/submit", data={"a": "1", "csrf_token": "0" * 64}).status_code == 403
    assert c.post("/submit", data={"a": "1", "csrf_token": token}).status_code == 200


def test_session_bound_token_header_and_form_field():
    c = TestClient(_mini_app())
    c.cookies.set(sess.COOKIE_NAME, _session_cookie())
    assert c.post("/submit", data={"a": "1"}).status_code == 403
    assert c.post("/json", json={}).status_code == 403  # cookie-authenticated JSON is covered too
    token = re.search(r'content="([0-9a-f]{64})"', c.get("/page").text).group(1)
    assert c.post("/submit", data={"a": "1", "csrf_token": token}).status_code == 200
    assert c.post("/json", json={}, headers={"X-CSRF-Token": token}).status_code == 200
    assert c.post("/json", json={}, headers={"X-CSRF-Token": "bad"}).status_code == 403


def test_token_is_bound_to_the_session_not_reusable_across_sessions():
    a, b = TestClient(_mini_app()), TestClient(_mini_app())
    a.cookies.set(sess.COOKIE_NAME, _session_cookie(1))
    b.cookies.set(sess.COOKIE_NAME, _session_cookie(2))
    tok_a = re.search(r'content="([0-9a-f]{64})"', a.get("/page").text).group(1)
    assert b.post("/json", json={}, headers={"X-CSRF-Token": tok_a}).status_code == 403


def test_anonymous_token_cannot_be_used_with_a_session():
    c = TestClient(_mini_app())
    tok_anon = re.search(r'content="([0-9a-f]{64})"', c.get("/page").text).group(1)
    c.cookies.set(sess.COOKIE_NAME, _session_cookie())
    assert c.post("/json", json={}, headers={"X-CSRF-Token": tok_anon}).status_code == 403


def test_bearer_clients_webhooks_and_safe_methods_are_not_affected():
    c = TestClient(_mini_app())
    assert c.post("/json", json={}, headers={"Authorization": "Bearer abc"}).status_code == 200
    assert c.post("/json", json={}).status_code == 200  # no cookies, no form: not a browser CSRF target
    assert c.post("/api/billing/webhooks/stripe", data={"x": "1"}).status_code == 200
    assert c.get("/page").status_code == 200


def test_emergency_switch_and_origin_check(monkeypatch):
    c = TestClient(_mini_app())
    c.cookies.set(sess.COOKIE_NAME, _session_cookie())
    monkeypatch.setenv("ATTESTRA_CSRF_ENFORCE", "0")
    assert c.post("/json", json={}).status_code == 200
    monkeypatch.setenv("ATTESTRA_CSRF_ENFORCE", "1")
    token = re.search(r'content="([0-9a-f]{64})"', c.get("/page").text).group(1)
    ok = {"X-CSRF-Token": token}
    monkeypatch.setenv("ATTESTRA_CSRF_ORIGIN_CHECK", "1")
    assert c.post("/json", json={}, headers={**ok, "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/json", json={}, headers={**ok, "Origin": "http://testserver"}).status_code == 200
    # Opaque Origin: null must not trip the Origin check (token still required).
    assert c.post("/json", json={}, headers={**ok, "Origin": "null"}).status_code == 200
    assert c.post("/json", json={}, headers={"Origin": "null"}).status_code == 403


def test_cookie_flags_on_anonymous_cookie():
    c = TestClient(_mini_app())
    raw = c.get("/page").headers["set-cookie"].lower()
    assert "httponly" in raw and "samesite=lax" in raw


def test_session_cookies_are_samesite_lax_httponly():
    kw = sess._cookie_kwargs(max_age=60)
    assert kw["samesite"] == "lax" and kw["httponly"] is True


# ------------------------------------------------------------------ real app and real templates


def test_every_real_post_form_is_covered_by_the_extension():
    from attestra.web import ui

    root = Path(ui.__file__).parent / "templates"
    env = ui.templates.env
    total = 0
    for p in sorted(root.glob("*.html")):
        src = p.read_text(encoding="utf-8")
        naive = len(re.findall(r"<form\b[^>]*\bmethod\s*=\s*[\"']?post", src, re.I))
        pre = env.preprocess(src, p.name)
        injected = pre.count("{{ csrf_input() }}")
        assert injected == naive, f"{p.name}: {naive} POST forms, {injected} injected"
        env.get_template(p.name)  # still compiles
        total += injected
    assert total >= 30


def _no_db(monkeypatch):
    """The error page and logout look the user up / revoke in Mongo; no database in these tests."""
    from attestra.web import ui

    monkeypatch.setattr(ui, "_principal", lambda request: None)
    monkeypatch.setattr(sess, "revoke_session", lambda *a, **k: True)
    monkeypatch.setattr(sess, "revoke_refresh_token", lambda *a, **k: True)


def test_real_app_rejects_logout_without_token_and_accepts_with_token(monkeypatch):
    from attestra.api import app

    _no_db(monkeypatch)

    c = TestClient(app, follow_redirects=False)
    c.cookies.set(sess.COOKIE_NAME, _session_cookie())
    r = c.post("/logout", data={"next": "/login"}, headers={"Accept": "text/html"})
    assert r.status_code == 403
    r = c.post("/engagements", data={}, headers={"Accept": "text/html"})
    assert r.status_code in (403, 404, 405)
    token = csrf._mint(f"s:{sess.read_session(c.cookies.get(sess.COOKIE_NAME))['sid']}")
    r = c.post("/logout", data={"next": "//evil.com", "csrf_token": token}, headers={"Accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"] == "/"  # F-22 on logout too


def test_real_login_page_has_token_and_sanitised_next(monkeypatch):
    from attestra.api import app

    _no_db(monkeypatch)

    c = TestClient(app, follow_redirects=False)
    r = c.get("/login", params={"next": "//evil.com"})
    assert r.status_code == 200
    assert 'name="csrf_token"' in r.text
    assert 'name="next" value="/"' in r.text and "evil.com" not in r.text
    assert c.post("/login", data={"username": "a", "password": "b"}).status_code == 403