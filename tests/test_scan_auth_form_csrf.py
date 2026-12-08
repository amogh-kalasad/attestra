"""Form login on sites whose login form is CSRF-protected (e.g. Attestra itself).

The scanner's form login first GETs the login page, copies the form's hidden fields
(``csrf_token``) and sends back the cookies the page set (``attestra_csrf``) plus a Referer.
When the GET fails or the page has no login form, the old bare POST is kept unchanged.
JSON logins never do the GET.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from attestra.auth_web import otp as otp_mod
from attestra.auth_web import scan_auth

LOGIN_PAGE = """<!doctype html><html><body>
<form method="get" action="/search"><input type="hidden" name="csrf_token" value="SEARCH-TOKEN"></form>
<form method="post" action="/login" id="login-form">
<input type="hidden" name="csrf_token" value="TOK&amp;123">
<input name="username" type="text">
<input name="password" type="password">
<input type="hidden" name="next" value="/">
</form></body></html>"""

CFG = {"login_url": "https://app.test/login", "username": "alice"}


def _fakes(*, page_status=200, page_body=LOGIN_PAGE, page_cookies=None, get_raises=False, post_cookies=None):
    gets, posts = [], []

    def http_get(url):
        gets.append(url)
        if get_raises:
            raise OSError("connection refused")
        return otp_mod.HttpReply(
            status=page_status, body=page_body, cookies=dict(page_cookies or {}), final_url=url
        )

    def http_post(url, data, cookies, *, json_body=False, request_headers=None):
        posts.append(
            {"url": url, "data": dict(data), "cookies": dict(cookies), "json_body": json_body,
             "headers": dict(request_headers or {})}
        )
        return otp_mod.HttpReply(status=200, cookies=dict(post_cookies if post_cookies is not None else {"session": "S"}))

    return http_get, http_post, gets, posts


def test_hidden_token_and_cookie_are_forwarded():
    http_get, http_post, gets, posts = _fakes(
        page_cookies={"attestra_csrf": "C1"}, post_cookies={"session": "S", "attestra_csrf": "C2"}
    )
    headers, cookies = scan_auth._form_login(CFG, {"password": "pw"}, http_post=http_post, http_get=http_get)
    assert gets == ["https://app.test/login"]
    post = posts[0]
    assert post["data"]["csrf_token"] == "TOK&123"  # entity decoded, from the password form (not search)
    assert post["data"]["next"] == "/"
    assert post["cookies"] == {"attestra_csrf": "C1"}
    assert post["headers"] == {"Referer": "https://app.test/login"}
    assert headers == {}
    # login-page cookie joins the result; the cookie set by the login POST wins on the same name
    assert cookies == {"attestra_csrf": "C2", "session": "S"}


def test_username_and_password_override_hidden_fields():
    body = LOGIN_PAGE.replace(
        '<input name="username" type="text">', '<input type="hidden" name="username" value="prefilled">'
    )
    http_get, http_post, _, posts = _fakes(page_body=body)
    cfg = {**CFG, "password_field": "password"}
    scan_auth._form_login(cfg, {"password": "pw"}, http_post=http_post, http_get=http_get)
    assert posts[0]["data"]["username"] == "alice"
    assert posts[0]["data"]["password"] == "pw"


@pytest.mark.parametrize("mode", ["raises", "http_500", "no_form"])
def test_get_failure_keeps_old_bare_post(mode):
    kw = {}
    if mode == "raises":
        kw["get_raises"] = True
    elif mode == "http_500":
        kw["page_status"] = 500
    else:
        kw["page_body"] = "<html><body>no forms here</body></html>"
        kw["page_cookies"] = {"attestra_csrf": "C1"}
    http_get, http_post, gets, posts = _fakes(**kw)
    _, cookies = scan_auth._form_login(CFG, {"password": "pw"}, http_post=http_post, http_get=http_get)
    assert len(gets) == 1
    assert posts[0]["data"] == {"username": "alice", "password": "pw"}
    assert posts[0]["cookies"] == {}
    assert posts[0]["headers"] == {}
    assert cookies == {"session": "S"}


def test_no_get_transport_keeps_old_bare_post():
    _, http_post, _, posts = _fakes()
    scan_auth._form_login(CFG, {"password": "pw"}, http_post=http_post)
    assert posts[0]["data"] == {"username": "alice", "password": "pw"}
    assert posts[0]["cookies"] == {}


def test_json_body_is_unchanged():
    http_get, http_post, gets, posts = _fakes(page_cookies={"attestra_csrf": "C1"})
    cfg = {**CFG, "login_body_format": "json"}
    scan_auth._form_login(cfg, {"password": "pw"}, http_post=http_post, http_get=http_get)
    assert gets == []
    assert posts[0]["json_body"] is True
    assert posts[0]["data"] == {"email": "alice", "password": "pw"}
    assert posts[0]["cookies"] == {}
    assert posts[0]["headers"] == {}


def test_login_page_url_from_config_and_attached_get():
    http_get, http_post, gets, posts = _fakes()
    http_post.http_get = http_get  # as live_http_post attaches it
    cfg = {**CFG, "login_url": "https://app.test/auth/do-login", "login_page_url": "https://app.test/auth/login"}
    scan_auth._form_login(cfg, {"password": "pw"}, http_post=http_post)
    assert gets == ["https://app.test/auth/login"]
    assert posts[0]["url"] == "https://app.test/auth/do-login"
    assert posts[0]["data"]["csrf_token"] == "TOK&123"


def test_session_material_form_uses_attached_get():
    http_get, http_post, gets, posts = _fakes(page_cookies={"attestra_csrf": "C1"})
    http_post.http_get = http_get
    _, cookies, note = scan_auth.session_material("form", CFG, "pw", http_post=http_post)
    assert gets == ["https://app.test/login"]
    assert posts[0]["data"]["csrf_token"] == "TOK&123"
    assert cookies == {"session": "S", "attestra_csrf": "C1"}
    assert note == "form login ok"


def test_legacy_three_arg_post_gets_no_referer_kwarg():
    http_get, _, gets, _ = _fakes(page_cookies={"attestra_csrf": "C1"})
    posts = []

    def legacy_post(url, data, cookies):
        posts.append((dict(data), dict(cookies)))
        return otp_mod.HttpReply(status=200, cookies={"session": "S"})

    scan_auth._form_login(CFG, {"password": "pw"}, http_post=legacy_post, http_get=http_get)
    assert posts[0][0]["csrf_token"] == "TOK&123"
    assert posts[0][1] == {"attestra_csrf": "C1"}


def test_get_only_cookie_does_not_fake_a_session():
    """Login POST set no cookie and no token: still a failure even if the login page set a cookie."""
    http_get, http_post, _, _ = _fakes(page_cookies={"attestra_csrf": "C1"}, post_cookies={})
    with pytest.raises(scan_auth.ScanAuthError, match="no session cookie was set"):
        scan_auth._form_login(CFG, {"password": "pw"}, http_post=http_post, http_get=http_get)


# ------------------------------------------------------------------ live transports


class _Handler(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        if self.path == "/login":
            body = LOGIN_PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "attestra_csrf=C1; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://other.invalid/login")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        type(self).seen.append({"form": form, "cookie": self.headers.get("Cookie"), "referer": self.headers.get("Referer")})
        self.send_response(200)
        self.send_header("Set-Cookie", "session=S; Path=/")
        self.end_headers()


@pytest.fixture
def server():
    _Handler.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_live_transport_end_to_end(server):
    post = scan_auth.live_http_post({"127.0.0.1"})
    assert callable(getattr(post, "http_get", None))
    cfg = {"login_url": f"{server}/login", "username": "alice"}
    _, cookies, _ = scan_auth.session_material("form", cfg, "pw", http_post=post)
    seen = _Handler.seen[0]
    assert seen["form"]["csrf_token"] == "TOK&123"
    assert seen["form"]["username"] == "alice" and seen["form"]["password"] == "pw"
    assert "attestra_csrf=C1" in (seen["cookie"] or "")
    assert seen["referer"] == f"{server}/login"
    assert cookies == {"attestra_csrf": "C1", "session": "S"}


def test_live_get_respects_allowlist_and_redirect_scope(server):
    get = scan_auth.live_http_get({"127.0.0.1"})
    with pytest.raises(scan_auth.ScanAuthError, match="not in scope"):
        get("http://other.invalid/login")
    reply = get(f"{server}/away")  # redirect to an out-of-scope host is not followed
    assert reply.status == 302
    assert "other.invalid" not in (reply.final_url or "")
    ok = get(f"{server}/login")
    assert ok.status == 200 and ok.cookies == {"attestra_csrf": "C1"}
