"""VAPT F-2: synchronizer anti-CSRF tokens for browser (cookie-authenticated) requests.

Design
------
* Token = HMAC-SHA256(session secret, "csrf:v1:" + binding).  ``binding`` is the browser session
  *family id* (stable across access-token renewals, new on every login), or, for visitors with no
  session (login / register / public forms), a random value in the ``attestra_csrf`` cookie.
* Every state-changing request (POST/PUT/PATCH/DELETE) that is not authenticated by an
  ``Authorization: Bearer`` header must present the token, either in the ``X-CSRF-Token`` header
  (JS) or the ``csrf_token`` form field; otherwise it is rejected with HTTP 403.
* Bearer/API-token clients are untouched: a cross-site attacker cannot set that header.
* Anonymous requests without cookies and without a form body (e.g. third-party webhooks posting
  JSON) are not browser-CSRF targets and are not enforced.
* ``Jinja`` rendering: ``csrf_token()`` / ``csrf_input()`` globals, and an extension that inserts the
  hidden input after every ``<form method="post">`` so templates need no hand edits.
* Optional ``ATTESTRA_CSRF_ORIGIN_CHECK=1``: additionally reject a mismatching ``Origin`` header.
* ``ATTESTRA_CSRF_ENFORCE=0`` is an emergency switch to disable enforcement (tokens still rendered).
"""
# @lat: [[interfaces#Configuration#Production hardening controls]]

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from jinja2 import pass_context
from jinja2.ext import Extension
from markupsafe import Markup, escape

CSRF_COOKIE = "attestra_csrf"
CSRF_HEADER = "x-csrf-token"
CSRF_FIELD = "csrf_token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
# Server-to-server callbacks that cannot carry a browser token (they authenticate by signature).
EXEMPT_PREFIXES = ("/api/billing/webhooks/",)
_NEW_COOKIE_KEY = "attestra_csrf_new_cookie"
_COOKIE_RE = re.compile(r"^[A-Za-z0-9_\-]{20,128}$")
_FORM_CTYPES = ("application/x-www-form-urlencoded", "multipart/form-data")


def enforcement_enabled() -> bool:
    return os.environ.get("ATTESTRA_CSRF_ENFORCE", "1").strip().lower() not in ("0", "false", "no", "off")


def _origin_check_enabled() -> bool:
    return os.environ.get("ATTESTRA_CSRF_ORIGIN_CHECK", "").strip().lower() in ("1", "true", "yes", "on")


def _secret() -> bytes:
    from attestra.auth.session import _secret as session_secret

    return session_secret()


def _mint(binding: str) -> str:
    return hmac.new(_secret(), f"csrf:v1:{binding}".encode(), hashlib.sha256).hexdigest()


def _session_binding(request: Request) -> str | None:
    """Session family id of the signed-in browser, or None (no / expired session)."""
    from attestra.auth.session import ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME, resolve_browser_session

    if not (request.cookies.get(ACCESS_COOKIE_NAME) or request.cookies.get(REFRESH_COOKIE_NAME)):
        return None
    data = resolve_browser_session(request)
    if data and data.get("uid"):
        fid = data.get("fid") or data.get("sid")
        if fid:
            return f"s:{fid}"
    return None


def _anon_binding(request: Request, *, create: bool) -> str | None:
    val = request.cookies.get(CSRF_COOKIE) or ""
    if _COOKIE_RE.match(val):
        return f"a:{val}"
    state = request.scope.setdefault("state", {})
    pending = state.get(_NEW_COOKIE_KEY)
    if pending:
        return f"a:{pending}"
    if not create:
        return None
    pending = secrets.token_urlsafe(24)
    state[_NEW_COOKIE_KEY] = pending
    return f"a:{pending}"


def token_for_request(request: Request) -> str:
    """Token to embed in pages/forms rendered for this request (creates the anon cookie if needed)."""
    binding = _session_binding(request) or _anon_binding(request, create=True)
    return _mint(binding or "")


def _expected_token(request: Request) -> str | None:
    binding = _session_binding(request) or _anon_binding(request, create=False)
    return _mint(binding) if binding else None


def _origin_ok(request: Request) -> bool:
    origin = (request.headers.get("origin") or "").strip()
    # Missing Origin, or the opaque literal "null" (Chrome can send this on a
    # same-origin navigational form POST; Sec-Fetch-Site may still be same-origin).
    # The synchronizer token remains required either way.
    if not origin or origin.lower() == "null":
        return True
    allowed = {request.headers.get("host", "").lower()}
    xfh = request.headers.get("x-forwarded-host", "")
    allowed.update(h.strip().lower() for h in xfh.split(",") if h.strip())
    public = urlsplit(os.environ.get("ATTESTRA_PUBLIC_URL", "")).netloc.lower()
    if public:
        allowed.add(public)
    for extra in os.environ.get("ATTESTRA_CSRF_TRUSTED_ORIGINS", "").split(","):
        extra = extra.strip()
        if extra:
            allowed.add(urlsplit(extra).netloc.lower() or extra.lower())
    allowed.discard("")
    return urlsplit(origin).netloc.lower() in allowed


def _needs_check(request: Request) -> bool:
    if request.method in SAFE_METHODS:
        return False
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        return False
    path = request.url.path
    if any(path.startswith(p) for p in EXEMPT_PREFIXES):
        return False
    from attestra.auth.session import ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME

    has_cookie = bool(
        request.cookies.get(ACCESS_COOKIE_NAME) or request.cookies.get(REFRESH_COOKIE_NAME) or request.cookies.get(CSRF_COOKIE)
    )
    ctype = (request.headers.get("content-type") or "").lower()
    return has_cookie or ctype.startswith(_FORM_CTYPES)


async def csrf_protect(request: Request) -> None:
    """App-level dependency: reject state-changing browser requests without a valid CSRF token."""
    if not enforcement_enabled() or not _needs_check(request):
        return
    if _origin_check_enabled() and not _origin_ok(request):
        raise HTTPException(403, "CSRF check failed: cross-origin request refused")
    supplied = request.headers.get(CSRF_HEADER) or ""
    if not supplied and (request.headers.get("content-type") or "").lower().startswith(_FORM_CTYPES):
        form = await request.form()
        val = form.get(CSRF_FIELD)
        supplied = val if isinstance(val, str) else ""
    expected = _expected_token(request)
    if not supplied or not expected or not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(403, "CSRF token missing or invalid. Reload the page and try again.")


class CsrfCookieMiddleware:
    """Pure-ASGI: set the anonymous CSRF cookie when a page was rendered for a visitor without one."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        state = scope.setdefault("state", {})

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                pending = state.get(_NEW_COOKIE_KEY)
                if pending:
                    from attestra.auth.session import cookie_secure

                    flags = "; Path=/; HttpOnly; SameSite=Lax" + ("; Secure" if cookie_secure() else "")
                    headers = list(message.get("headers") or [])
                    headers.append((b"set-cookie", f"{CSRF_COOKIE}={pending}{flags}".encode("latin-1")))
                    message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


# ------------------------------------------------------------------ Jinja integration

_FORM_TAG_RE = re.compile(r"<form\b(?:[^>{]|\{(?!%|\{)|\{%.*?%\}|\{\{.*?\}\})*?\bmethod\s*=\s*[\"']?post[\"']?(?:[^>{]|\{(?!%|\{)|\{%.*?%\}|\{\{.*?\}\})*>", re.I | re.S)


@pass_context
def csrf_token(ctx) -> str:
    req = ctx.get("request")
    return token_for_request(req) if req is not None else ""


@pass_context
def csrf_input(ctx) -> Markup:
    token = csrf_token(ctx)
    if not token:
        return Markup("")
    return Markup(f'<input type="hidden" name="{CSRF_FIELD}" value="{escape(token)}">')


class CsrfFormExtension(Extension):
    """Insert ``{{ csrf_input() }}`` right after every opening ``<form ... method="post" ...>`` tag."""

    def preprocess(self, source, name, filename=None):
        return _FORM_TAG_RE.sub(lambda m: m.group(0) + "{{ csrf_input() }}", source)


def install_templates(env) -> None:
    """Register the globals and the form-injecting extension on a Jinja environment."""
    env.globals["csrf_token"] = csrf_token
    env.globals["csrf_input"] = csrf_input
    env.add_extension(CsrfFormExtension)
    env.cache.clear() if env.cache is not None else None