"""Rate limiting and security headers for the API."""

from __future__ import annotations

import os
import re
import time
import uuid
from collections import defaultdict, deque
from contextvars import ContextVar
from threading import Lock

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from attestra import config


class RateLimiter:
    """In-memory sliding-window limiter keyed by API key prefix or client IP."""

    def __init__(self, limit: int | None = None, window_s: float = 60.0):
        self.limit = limit if limit is not None else config.API_RATE_LIMIT
        self.window_s = window_s
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window_s:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def exceeded(self, key: str) -> bool:
        """True when ``key`` already used its window budget (does not record a hit)."""
        now = time.monotonic()
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return False
            while q and now - q[0] > self.window_s:
                q.popleft()
            return len(q) >= self.limit

    def record(self, key: str) -> None:
        with self._lock:
            self._hits[key].append(time.monotonic())

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


def _hsts_enabled() -> bool:
    from attestra.auth.session import cookie_secure

    return cookie_secure()


# --- VAPT F-1 / F-21: enforcing CSP, standard headers, no-store on dynamic responses -----------------
# Default policy for every app page and API response. Fallback-independent: each fetch directive is
# listed explicitly so a missing directive can never fall back to something looser. No 'unsafe-inline'
# and no third-party hosts: the UI ships no inline <script>/<style>/style="" (JSON data blocks such as
# <script type="application/json"> are not executed and are not governed by script-src).
APP_CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",  # data: = inline SVG icons in attestra.css
        "font-src 'self'",
        "connect-src 'self'",
        "media-src 'self'",
        "manifest-src 'self'",
        "worker-src 'self'",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)
# Sealed report HTML (/reports/{id}, /reports/{id}/sealed) is a self-contained document with an inline
# <style> block and style="" attributes (also used for the PDF/Word pipeline) and no scripts at all.
REPORT_CSP = "; ".join(
    [
        "default-src 'none'",
        "script-src 'none'",
        "style-src 'unsafe-inline'",  # KEPT: report documents are styled inline; scripts are fully blocked
        "img-src 'self' data:",
        "font-src 'self' data:",
        "connect-src 'none'",
        "frame-src 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]
)
_REPORT_VIEW_RE = re.compile(r"^/reports/\d+(?:/sealed)?/?$")
_INLINE_SCRIPT_RE = re.compile(rb"<script(?![^>]*\bsrc\s*=)(?![^>]*\btype\s*=\s*[\"']application/json)[^>]*>(.*?)</script>", re.I | re.S)
NO_STORE = "no-store, no-cache, must-revalidate"
PERMISSIONS_POLICY = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
# Paths whose caching is intentionally kept (versioned/public assets).
_CACHEABLE_PREFIXES = ("/static/", "/docs-assets/")


def _docs_csp(inline_scripts: list[bytes]) -> str:
    """Policy for Swagger UI (/docs). Scripts: same origin only; the few inline <script> blocks FastAPI may
    emit (e.g. /docs/oauth2-redirect) are allowed by SHA-256 hash, never by 'unsafe-inline'."""
    import base64
    import hashlib

    script_src = ["'self'"] + [
        "'sha256-" + base64.b64encode(hashlib.sha256(b).digest()).decode() + "'" for b in inline_scripts
    ]
    return "; ".join(
        [
            "default-src 'self'",
            "script-src " + " ".join(script_src),
            # KEPT 'unsafe-inline' (docs only): Swagger UI renders inline style attributes/elements.
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data:",
            "font-src 'self' data:",
            "connect-src 'self'",
            "worker-src 'self' blob:",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ]
    )


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        path = request.url.path
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
        if path == "/docs" or path.startswith("/docs/") or path == "/redoc":
            ctype = (response.headers.get("content-type") or "").lower()
            inline: list[bytes] = []
            if ctype.startswith("text/html") and hasattr(response, "body_iterator"):
                chunks = [c async for c in response.body_iterator]
                body = b"".join(c if isinstance(c, bytes) else str(c).encode() for c in chunks)
                inline = [m.group(1) for m in _INLINE_SCRIPT_RE.finditer(body)]
                rebuilt = Response(content=body, status_code=response.status_code)
                rebuilt.raw_headers = list(response.raw_headers)
                response = rebuilt
            csp = _docs_csp(inline)
        elif _REPORT_VIEW_RE.match(path):
            csp = REPORT_CSP
        else:
            csp = APP_CSP
        response.headers.setdefault("Content-Security-Policy", csp)
        # F-21: authenticated/dynamic responses must not be stored by browsers or shared caches.
        if not path.startswith(_CACHEABLE_PREFIXES):
            response.headers.setdefault("Cache-Control", NO_STORE)
            response.headers.setdefault("Pragma", "no-cache")
        if _hsts_enabled():  # SEC-002: only when the site is served over HTTPS
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter: RateLimiter | None = None):
        super().__init__(app)
        self.limiter = limiter or RateLimiter()

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path.startswith("/api/"):
            auth = request.headers.get("authorization") or ""
            if auth.lower().startswith("bearer "):
                key = f"key:{auth[7:15]}"
            else:
                client = request.client.host if request.client else "unknown"
                key = f"ip:{client}"
            if not self.limiter.allow(key):
                return JSONResponse({"detail": "rate limit exceeded"}, status_code=429)
        return await call_next(request)


# ---------------------------------------------------------------- OBS-002 request correlation

REQUEST_ID: ContextVar[str | None] = ContextVar("attestra_request_id", default=None)
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def current_request_id() -> str | None:
    return REQUEST_ID.get()


class RequestIdMiddleware:
    """Accept a well-formed ``X-Request-ID`` (e.g. from the ALB/ingress) or mint one; echo it back.

    The id is kept in a contextvar so JSON logs carry ``request_id``. Pure ASGI (no body buffering).
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        incoming = ""
        for k, v in scope.get("headers") or []:
            if k == b"x-request-id":
                incoming = v.decode("latin-1").strip()
                break
        rid = incoming if _REQUEST_ID_RE.match(incoming or "") else uuid.uuid4().hex
        token = REQUEST_ID.set(rid)

        async def _send(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"x-request-id"]
                headers.append((b"x-request-id", rid.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, _send)
        finally:
            REQUEST_ID.reset(token)


# ---------------------------------------------------------------- SEC-004 request body cap


def max_request_bytes() -> int:
    """Upper bound for any request body (``ATTESTRA_MAX_REQUEST_BYTES``, default 64 MiB)."""
    try:
        return max(1024, int(os.environ.get("ATTESTRA_MAX_REQUEST_BYTES", str(64 * 1024 * 1024))))
    except ValueError:
        return 64 * 1024 * 1024


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Reject oversized bodies before the endpoint buffers them in memory (413).

    Checks ``Content-Length`` up front and also counts streamed (chunked) bytes, so a missing or
    false length header cannot bypass the cap. Per-endpoint limits (evidence size, etc.) still apply.
    """

    def __init__(self, app, limit: int | None = None):
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self.limit or max_request_bytes()
        for k, v in scope.get("headers") or []:
            if k == b"content-length":
                try:
                    if int(v) > limit:
                        return await _send_413(send)
                except ValueError:
                    return await _send_413(send, status=400, detail="invalid content-length")
                break
        seen = 0
        started = False

        async def _receive():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    raise _BodyTooLarge
            return message

        async def _send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, _receive, _send)
        except _BodyTooLarge:
            if not started:
                await _send_413(send)


async def _send_413(send, *, status: int = 413, detail: str = "request body too large") -> None:
    import json

    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


def enforce_scan_rate(limiter: RateLimiter, key: str) -> None:
    if not limiter.allow(f"scan:{key}"):
        from attestra.services import ServiceError

        raise ServiceError("scan rate limit exceeded")
