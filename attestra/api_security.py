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


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path in ("/docs", "/redoc"):
            # API docs pages load Swagger UI / ReDoc from the jsDelivr CDN.
            csp = (
                "default-src 'self'; img-src 'self' data: https://fastapi.tiangolo.com; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "worker-src blob:; frame-ancestors 'none'"
            )
        else:
            csp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        response.headers.setdefault("Content-Security-Policy", csp)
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
