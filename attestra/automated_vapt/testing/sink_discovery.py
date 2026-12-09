"""Discover write/upload sinks from engagement capture inventory.

XSSSTORE and UPLOAD prefer inventory-backed sinks over hardcoded lab paths so
real targets without ``/api/comments`` or ``/api/upload`` are not false-PASSED.
Never returns secrets; paths and methods only.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from attestra.automated_vapt.testing._http import absolute

# @lat: [[architecture#Elite automated security testing#Sink discovery]]

KIND_STORED_XSS = "stored_xss"
KIND_UPLOAD = "upload"

SOURCE_DISCOVERED = "discovered"
SOURCE_LAB_DEFAULT = "lab_default"

MAX_SINKS = 3

SKIP_NO_STORED_XSS_SINK = "no_stored_xss_sink"
SKIP_NO_UPLOAD_ENDPOINT = "no_upload_endpoint"

LAB_COMMENT_WRITE = "/api/comments"
LAB_COMMENT_READ = "/guestbook"
LAB_UPLOAD = "/api/upload"

_STORED_WRITE_RE = re.compile(
    r"(?i)(comment|guestbook|feedback|message|post|review)s?"
)
_STORED_READ_RE = re.compile(
    r"(?i)(guestbook|comments?|feedback|messages?|posts?|reviews?)"
)
_UPLOAD_RE = re.compile(r"(?i)(upload|multipart|file|attachment)s?")

_BODY_FIELD_PREFERENCE = (
    "text",
    "comment",
    "message",
    "body",
    "content",
    "feedback",
    "review",
    "post",
    "description",
)

_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})

_READ_COMPANIONS: dict[str, str] = {
    "/api/comments": "/guestbook",
    "/api/comment": "/guestbook",
    "/api/feedback": "/feedback",
    "/api/messages": "/messages",
    "/api/message": "/messages",
    "/api/posts": "/posts",
    "/api/post": "/posts",
    "/api/reviews": "/reviews",
    "/api/review": "/reviews",
}


@dataclass(frozen=True)
class SinkCandidate:
    """One write (and optional read) endpoint to probe."""

    kind: str
    write_url: str
    method: str = "POST"
    read_url: str | None = None
    body_field: str = "text"
    source: str = SOURCE_DISCOVERED
    path: str = ""


@dataclass
class SinkDiscoveryResult:
    """Resolved sinks plus inventory paths considered (no secrets)."""

    sinks: list[SinkCandidate] = field(default_factory=list)
    sink_source: str = SOURCE_LAB_DEFAULT
    inventory_paths: list[str] = field(default_factory=list)

    @property
    def paths(self) -> list[str]:
        return [s.path or _path_of(s.write_url) for s in self.sinks]


def _path_of(url: str) -> str:
    try:
        p = urlsplit(url)
        return p.path or url
    except Exception:  # noqa: BLE001
        return url


def _norm_path(path: str) -> str:
    p = (path or "").strip()
    if not p:
        return ""
    if p.startswith("http://") or p.startswith("https://"):
        return _path_of(p)
    if not p.startswith("/"):
        p = "/" + p
    return p.split("?", 1)[0] or "/"


def _ctx_extra(ctx: Any | None) -> dict[str, Any]:
    if ctx is None:
        return {}
    return getattr(ctx, "extra", None) or {}


def _api_root(base_url: str, extra: dict[str, Any]) -> str:
    return str(extra.get("_api_base_url") or base_url or "").rstrip("/") or base_url


def _absolute_url(base_url: str, url_or_path: str) -> str:
    raw = (url_or_path or "").strip()
    if not raw:
        return ""
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw.split("#", 1)[0]
    return absolute(base_url, raw)


def _dedupe_key(url: str, method: str = "POST") -> str:
    try:
        parts = urlsplit(url)
        clean = urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/") or "/", "", ""))
    except Exception:  # noqa: BLE001
        clean = url.rstrip("/")
    return f"{method.upper()}|{clean.lower()}"


def _json_body_field(body: str) -> str | None:
    try:
        data = json.loads(body or "")
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    keys = {str(k).lower(): str(k) for k in data}
    for pref in _BODY_FIELD_PREFERENCE:
        if pref in keys:
            return keys[pref]
    for k, orig in keys.items():
        if any(p in k for p in _BODY_FIELD_PREFERENCE):
            return orig
    return None


def _iter_js_endpoints(extra: dict[str, Any]) -> list[dict[str, Any]]:
    js = extra.get("_js_api") or {}
    raw = js.get("endpoints_list") or []
    out: list[dict[str, Any]] = []
    for ep in raw:
        if isinstance(ep, dict):
            out.append(ep)
        else:
            path = getattr(ep, "path", "") or ""
            methods = getattr(ep, "methods", None) or set()
            if hasattr(methods, "__iter__") and not isinstance(methods, (str, bytes)):
                methods = sorted({str(m).upper() for m in methods})
            else:
                methods = []
            out.append({"path": path, "methods": methods})
    return out


def _inventory_urls(base_url: str, extra: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (absolute_url, path) from capture + JS + write-body inventory."""
    root = _api_root(base_url, extra)
    seen: set[str] = set()
    out: list[tuple[str, str]] = []

    def add(url_or_path: str) -> None:
        path = _norm_path(url_or_path)
        if not path or path in seen:
            return
        # Prefer API root for /api paths; otherwise target base.
        base = root if path.startswith("/api") else base_url
        full = _absolute_url(base, path if url_or_path.startswith("/") or "://" not in url_or_path else url_or_path)
        if not full:
            return
        seen.add(path)
        out.append((full, path))

    for u in list(extra.get("_capture_api_urls") or []) + list(extra.get("_capture_urls") or []):
        add(str(u))
    for ep in _iter_js_endpoints(extra):
        path = str(ep.get("path") or "")
        if path:
            add(path)
    for item in list(extra.get("_write_captures") or []) + list(extra.get("_write_bodies") or []):
        if isinstance(item, dict) and item.get("url"):
            add(str(item["url"]))
    return out


def _write_capture_rows(extra: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in list(extra.get("_write_captures") or []) + list(extra.get("_write_bodies") or []):
        if isinstance(item, dict) and item.get("url"):
            rows.append(item)
    return rows


def _pick_read_url(
    base_url: str,
    write_url: str,
    write_path: str,
    inventory: list[tuple[str, str]],
) -> str:
    companion = _READ_COMPANIONS.get(write_path.rstrip("/") or write_path)
    if companion:
        return _absolute_url(base_url, companion)
    # Prefer inventory pages that look like comment/guestbook readers.
    for full, path in inventory:
        if path == write_path:
            continue
        if _STORED_READ_RE.search(path) and not path.startswith("/api/"):
            return full
    for full, path in inventory:
        if path != write_path and _STORED_READ_RE.search(path):
            return full
    # Same-path GET list endpoints sometimes reflect stored content.
    return write_url


def discover_stored_xss_sinks(
    base_url: str,
    ctx: Any | None = None,
    *,
    max_sinks: int = MAX_SINKS,
) -> SinkDiscoveryResult:
    """Find comment/guestbook-like write sinks; empty when nothing matches."""
    extra = _ctx_extra(ctx)
    inventory = _inventory_urls(base_url, extra)
    inventory_paths = [p for _, p in inventory]
    candidates: list[SinkCandidate] = []
    seen: set[str] = set()

    def push(
        write_url: str,
        *,
        path: str,
        method: str = "POST",
        body_field: str = "text",
        read_url: str | None = None,
    ) -> None:
        key = _dedupe_key(write_url, method)
        if key in seen or len(candidates) >= max_sinks:
            return
        if not _STORED_WRITE_RE.search(path):
            return
        seen.add(key)
        read = read_url or _pick_read_url(base_url, write_url, path, inventory)
        candidates.append(
            SinkCandidate(
                kind=KIND_STORED_XSS,
                write_url=write_url,
                method=method.upper(),
                read_url=read,
                body_field=body_field or "text",
                source=SOURCE_DISCOVERED,
                path=path,
            )
        )

    for row in _write_capture_rows(extra):
        method = str(row.get("method") or "POST").upper()
        if method not in _WRITE_METHODS:
            continue
        url = _absolute_url(_api_root(base_url, extra), str(row.get("url") or ""))
        path = _norm_path(url)
        field = _json_body_field(str(row.get("body") or row.get("request_body") or "")) or "text"
        push(url, path=path, method=method, body_field=field)

    for ep in _iter_js_endpoints(extra):
        path = _norm_path(str(ep.get("path") or ""))
        methods = {str(m).upper() for m in (ep.get("methods") or [])}
        write_methods = sorted(methods & _WRITE_METHODS) or (
            ["POST"] if _STORED_WRITE_RE.search(path) else []
        )
        for method in write_methods:
            url = _absolute_url(_api_root(base_url, extra), path)
            push(url, path=path, method=method)

    for full, path in inventory:
        if _STORED_WRITE_RE.search(path) and (
            path.startswith("/api/") or "comment" in path.lower() or "feedback" in path.lower()
        ):
            push(full, path=path, method="POST")

    return SinkDiscoveryResult(
        sinks=candidates[:max_sinks],
        sink_source=SOURCE_DISCOVERED if candidates else SOURCE_LAB_DEFAULT,
        inventory_paths=inventory_paths[:40],
    )


def discover_upload_sinks(
    base_url: str,
    ctx: Any | None = None,
    *,
    max_sinks: int = MAX_SINKS,
) -> SinkDiscoveryResult:
    """Find upload/multipart/file/attachment sinks; empty when nothing matches."""
    extra = _ctx_extra(ctx)
    inventory = _inventory_urls(base_url, extra)
    inventory_paths = [p for _, p in inventory]
    candidates: list[SinkCandidate] = []
    seen: set[str] = set()

    def push(write_url: str, *, path: str, method: str = "POST") -> None:
        key = _dedupe_key(write_url, method)
        if key in seen or len(candidates) >= max_sinks:
            return
        if not _UPLOAD_RE.search(path):
            return
        seen.add(key)
        candidates.append(
            SinkCandidate(
                kind=KIND_UPLOAD,
                write_url=write_url,
                method=method.upper(),
                source=SOURCE_DISCOVERED,
                path=path,
            )
        )

    for row in _write_capture_rows(extra):
        method = str(row.get("method") or "POST").upper()
        if method not in _WRITE_METHODS:
            continue
        url = _absolute_url(_api_root(base_url, extra), str(row.get("url") or ""))
        path = _norm_path(url)
        ct = str(row.get("content_type") or "").lower()
        if "multipart" in ct or _UPLOAD_RE.search(path):
            push(url, path=path, method=method)

    for ep in _iter_js_endpoints(extra):
        path = _norm_path(str(ep.get("path") or ""))
        methods = {str(m).upper() for m in (ep.get("methods") or [])}
        write_methods = sorted(methods & _WRITE_METHODS) or (
            ["POST"] if _UPLOAD_RE.search(path) else []
        )
        for method in write_methods:
            url = _absolute_url(_api_root(base_url, extra), path)
            push(url, path=path, method=method)

    for full, path in inventory:
        if _UPLOAD_RE.search(path):
            push(full, path=path, method="POST")

    return SinkDiscoveryResult(
        sinks=candidates[:max_sinks],
        sink_source=SOURCE_DISCOVERED if candidates else SOURCE_LAB_DEFAULT,
        inventory_paths=inventory_paths[:40],
    )


def lab_stored_xss_sink(base_url: str) -> SinkCandidate:
    return SinkCandidate(
        kind=KIND_STORED_XSS,
        write_url=_absolute_url(base_url, LAB_COMMENT_WRITE),
        method="POST",
        read_url=_absolute_url(base_url, LAB_COMMENT_READ),
        body_field="text",
        source=SOURCE_LAB_DEFAULT,
        path=LAB_COMMENT_WRITE,
    )


def lab_upload_sink(base_url: str) -> SinkCandidate:
    return SinkCandidate(
        kind=KIND_UPLOAD,
        write_url=_absolute_url(base_url, LAB_UPLOAD),
        method="POST",
        source=SOURCE_LAB_DEFAULT,
        path=LAB_UPLOAD,
    )


def resolve_sinks(
    base_url: str,
    ctx: Any | None,
    *,
    kind: str,
    max_sinks: int = MAX_SINKS,
) -> SinkDiscoveryResult:
    """Prefer discovered sinks; fall back to lab defaults when inventory is empty."""
    if kind == KIND_UPLOAD:
        discovered = discover_upload_sinks(base_url, ctx, max_sinks=max_sinks)
        lab = lab_upload_sink(base_url)
    else:
        discovered = discover_stored_xss_sinks(base_url, ctx, max_sinks=max_sinks)
        lab = lab_stored_xss_sink(base_url)

    if discovered.sinks:
        return discovered

    return SinkDiscoveryResult(
        sinks=[lab],
        sink_source=SOURCE_LAB_DEFAULT,
        inventory_paths=discovered.inventory_paths,
    )


def is_missing_endpoint_status(status: int) -> bool:
    """404/405 mean the route is absent or method-not-allowed — not a security pass."""
    return int(status or 0) in (404, 405)
