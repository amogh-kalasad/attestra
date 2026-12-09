"""Screenshot capture policy: scope, SSRF and sensitive selectors (Sprint 4, docx 5.1).

Used by [[attestra/proof/screenshots.py#capture_finding_screenshot]] before any browser
navigation, and by [[attestra/proof/playwright_capture.py]] for redirect checks and DOM
masking. Reuses, does not duplicate:

* [[attestra/runner/authorization.py#scope_for_engagement]] and ``authorize_target``
  (signed-authorization environments, asset allow-list, ScopeRule deny rules / URL
  exclusions, owner-confirmed private hosts);
* [[attestra/auth_web/scope.py]] ``CrawlScope`` (SSRF guards, DNS pinning checks, redirect
  validation) for the browser's final URL.

Configuration (environment):

* ``ATTESTRA_SCREENSHOT_SENSITIVE_SELECTORS``: extra CSS selectors to mask before capture,
  comma or newline separated. Added to :data:`DEFAULT_SENSITIVE_SELECTORS`.
* ``ATTESTRA_SCREENSHOT_DISABLED_ENGAGEMENTS``: comma list of engagement ids whose customer
  evidence policy forbids screenshots (recorded as capture not applicable).
"""
# @lat: [[architecture#Authenticated website testing]]

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

DEFAULT_SENSITIVE_SELECTORS: tuple[str, ...] = (
    "input[type=password]",
    "input[name*=password i]",
    "input[name*=passwd i]",
    "input[name*=secret i]",
    "input[name*=token i]",
    "input[name*=api_key i]",
    "input[name*=apikey i]",
    "input[name*=otp i]",
    "input[autocomplete=current-password]",
    "input[autocomplete=new-password]",
    "input[autocomplete=one-time-code]",
    "input[autocomplete^=cc-]",
    "input[name*=card i]",
    "input[name*=cvv i]",
    "input[name*=ssn i]",
    "input[name*=aadhaar i]",
    "input[type=email]",
    "input[type=tel]",
    "[data-sensitive]",
    "[data-attestra-redact]",
)


def sensitive_selectors() -> list[str]:
    """Default selectors plus ``ATTESTRA_SCREENSHOT_SENSITIVE_SELECTORS`` (deduplicated)."""
    raw = os.environ.get("ATTESTRA_SCREENSHOT_SENSITIVE_SELECTORS") or ""
    extra = [p.strip() for chunk in raw.splitlines() for p in chunk.split(",") if p.strip()]
    out: list[str] = []
    for sel in (*DEFAULT_SENSITIVE_SELECTORS, *extra):
        if sel not in out and len(sel) <= 200:
            out.append(sel)
    return out


def screenshots_disabled_for(engagement_id: int | None) -> bool:
    raw = os.environ.get("ATTESTRA_SCREENSHOT_DISABLED_ENGAGEMENTS") or ""
    ids = {p.strip() for p in raw.split(",") if p.strip()}
    return engagement_id is not None and str(engagement_id) in ids


@dataclass(frozen=True)
class CaptureDecision:
    allowed: bool
    reason: str = ""
    crawl_scope: Any = None  # attestra.auth_web.scope.CrawlScope for redirect checks
    not_applicable: bool = False


def decide_capture(s, finding, url: str) -> CaptureDecision:
    """May a browser navigate to ``url`` for this finding's screenshot?

    Refuses (no navigation) when the engagement has no valid authorization, the URL is
    outside the authorized assets or matches a deny rule / exclusion, or it fails the
    SSRF / private-network policy. Reasons are value-free (no query strings).
    """
    from attestra.auth_web.scope import CrawlScope, ScopeError, assert_url_shape, origin_of
    from attestra.runner.authorization import AuthorizationError, authorize_target, scope_for_engagement

    eid = getattr(finding, "engagement_id", None)
    if screenshots_disabled_for(eid):
        return CaptureDecision(False, "customer evidence policy: screenshots disabled for this engagement",
                               not_applicable=True)
    safe = _safe_url(url)
    try:
        assert_url_shape(url)
        scope = scope_for_engagement(s, int(eid))
        authorize_target(scope, url, "url")
    except (AuthorizationError, ScopeError) as exc:
        return CaptureDecision(False, f"out of scope, not captured: {safe}: {_short(exc)}")
    except Exception as exc:  # noqa: BLE001 - unknown scope state: refuse, never navigate
        return CaptureDecision(False, f"scope could not be verified, not captured: {type(exc).__name__}")
    host = (urlsplit(url).hostname or "").lower()
    origins = set()
    prefixes = []
    for u in scope.allowed_urls:
        if (urlsplit(u).hostname or "").lower() != host:
            continue
        try:
            origins.add(origin_of(u))
        except ScopeError:
            continue
        p = urlsplit(u).path or "/"
        prefixes.append(p if p.endswith("/") else p + "/")
    if not origins:
        try:
            origins.add(origin_of(url))
        except ScopeError as exc:
            return CaptureDecision(False, f"out of scope, not captured: {safe}: {_short(exc)}")
        prefixes = ["/"]
    crawl = CrawlScope(
        allowed_origins=frozenset(origins),
        allowed_path_prefixes=tuple(prefixes) or ("/",),
        allow_private=bool(scope.allow_private and host in scope.private_ok_hosts),
        private_ok_hosts=frozenset(h for h in scope.private_ok_hosts if h == host),
    )
    return CaptureDecision(True, "", crawl)


def _safe_url(url: str) -> str:
    p = urlsplit((url or "").strip())
    return f"{p.scheme}://{p.hostname or ''}{p.path or ''}"[:200]


def _short(exc: Exception) -> str:
    return str(exc).split("?", 1)[0][:200]
