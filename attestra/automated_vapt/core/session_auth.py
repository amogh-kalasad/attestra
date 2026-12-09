"""Login-profile session headers for automated VAPT HTTP capture (T01).

Same material the ZAP/Nuclei scans inject (``attestra.auth_web.scan_auth``): the profile's
auth header/cookie, its non-secret Extra Headers and its encrypted Extra Cookies. Values are
kept in memory only, never written to disk or logged; callers get ``redact_values`` to scrub
any echo from captured evidence.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

# @lat: [[runner#Authenticated scan wiring#Mid-scan session guard]]

_AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-auth-token",
        "x-access-token",
        "x-api-key",
    }
)

_TRUE = ("1", "true", "yes", "on")

# ensure_alive note when ATTESTRA_AUTH_MIDSCAN_REQUIRED is on but no guard is available.
MIDSCAN_GUARD_REQUIRED_NOTE = "mid-scan guard required but unavailable"
SKIP_REASON_MIDSCAN_GUARD_REQUIRED = "midscan_guard_required"


def midscan_required() -> bool:
    """``ATTESTRA_AUTH_MIDSCAN_REQUIRED``; unset/false keeps unguarded sessions assumed alive."""
    raw = os.environ.get("ATTESTRA_AUTH_MIDSCAN_REQUIRED", "").strip().lower()
    return raw in _TRUE


def _non_auth_header_map(headers: dict[str, str] | list[tuple[str, str]] | None) -> dict[str, str]:
    """Keep Extra Headers (WAF bypass, portal host, UA); drop auth credentials."""
    if not headers:
        return {}
    items = headers.items() if isinstance(headers, dict) else headers
    return {str(k): str(v) for k, v in items if str(k).lower() not in _AUTH_HEADER_NAMES}



@dataclass
class SessionAuth:
    profile_id: int | None = None
    status: str = "none"  # none | ready | failed
    note: str = ""
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    # Profile Extra Headers that are not credentials; sent even on unauthenticated probes.
    non_auth_headers: dict[str, str] = field(default_factory=dict, repr=False)
    redact_values: tuple[str, ...] = field(default=(), repr=False)
    # Mid-scan guard (attestra.auth_web.session_guard.SessionGuard) or None when no verify
    # path exists. Holds secret closures; never serialised.
    guard: Any = field(default=None, repr=False)
    cfg: dict[str, Any] = field(default_factory=dict, repr=False)
    # Origin (scheme://host[:port]) of the profile's refresh_url; no path, no secrets.
    refresh_origin: str = ""
    # Extra origins allowed to receive the session headers (the resolved API base origin).
    extra_origins: tuple[str, ...] = ()

    def allow_origin(self, url: str) -> None:
        """Also send session headers to ``url``'s origin (resolved API base for this run)."""
        o = _origin(url)
        if o[1] and o not in self.extra_origins:
            self.extra_origins = tuple(self.extra_origins) + (o,)

    @property
    def injected_names(self) -> list[str]:
        return sorted(self.headers.keys())

    def public(self) -> dict[str, Any]:
        """Value-free summary safe for result_json / reports."""
        out = {
            "profile_id": self.profile_id,
            "status": self.status,
            "note": self.note[:300],
            "injected": self.injected_names,
        }
        if self.guard is not None and hasattr(self.guard, "public"):
            g = self.guard.public()
            out["midscan"] = {k: g.get(k) for k in ("enabled", "status", "checks", "relogins", "failed_relogins", "lost_reason")}
        if self.status == "ready":
            guard_ok = self.guard is not None and bool(getattr(self.guard, "enabled", False))
            out["auth_assurance"] = "midscan" if guard_ok else "unguarded"
        return out

    def adopt_guard_material(self) -> None:
        """Copy the guard's (possibly re-logged-in) session onto this object."""
        if self.guard is None:
            return
        from attestra.auth_web import scan_auth as sa

        self.headers = sa.all_request_headers(dict(self.guard.headers), dict(self.guard.cookies))
        extra = tuple(getattr(self.guard, "redact_values", ()) or ())
        self.redact_values = tuple(sorted(set(self.redact_values) | set(extra), key=len, reverse=True))

    def ensure_alive(self) -> tuple[bool, str]:
        """Liveness check + bounded re-login via the guard. ``(False, reason)`` → status ``lost``.

        Without a guard (no verify path / mid-scan disabled) the session is assumed alive unless
        ``ATTESTRA_AUTH_MIDSCAN_REQUIRED`` is set (opt-in strict).
        """
        if self.status != "ready":
            return self.status == "none", self.note
        if self.guard is None or not getattr(self.guard, "enabled", False):
            if midscan_required():
                self.status = "lost"
                self.note = MIDSCAN_GUARD_REQUIRED_NOTE
                self.headers = {}
                return False, MIDSCAN_GUARD_REQUIRED_NOTE
            return True, "no mid-scan guard"
        ok, note = self.guard.check_and_recover()
        if ok:
            if getattr(self.guard, "relogins", 0):
                self.adopt_guard_material()
            return True, note
        self.status = "lost"
        self.note = self.guard.note() or note
        self.headers = {}
        return False, self.note

    def headers_for(self, url: str, root: str) -> dict[str, str]:
        """Session headers only for the target origin (never another host)."""
        if self.status != "ready" or not self.headers:
            return {}
        o = _origin(url)
        if o != _origin(root) and o not in self.extra_origins:
            return {}
        return dict(self.headers)

    def extra_headers_for(self, url: str, root: str) -> dict[str, str]:
        """Non-auth Extra Headers for the target or allowed API origin.

        Unlike ``headers_for``, this stays available when auth is stripped (and even
        when the session is not ``ready``, if extras were parsed). Never includes
        Authorization / Cookie.
        """
        extras = dict(self.non_auth_headers) or _non_auth_header_map(self.headers)
        if not extras:
            return {}
        o = _origin(url)
        if o != _origin(root) and o not in self.extra_origins:
            return {}
        return extras

    def scrub(self, text: str) -> str:
        out = text or ""
        for v in self.redact_values:
            if v and v in out:
                out = out.replace(v, "[REDACTED]")
        return out


def _origin(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    scheme = (p.scheme or "").lower()
    try:
        port = p.port or (443 if scheme == "https" else 80)
    except ValueError:
        port = -1
    return scheme, (p.hostname or "").lower(), port


def load_session_auth(
    s: Any,
    *,
    profile_id: int | None,
    engagement_id: int,
    target_url: str,
    verify: bool = True,
    login_probe: Any | None = None,
    http_post: Any | None = None,
) -> SessionAuth:
    """Build session headers from an AuthCredentialProfile. Never raises; failures -> status=failed."""
    if not profile_id:
        return SessionAuth(status="none", note="no login profile; unauthenticated capture")
    from attestra.auth_web import extra_cookies as xc
    from attestra.auth_web import extra_headers as xh
    from attestra.auth_web import scan_auth as sa

    out = SessionAuth(profile_id=int(profile_id), status="failed")
    try:
        profile = sa.load_profile_for_run(s, SimpleNamespace(auth_profile_id=profile_id, engagement_id=engagement_id))
        if profile is None:
            out.note = "login profile not found"
            return out
        method = (profile.method or "").strip().lower()
        if method in ("", "none"):
            out.status, out.note = "none", "profile method=none; unauthenticated capture"
            return out
        if method == "sso_bootstrap":
            out.note = "sso_bootstrap cannot be automated"
            return out
        from attestra import credentials

        ref = (profile.secret_ref or "").strip()
        if not ref:
            out.note = "login profile has no stored secret"
            return out
        secret = credentials.get_secret(ref)
        cfg = sa._profile_cfg(profile)
        try:
            from attestra.automated_vapt.core.api_base import origin_of as _origin_of

            out.refresh_origin = _origin_of(str(cfg.get("refresh_url") or ""))
        except Exception:  # noqa: BLE001 - optional hint only
            out.refresh_origin = ""
        extra = xh.parse_extra_headers(
            getattr(profile, "extra_headers", "") or "", own_header_name=xh.own_header_name(method, cfg)
        )
        out.non_auth_headers = _non_auth_header_map(extra)
        extra_cookies = sa._load_extra_cookies(profile, method, cfg)
        allowed = sa._allowed_hosts(profile, target_url)
        if http_post is None:
            http_post = sa.live_http_post(allowed, extra_headers=extra, extra_cookies=extra_cookies)
        http_request = sa.live_refresh_http(allowed, extra_headers=extra)
        if login_probe is None:
            login_probe = sa.live_login_probe(allowed)
        headers, cookies, note = sa.session_material(method, cfg, secret, http_post=http_post)
        if not headers and not cookies:
            out.note = "no session header or cookie could be prepared"
            return out
        cookies = xc.merge_cookies(cookies, extra_cookies)
        out.redact_values = sa._redaction_values(secret, headers, cookies, extra_values=[v for _, v in extra_cookies])
        headers = xh.merge_extra_headers(headers, extra)
        if verify:
            ok, vnote = sa.verify_logged_in(cfg, headers, cookies, login_probe=login_probe)
            if not ok:
                out.note = vnote
                return out
            note = f"{note}; {vnote}"
        out.headers = sa.all_request_headers(headers, cookies)
        out.status = "ready"
        out.note = note
        out.cfg = {k: v for k, v in cfg.items() if k in ("verify_url", "success_url", "login_url", "logged_out_indicator", "logged_in_indicator")}
        out.cfg["role_name"] = str(getattr(profile, "role_name", "") or "")[:100]  # non-secret; T19 role comparison
        if verify:
            from attestra.auth_web import session_guard as sg

            out.guard = sg.build_guard(
                method=method, cfg=cfg, secret=secret, headers=headers, cookies=cookies,
                http_post=http_post, login_probe=login_probe,
                extra_headers=extra, extra_cookies=extra_cookies, redact_values=out.redact_values,
                http_request=http_request,
            )
        return out
    except Exception as exc:  # noqa: BLE001 - value-free reason only
        out.status = "failed"
        out.note = f"login profile could not be loaded: {type(exc).__name__}"
        msg = str(exc)
        if isinstance(exc, sa.ScanAuthError) and msg and not any(v and v in msg for v in out.redact_values):
            out.note = msg[:200]
        out.headers = {}
        return out


def sesslife_active_env() -> bool:
    """``ATTESTRA_SESSLIFE_ACTIVE``; when set, secondary profile may supply disposable SESSLIFE creds."""
    raw = os.environ.get("ATTESTRA_SESSLIFE_ACTIVE", "").strip().lower()
    return raw in _TRUE


def build_lifecycle_disposable(
    s: Any,
    *,
    profile_id: int | None,
    engagement_id: int,
    target_url: str = "",
) -> tuple[dict[str, str] | None, str]:
    """Build in-memory disposable login material for SESSLIFE active mode.

    Returns ``(dict_or_None, skip_reason)``. The dict holds username/password and URLs for
    the session_lifecycle worker; never log or persist the password. Missing profile,
    login_url, or secret → ``(None, reason)`` so SESSLIFE stays passive.
    """
    if not profile_id:
        return None, "no lifecycle auth profile"
    try:
        from attestra.auth_web import scan_auth as sa
        from attestra import credentials

        profile = sa.load_profile_for_run(
            s, SimpleNamespace(auth_profile_id=int(profile_id), engagement_id=engagement_id)
        )
        if profile is None:
            return None, "lifecycle auth profile not found"
        method = (getattr(profile, "method", None) or "").strip().lower()
        if method in ("", "none", "sso_bootstrap"):
            return None, f"lifecycle profile method={method or 'none'} cannot drive active SESSLIFE"
        cfg = sa._profile_cfg(profile)
        login_url = str(cfg.get("login_url") or getattr(profile, "login_url", "") or "").strip()
        if not login_url:
            return None, "lifecycle profile missing login_url"
        ref = (getattr(profile, "secret_ref", None) or "").strip()
        if not ref:
            return None, "lifecycle profile has no stored secret"
        password = credentials.get_secret(ref)
        if not password:
            return None, "lifecycle profile secret empty"
        username = str(cfg.get("username") or "").strip()
        if not username:
            username = str(getattr(profile, "label", "") or "").strip()
        if not username:
            return None, "lifecycle profile missing username"
        user_field, pass_field = sa._login_fields(cfg, "form")
        logout_url = str(cfg.get("logout_url") or "").strip() or "/logout"
        protected = str(
            cfg.get("protected_path")
            or cfg.get("verify_url")
            or cfg.get("success_url")
            or ""
        ).strip()
        if protected and protected.lower().startswith(("http://", "https://")):
            protected_path = urlsplit(protected).path or "/app"
        else:
            protected_path = protected or "/app"
        out = {
            "username": username,
            "password": str(password),
            "login_url": login_url,
            "logout_url": logout_url,
            "protected_path": protected_path,
            "username_field": str(user_field or "username"),
            "password_field": str(pass_field or "password"),
            "profile_label": str(getattr(profile, "label", "") or "")[:100],
        }
        # target_url kept for callers that want absolute URLs later; unused here.
        _ = target_url
        return out, ""
    except Exception as exc:  # noqa: BLE001 - value-free skip only
        return None, f"lifecycle disposable unavailable: {type(exc).__name__}"
