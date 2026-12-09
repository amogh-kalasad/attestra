"""Wire per-target authentication profiles into the scanners (ZAP, Nuclei).

This is the glue that turns an :class:`AuthCredentialProfile` + its stored secret
into concrete session material (request headers / cookies) and the per-tool
artifacts the adapters consume:

* **ZAP** — a mounted *hook* file (``--hook``) that installs a Replacer rule on
  ``zap_started`` so every request (baseline spider, passive and active scan)
  carries the session header/cookie. For ``form`` profiles we additionally keep
  the native ZAP form-auth context as a fallback.
* **Nuclei** — a mounted *secret file* (``-sf``, authx ``static`` headers) so the
  session header/cookie rides on every probe without ever hitting ``argv``.

Secrets never touch ``argv``, ScanRun rows, audit details, or logs. They live
only inside restrictive (0600) files in a per-scan *secret directory* created with
:func:`new_secret_dir` OUTSIDE ``data/raw`` (default: the OS temp dir under
``attestra-auth-secrets``; override with ``ATTESTRA_AUTH_SECRET_DIR``). The scanner
container gets that directory as a separate read-only mount, and
:meth:`ScanAuthPlan.cleanup` deletes it when the scan ends (success, failure,
timeout, cancel, Stop Worker). :func:`sweep_leftover_secrets` removes anything a
crashed worker left behind (run on worker start).

Supported methods (``AuthCredentialProfile.method``):

* ``header``  — paste an ``Authorization`` (or named) header value. Works for
  bearer tokens, SSO, 2FA — anything that yields a long-lived header.
* ``cookie``  — paste a session cookie value (or a full ``Cookie:`` string).
* ``form``    — username + password form login; we POST the form, capture the
  session cookie, and inject it (falls back to ZAP's native form context).
  Token apps (SPA / JWT, e.g. OWASP Juice Shop): with ``login_body_format=json``
  the credentials are POSTed as JSON, and when the login sets NO cookie but the
  JSON reply carries a token (``token_json_path`` or auto-detected), the session
  becomes header auth (``Authorization: Bearer <token>`` by default), exactly
  like the ``header`` method. Mid-scan re-login simply repeats this login.
* ``otp``     — email one-time-passcode login via a test IMAP inbox
  (see :mod:`attestra.auth_web.otp`).
* ``none`` / ``sso_bootstrap`` — no injection (sso_bootstrap is reported blocked).
"""
# @lat: [[architecture#Authenticated website testing]]
# @lat: [[runner#Authenticated scan wiring]]

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from attestra.auth_web import extra_cookies as xc
from attestra.auth_web import extra_headers as xh
from attestra.auth_web import otp as otp_mod

_FILE_MODE = 0o600
_DIR_MODE = 0o700
# Legacy (pre-fix) name of the separate ZAP auth hook; ZAP accepts only ONE --hook, so the
# auth injection now lives in the crawl hook (attestra/runner/scanners/zap_crawl.py).
_HOOK_NAME = "attestra-zap-hooks.py"
_HOOK_DATA_NAME = "attestra-zap-hook-data.json"
_NUCLEI_SECRET_NAME = "attestra-nuclei-auth.yaml"
SECRET_DIR_ENV = "ATTESTRA_AUTH_SECRET_DIR"
_SECRET_DIR_DEFAULT = "attestra-auth-secrets"
# Every file name that has ever carried auth material inside data/raw/scan-*/ (swept on start).
LEGACY_SECRET_FILE_NAMES = (
    _HOOK_DATA_NAME,
    _NUCLEI_SECRET_NAME,
    _HOOK_NAME,
    "attestra-zap-hooks.cpython-311.pyc",
    "attestra-zap-auth.json",
    "attestra-zap-auth.yaml",
    "attestra-auth.context",
)
_USER_AGENT = "attestra-auth-web/0.1 (security testing)"
_FETCH_TIMEOUT_S = 10.0


class ScanAuthError(Exception):
    """Authentication material could not be prepared."""


@dataclass
class ScanAuthPlan:
    """Per-tool wiring + status for one authenticated scan.

    ``status`` is one of ``ready`` (inject + authenticated), ``skipped`` (no
    profile / method=none), ``blocked`` (sso_bootstrap), or ``error``.
    Secret-bearing material stays in mounted files, never on these fields.
    """

    status: str = "skipped"
    method: str = "none"
    profile_id: int | None = None
    profile_label: str = ""
    role_name: str = ""
    note: str = ""
    authenticated: bool = False
    # ZAP
    zap_auth_context_path: str | None = None
    zap_auth_opts: dict[str, Any] = field(default_factory=dict)
    # Nuclei
    nuclei_secret_file: str | None = None
    # non-secret diagnostic: header/cookie names only, never values
    injected_names: list[str] = field(default_factory=list)
    # Per-scan secret directory (outside data/raw); removed by cleanup().
    secret_dir: str | None = None
    # Secret values to mask in any scanner log we keep. Never rendered (repr=False).
    redact_values: tuple[str, ...] = field(default=(), repr=False)
    # Mid-scan session guard (attestra.auth_web.session_guard.SessionGuard); closures hold
    # the secret material, so the object itself is never persisted or rendered.
    guard: Any = field(default=None, repr=False)

    def zap_kwargs(self) -> dict[str, Any]:
        if not self.authenticated:
            return {}
        out = {
            "auth_context_path": self.zap_auth_context_path,
            "auth_opts": dict(self.zap_auth_opts),
            "redact_values": tuple(self.redact_values),
        }
        if self.guard is not None and getattr(self.guard, "enabled", False):
            out["session_guard"] = self.guard
        return out

    def nuclei_kwargs(self) -> dict[str, Any]:
        if not self.authenticated or not self.nuclei_secret_file:
            return {}
        out = {"auth_secret_file": self.nuclei_secret_file, "redact_values": tuple(self.redact_values)}
        if self.guard is not None and getattr(self.guard, "enabled", False):
            out["session_guard"] = self.guard
        return out

    def cleanup(self) -> bool:
        """Delete the per-scan secret directory. Idempotent; never raises."""
        path, self.secret_dir = self.secret_dir, None
        self.redact_values = ()
        self.guard = None  # drop the closures holding session material
        if not path:
            return False
        return remove_secret_dir(path)


# ------------------------------------------------------------- secret directory


def secret_root() -> Path:
    """Parent of all per-scan secret dirs (outside data/raw)."""
    raw = (os.environ.get(SECRET_DIR_ENV) or "").strip()
    return Path(raw) if raw else Path(tempfile.gettempdir()) / _SECRET_DIR_DEFAULT


def _ensure_not_under_raw(path: Path) -> None:
    try:
        from attestra import config

        raw = (config.DATA_DIR / "raw").resolve()
        path.resolve().relative_to(raw)
    except ValueError:
        return  # not under data/raw: good
    except Exception:  # noqa: BLE001 - config unavailable in odd test setups
        return
    raise ScanAuthError(f"{SECRET_DIR_ENV} must not point inside data/raw (scan artifacts)")


def new_secret_dir(run_id: int | str | None) -> Path:
    """Create a fresh 0700 directory for one scan's secret files."""
    root = secret_root()
    _ensure_not_under_raw(root)
    root.mkdir(parents=True, exist_ok=True)
    _chmod(root, _DIR_MODE)
    path = Path(tempfile.mkdtemp(prefix=f"scan-{run_id or 'x'}-", dir=str(root)))
    _chmod(path, _DIR_MODE)
    return path


def remove_secret_dir(path: Path | str, *, attempts: int = 5) -> bool:
    """Best-effort delete of a secret dir (retries: Docker may release the mount late on Windows)."""
    p = Path(path)
    for i in range(attempts):
        if not p.exists():
            return True
        # Truncate files first so nothing readable survives a partial rmtree.
        for f in p.rglob("*"):
            try:
                if f.is_file():
                    f.write_bytes(b"")
            except OSError:
                pass
        shutil.rmtree(p, ignore_errors=True)
        if not p.exists():
            return True
        time.sleep(0.2 * (i + 1))
    return not p.exists()


def purge_legacy_secret_files(out_dir: Path | str) -> list[str]:
    """Remove auth files older code wrote into a scan's raw dir. Returns removed names."""
    out = Path(out_dir)
    removed: list[str] = []
    for name in LEGACY_SECRET_FILE_NAMES:
        candidates = [out / name]
        if name.endswith(".pyc"):
            candidates.append(out / "__pycache__" / name)
        for f in candidates:
            try:
                if f.is_file():
                    f.write_bytes(b"")
                    f.unlink()
                    removed.append(str(f.relative_to(out)))
            except OSError:
                pass
    return removed


_SCAN_DIR_RE = re.compile(r"^scan-(\d+)(?:-|$)")


def sweep_leftover_secrets(
    raw_root: Path | str | None = None,
    *,
    active_run_ids: set[int] | frozenset[int] = frozenset(),
) -> list[str]:
    """Delete leaked auth files for scans that are NOT running.

    * ``data/raw/scan-<id>/`` — legacy secret file names (pre-fix leaks).
    * ``<secret_root>/scan-<id>-*`` — temp secret dirs a killed worker left behind.

    Returns the removed paths (relative names only; never file contents).
    """
    removed: list[str] = []
    if raw_root is None:
        from attestra import config

        raw_root = config.DATA_DIR / "raw"
    raw = Path(raw_root)
    if raw.is_dir():
        for d in raw.iterdir():
            m = _SCAN_DIR_RE.match(d.name)
            if not d.is_dir() or not m or int(m.group(1)) in active_run_ids:
                continue
            removed += [f"{d.name}/{n}" for n in purge_legacy_secret_files(d)]
    root = secret_root()
    if root.is_dir():
        for d in root.iterdir():
            m = _SCAN_DIR_RE.match(d.name)
            if not d.is_dir() or (m and int(m.group(1)) in active_run_ids):
                continue
            if remove_secret_dir(d):
                removed.append(f"{root.name}/{d.name}")
    return removed


# --------------------------------------------------------------- session material


def _mask_header_prefix(secret: str, cfg: dict[str, Any]) -> str:
    name = str(cfg.get("header_name") or cfg.get("name") or "Authorization").strip() or "Authorization"
    prefix = cfg.get("header_prefix")
    if prefix is None:
        prefix = "Bearer " if name.lower() == "authorization" and not secret.lower().startswith("bearer ") else ""
    prefix = str(prefix)
    value = f"{prefix}{secret}" if prefix and not secret.startswith(prefix) else secret
    return value


def session_material(
    method: str,
    cfg: dict[str, Any],
    secret: str,
    *,
    http_post: otp_mod.HttpPost | None = None,
    imap_search: otp_mod.ImapSearch | None = None,
) -> tuple[dict[str, str], dict[str, str], str]:
    """Return ``(headers, cookies, note)`` for the given auth method.

    ``headers`` are plain ``name: value`` request headers; ``cookies`` is a
    ``name: value`` map. For ``form``/``otp`` a live login is performed via the
    injected ``http_post`` (and ``imap_search`` for otp).
    """
    method = (method or "").strip().lower()
    secrets = otp_mod.parse_profile_secret(secret)

    if method == "header":
        name = str(cfg.get("header_name") or cfg.get("name") or "Authorization").strip() or "Authorization"
        value = _mask_header_prefix(secret, cfg)
        return {name: value}, {}, "header injected"

    if method == "cookie":
        raw = secret.strip()
        if "=" in raw and (";" in raw or cfg.get("cookie_is_header")):
            # A full "name=value; name2=value2" cookie string.
            cookies = _parse_cookie_string(raw)
            return {}, cookies, "cookie string injected"
        name = str(cfg.get("cookie_name") or cfg.get("name") or "session").strip() or "session"
        return {}, {name: raw}, "cookie injected"

    if method == "form":
        if http_post is None:
            raise ScanAuthError("form login requires an http transport")
        headers, cookies = _form_login(cfg, secrets, http_post=http_post)
        if headers:
            return headers, cookies, "form login ok (token from login response injected as header)"
        return {}, cookies, "form login ok"

    if method == "otp":
        if http_post is None:
            raise ScanAuthError("otp login requires an http transport")
        result = otp_mod.login_with_otp(cfg, secrets, http_post=http_post, imap_search=imap_search)
        return {}, dict(result.cookies), result.note

    if method in ("", "none"):
        return {}, {}, "no authentication"
    if method == "sso_bootstrap":
        raise ScanAuthError("sso_bootstrap cannot be automated; use a cookie or header profile")
    raise ScanAuthError(f"unsupported auth method: {method}")


def _parse_cookie_string(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip():
            out[k.strip()] = v.strip()
    return out


# Form-login token pickup (token apps). Non-secret config keys, all optional:
#   login_body_format    "form" (default, urlencoded) or "json"
#   json_username_field  JSON key for the username (default: username_field, a plain
#                        username_selector, else "email")
#   json_password_field  JSON key for the password (default: password_field, a plain
#                        password_selector, else "password")
#   token_json_path      dotted path of the token in the JSON reply (e.g.
#                        "authentication.token"); empty = auto-detect
#   token_header_name    header that carries the token (default "Authorization")
#   token_prefix         value prefix (default "Bearer "; "" = raw token)
LOGIN_BODY_FORMATS = ("form", "json")
DEFAULT_TOKEN_HEADER = "Authorization"
DEFAULT_TOKEN_PREFIX = "Bearer "
TOKEN_AUTO_PATHS = (
    "token",
    "access_token",
    "accessToken",
    "jwt",
    "id_token",
    "authentication.token",
    "data.token",
)
_PLAIN_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,100}$")
_JSON_PATH_RE = re.compile(r"^[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~\-]{1,100}$")
_FORBIDDEN_TOKEN_HEADERS = {"cookie", "host", "content-length", "content-type", "transfer-encoding", "connection"}
LOGIN_TOKEN_CONFIG_KEYS = (
    "login_body_format",
    "json_username_field",
    "json_password_field",
    "token_json_path",
    "token_header_name",
    "token_prefix",
)


def sanitize_login_token_config(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Validate/normalise the optional form-login token keys. Raises ``ValueError`` (value-free).

    Blank values are dropped (defaults apply), except ``token_prefix`` where an explicit
    ``""`` (or ``"none"``) means "send the raw token without a prefix".
    """
    out = dict(cfg or {})
    fmt = out.get("login_body_format")
    if fmt is not None:
        f = str(fmt).strip().lower()
        if f in ("", None):
            out.pop("login_body_format", None)
        else:
            if f in ("application/json",):
                f = "json"
            elif f in ("application/x-www-form-urlencoded", "urlencoded"):
                f = "form"
            if f not in LOGIN_BODY_FORMATS:
                raise ValueError("login_body_format must be form or json")
            out["login_body_format"] = f
    for key in ("json_username_field", "json_password_field"):
        if key in out:
            v = str(out.get(key) or "").strip()
            if not v:
                out.pop(key, None)
            elif not _PLAIN_FIELD_RE.match(v):
                raise ValueError(f"{key} must be a plain field name (letters, digits, _ . -)")
            else:
                out[key] = v
    if "token_json_path" in out:
        v = str(out.get("token_json_path") or "").strip()
        if v.startswith("$."):
            v = v[2:]
        if not v:
            out.pop("token_json_path", None)
        elif len(v) > 200 or not _JSON_PATH_RE.match(v):
            raise ValueError("token_json_path must be a dotted key path such as authentication.token")
        else:
            out["token_json_path"] = v
    if "token_header_name" in out:
        v = str(out.get("token_header_name") or "").strip()
        if not v:
            out.pop("token_header_name", None)
        elif not _HEADER_NAME_RE.match(v) or v.lower() in _FORBIDDEN_TOKEN_HEADERS:
            raise ValueError("token_header_name must be a valid HTTP header name (not Cookie/Host/Content-*)")
        else:
            out["token_header_name"] = v
    if "token_prefix" in out:
        raw = out.get("token_prefix")
        v = "" if raw is None else str(raw)
        if v.strip().lower() == "none":
            v = ""
        if "\r" in v or "\n" in v or len(v) > 40:
            raise ValueError("token_prefix must be a short single-line prefix such as 'Bearer '")
        if v and v.strip().lower() == "bearer":
            v = "Bearer "
        elif v and v.strip().isalnum() and not v.endswith(" "):
            v = v.strip() + " "  # "Token" -> "Token " (a bare scheme word needs its space)
        out["token_prefix"] = v
    return out


def _plain_field(value: Any) -> str:
    v = str(value or "").strip()
    return v if v and _PLAIN_FIELD_RE.match(v) else ""


def _login_fields(cfg: dict[str, Any], body_format: str) -> tuple[str, str]:
    if body_format == "json":
        user_field = (
            _plain_field(cfg.get("json_username_field"))
            or _plain_field(cfg.get("username_field"))
            or _plain_field(cfg.get("username_selector"))
            or "email"
        )
        pass_field = (
            _plain_field(cfg.get("json_password_field"))
            or _plain_field(cfg.get("password_field"))
            or _plain_field(cfg.get("password_selector"))
            or "password"
        )
        return user_field, pass_field
    return str(cfg.get("username_field") or "username"), str(cfg.get("password_field") or "password")


def _json_lookup(doc: Any, path: str) -> Any:
    cur = doc
    for part in path.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def extract_login_token(body: str | None, token_json_path: str = "") -> str:
    """Return the session token from a JSON login reply ("" when none). Never logs it."""
    if not body or not isinstance(body, str):
        return ""
    try:
        doc = json.loads(body[:200_000])
    except Exception:  # noqa: BLE001 - HTML / text replies carry no token for us
        return ""
    paths = (token_json_path,) if token_json_path else TOKEN_AUTO_PATHS
    for path in paths:
        val = _json_lookup(doc, path)
        if isinstance(val, str):
            val = val.strip()
            if val and "\r" not in val and "\n" not in val and len(val) <= 16_384:
                return val
    return ""


def token_header(cfg: dict[str, Any], token: str) -> dict[str, str]:
    """Header-auth session for a login token (same shape the ``header`` method injects)."""
    name = str(cfg.get("token_header_name") or "").strip() or DEFAULT_TOKEN_HEADER
    prefix = cfg.get("token_prefix")
    prefix = DEFAULT_TOKEN_PREFIX if prefix is None else str(prefix)
    if prefix and token.lower().startswith(prefix.strip().lower() + " "):
        value = token  # the server already returned "Bearer <token>"
    else:
        value = f"{prefix}{token}"
    return {name: value}


HttpGet = Callable[[str], "otp_mod.HttpReply"]


def _callable_accepts(fn: Callable[..., Any], name: str) -> bool:
    """True when ``fn`` takes keyword ``name`` (or **kwargs). Unknown signatures -> False."""
    try:
        import inspect

        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(p.name == name or p.kind == p.VAR_KEYWORD for p in params)


def _login_form_hidden_fields(html: str, password_field: str = "") -> dict[str, str] | None:
    """Hidden ``<input>`` name/value pairs of the login form; ``None`` when no form is found.

    Picks the ``<form>`` holding the password input (``type=password`` or the configured
    password field name), else the first form that has a hidden input.
    """
    from html.parser import HTMLParser

    class _Parser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.forms: list[dict[str, Any]] = []
            self._cur: dict[str, Any] | None = None

        def _close_form(self) -> None:
            if self._cur is not None:
                self.forms.append(self._cur)
                self._cur = None

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            tag = tag.lower()
            if tag == "form":
                self._close_form()  # a new <form> implicitly closes an unclosed one
                self._cur = {"password": False, "hidden": {}}
                return
            if tag != "input" or self._cur is None:
                return
            ad = {k.lower(): (v if v is not None else "") for k, v in attrs}
            name = ad.get("name") or ""
            itype = (ad.get("type") or "text").strip().lower()
            if itype == "password" or (password_field and name == password_field):
                self._cur["password"] = True
            if itype == "hidden" and name and name not in self._cur["hidden"]:
                self._cur["hidden"][name] = ad.get("value") or ""

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "form":
                self._close_form()

    parser = _Parser()
    try:
        parser.feed(html or "")
        parser.close()
        parser._close_form()
    except Exception:  # noqa: BLE001 - malformed markup: behave as "no form"
        return None
    chosen = next((f for f in parser.forms if f["password"]), None)
    if chosen is None:
        chosen = next((f for f in parser.forms if f["hidden"]), None)
    if chosen is None:
        return None
    return dict(chosen["hidden"])


def _login_form_preflight(
    cfg: dict[str, Any], login_url: str, http_get: HttpGet | None, password_field: str
) -> tuple[dict[str, str], dict[str, str], str]:
    """GET the login page; return ``(hidden_fields, cookies, referer)``.

    The page is ``login_page_url`` from the profile config when set, else ``login_url``.
    Returns empty values (caller keeps the old bare POST) when there is no GET transport,
    the GET fails / is out of scope / returns HTTP >= 400, or the page has no login form.
    Nothing from the page (tokens, cookies) is logged.
    """
    if http_get is None:
        return {}, {}, ""
    page_url = str(cfg.get("login_page_url") or "").strip() or login_url
    try:
        page = http_get(page_url)
    except Exception:  # noqa: BLE001 - transport / scope errors: fall back to the bare POST
        return {}, {}, ""
    try:
        status = int(getattr(page, "status", 599) or 599)
    except (TypeError, ValueError):
        status = 599
    if status >= 400:
        return {}, {}, ""
    hidden = _login_form_hidden_fields(getattr(page, "body", "") or "", password_field)
    if hidden is None:
        return {}, {}, ""
    cookies = {str(k): str(v) for k, v in dict(getattr(page, "cookies", None) or {}).items()}
    referer = str(getattr(page, "final_url", "") or "") or page_url
    if "\r" in referer or "\n" in referer:
        referer = ""
    return hidden, cookies, referer


def _form_login(
    cfg: dict[str, Any], secrets: dict[str, str], *, http_post: otp_mod.HttpPost, http_get: HttpGet | None = None
) -> tuple[dict[str, str], dict[str, str]]:
    """POST the login; return ``(headers, cookies)``.

    Cookies set by the login always win (unchanged legacy behaviour). Only when NO cookie
    was set do we look for a token in the JSON reply and turn it into header auth.
    """
    login_url = str(cfg.get("login_url") or "").strip()
    if not login_url:
        raise ScanAuthError("login_url is required for form login")
    username = str(cfg.get("username") or "").strip()
    password = secrets.get("password") or ""
    if not username or not password:
        raise ScanAuthError("username and password are required for form login")
    body_format = str(cfg.get("login_body_format") or "form").strip().lower()
    if body_format not in LOGIN_BODY_FORMATS:
        raise ScanAuthError("login_body_format must be form or json")
    user_field, pass_field = _login_fields(cfg, body_format)
    data = {user_field: username, pass_field: password}
    pre_cookies: dict[str, str] = {}
    referer = ""
    if body_format == "json":
        reply = http_post(login_url, data, {}, json_body=True)
    else:
        # CSRF-protected login forms: load the login page first, copy its hidden fields
        # (e.g. csrf_token) and send back the cookies it set. Any problem -> old bare POST.
        if http_get is None:
            http_get = getattr(http_post, "http_get", None)  # attached by live_http_post
        hidden, pre_cookies, referer = _login_form_preflight(cfg, login_url, http_get, pass_field)
        if hidden:
            data = {**hidden, **data}  # username / password win over same-named hidden fields
        post_kw: dict[str, Any] = {}
        if referer and _callable_accepts(http_post, "request_headers"):
            post_kw["request_headers"] = {"Referer": referer}
        reply = http_post(login_url, data, dict(pre_cookies), **post_kw)
    if reply.status >= 400:
        raise ScanAuthError(f"form login failed (HTTP {reply.status})")
    cookies = dict(reply.cookies or {})
    if pre_cookies and cookies:
        # Cookies from the login-page GET join in; cookies set by the login POST win.
        cookies = {**pre_cookies, **cookies}
    token_path = str(cfg.get("token_json_path") or "").strip()
    if cookies:
        # Legacy cookie session, unchanged. Only a profile that explicitly names a
        # token_json_path also gets that token as a header next to the cookies.
        if token_path:
            token = extract_login_token(getattr(reply, "body", "") or "", token_path)
            if token:
                return token_header(cfg, token), cookies
        return {}, cookies
    token = extract_login_token(getattr(reply, "body", "") or "", token_path)
    if token:
        return token_header(cfg, token), {}
    if token_path:
        raise ScanAuthError(
            "form login completed but no session cookie was set and no token was found at token_json_path"
        )
    raise ScanAuthError("form login completed but no session cookie was set")


def cookie_header(cookies: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def all_request_headers(headers: dict[str, str], cookies: dict[str, str]) -> dict[str, str]:
    out = dict(headers)
    if cookies:
        existing = out.get("Cookie")
        ch = cookie_header(cookies)
        out["Cookie"] = f"{existing}; {ch}" if existing else ch
    return out


# -------------------------------------------------------------------- ZAP auth data


def target_url_regex(target_url: str) -> str:
    """Java-compatible regex matching only the target host (scheme/port tolerant)."""
    host = (urlsplit(target_url).hostname or "").lower()
    if not host:
        return ""
    esc = "".join(c if c.isalnum() else "\\" + c for c in host)
    return "^https?://" + esc + "(?::[0-9]+)?(?:[/?#].*)?$"


def write_zap_hook(
    out_dir: Path | str,
    headers: dict[str, str],
    cookies: dict[str, str],
    *,
    target_url: str = "",
) -> str:
    """Write the ZAP auth-header data file into ``out_dir`` (a per-scan SECRET dir).

    Returns the data file path. The single Attestra ZAP hook
    (:mod:`attestra.runner.scanners.zap_crawl`) reads it from the read-only secrets
    mount at ``zap_started`` and installs one Replacer rule per header, limited to
    the target host so the session never rides to CDNs / identity providers the
    AJAX spider's browser loads. ``out_dir`` must not be the raw artifact dir.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    data = {"headers": all_request_headers(headers, cookies), "url_regex": target_url_regex(target_url)}
    data_path = out / _HOOK_DATA_NAME
    _write_secret(data_path, json.dumps(data))
    return str(data_path)


# ------------------------------------------------------------------- Nuclei file


def write_nuclei_secret_file(
    out_dir: Path | str,
    target_url: str,
    headers: dict[str, str],
    cookies: dict[str, str],
) -> str:
    """Write a Nuclei authx secret file (``-sf``) with the session headers.

    Returns the file path. Secret values stay in this 0600 file, never on argv.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    all_headers = all_request_headers(headers, cookies)
    host = urlsplit(target_url).hostname or ""
    # nuclei authx schema (v3): ``headers`` is a LIST of {key, value} objects. A mapping
    # makes nuclei v3.11 exit with "[FTL] ... cannot unmarshal !!map into []authx.KV".
    entry: dict[str, Any] = {"type": "header"}
    if host:
        entry["domains"] = [host]
    entry["headers"] = [{"key": k, "value": v} for k, v in all_headers.items()]
    doc = {"static": [entry]}
    import yaml

    path = out / _NUCLEI_SECRET_NAME
    _write_secret(path, yaml.safe_dump(doc, sort_keys=False))
    return str(path)


def _write_secret(path: Path, text: str) -> None:
    """Create the file 0600 from the start (no world-readable window on POSIX)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, _FILE_MODE)
    with os.fdopen(fd, "wb") as fh:
        fh.write(text.encode("utf-8"))
    _chmod(path)


def _chmod(path: Path, mode: int = _FILE_MODE) -> None:
    try:
        path.chmod(mode)
    except OSError:
        pass


# ------------------------------------------------------------- pre-scan check

# login_probe(url, headers) -> (status_code|None, body_text). ``headers`` include the
# profile's extra headers (see prepare_for_run).
LoginProbe = Callable[[str, dict[str, str]], tuple[int | None, str]]


def verify_logged_in(
    cfg: dict[str, Any],
    headers: dict[str, str],
    cookies: dict[str, str],
    *,
    login_probe: LoginProbe,
) -> tuple[bool, str]:
    """Confirm the session is authenticated by probing a protected URL.

    Checks (in order): a ``logged_in_indicator`` regex must appear, a
    ``logged_out_indicator`` regex must NOT appear, and the response must not be
    an auth redirect/401/403. Returns ``(ok, note)`` with a redacted note.
    """
    url = str(cfg.get("verify_url") or cfg.get("success_url") or cfg.get("login_url") or "").strip()
    if not url:
        return True, "no verify_url configured; skipped pre-scan login check"
    req_headers = all_request_headers(headers, cookies)
    req_headers.setdefault("User-Agent", _USER_AGENT)
    try:
        status, body = login_probe(url, req_headers)
    except Exception as exc:  # noqa: BLE001 - redact
        return False, f"login check request failed: {type(exc).__name__}"

    if status in (401, 403):
        detail = server_error_detail(body)
        return False, f"login check got HTTP {status} ({detail or 'not authenticated'})"

    logged_out = str(cfg.get("logged_out_indicator") or "").strip()
    if logged_out:
        try:
            if re.search(logged_out, body):
                return False, "login check saw the logged-out indicator (session not active)"
        except re.error:
            return False, "invalid logged_out_indicator regex"

    logged_in = str(cfg.get("logged_in_indicator") or "").strip()
    if logged_in:
        try:
            if not re.search(logged_in, body):
                return False, "login check did not find the logged-in indicator"
        except re.error:
            return False, "invalid logged_in_indicator regex"
        return True, "login check passed (logged-in indicator present)"

    success = str(cfg.get("success_url_contains") or "").strip()
    if success and success not in body and status and status >= 400:
        detail = server_error_detail(body)
        return False, f"login check got HTTP {status}" + (f" ({detail})" if detail else "")
    return True, "login check passed (no explicit indicator; response ok)"


_TOKENISH_RES = (
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*){0,2}"),  # JWT / JWS
    re.compile(r"(?i)\bbearer\s+\S+"),
    re.compile(r"[A-Za-z0-9+/_=.-]{24,}"),  # long opaque token / hex / base64 run
)
_DETAIL_MAX = 80
_CODE_KEYS = ("code", "error_code", "errorCode", "errorcode")
_MSG_KEYS = ("message", "error_description", "error", "detail", "msg")


def _redact_detail(text: str) -> str:
    out = " ".join(str(text).split())
    for rx in _TOKENISH_RES:
        out = rx.sub("[redacted]", out)
    if len(out) > _DETAIL_MAX:
        out = out[: _DETAIL_MAX - 3].rstrip() + "..."
    return out


def server_error_detail(body: str | None) -> str:
    """Short, non-secret reason from a JSON error body: its ``code`` or ``message``.

    Token-like strings are redacted and the result is capped at 80 characters.
    Returns "" when the body is not JSON or carries no usable field.
    """
    if not body or not isinstance(body, str):
        return ""
    try:
        doc = json.loads(body[:20_000])
    except Exception:  # noqa: BLE001 - HTML / text bodies: say nothing
        return ""
    candidates: list[Any] = []
    if isinstance(doc, dict):
        nested = doc.get("error") if isinstance(doc.get("error"), dict) else None
        for src in (doc, nested or {}):
            candidates += [src.get(k) for k in _CODE_KEYS]
        for src in (doc, nested or {}):
            candidates += [src.get(k) for k in _MSG_KEYS]
    for c in candidates:
        if isinstance(c, (str, int)) and not isinstance(c, bool) and str(c).strip():
            return _redact_detail(str(c))
    return ""


# ------------------------------------------------------------ run orchestration


def _profile_cfg(profile) -> dict[str, Any]:
    """Build the effective config dict from the profile columns + config_json."""
    cfg = dict(getattr(profile, "config_json", None) or {})
    for col in (
        "login_url",
        "username_selector",
        "password_selector",
        "submit_selector",
        "success_url_contains",
        "role_name",
    ):
        val = getattr(profile, col, "")
        if val and col not in cfg:
            cfg[col] = val
    return cfg


def _allowed_hosts(profile, target_url: str) -> set[str]:
    hosts: set[str] = set()
    cfg = profile.config_json or {}
    for u in (
        target_url,
        getattr(profile, "login_url", "") or "",
        cfg.get("verify_url", ""),
        cfg.get("refresh_url", ""),
    ):
        try:
            host = urlsplit(u).hostname
        except Exception:
            host = None
        if host:
            hosts.add(host.lower())
    return hosts


def _host_ok(url: str, allowed: set[str]) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except Exception:
        return False
    return bool(host) and host in allowed


def live_http_post(
    allowed_hosts: set[str],
    *,
    timeout_s: float = _FETCH_TIMEOUT_S,
    extra_headers: list[tuple[str, str]] | None = None,
    extra_cookies: list[tuple[str, str]] | None = None,
) -> otp_mod.HttpPost:
    """A urllib-based form POST restricted to the allowlisted hosts (for login).

    ``extra_headers`` (profile's non-secret extras) are added; they never override
    the client's own User-Agent / Content-Type / Cookie. ``extra_cookies`` (profile's
    encrypted extras) join the request cookies; the login flow's own cookies win.
    """
    import urllib.parse
    import urllib.request
    from http.cookiejar import CookieJar

    def _post(
        url: str,
        data: dict[str, str],
        cookies: dict[str, str],
        *,
        json_body: bool = False,
        request_headers: dict[str, str] | None = None,
    ) -> otp_mod.HttpReply:
        if not _host_ok(url, allowed_hosts):
            raise ScanAuthError("login URL host is not in scope for this target")
        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        if json_body:
            body = json.dumps(data, separators=(",", ":")).encode("utf-8")
            headers = {
                "User-Agent": _USER_AGENT,
                "Content-Type": "application/json",
                "Accept": "application/json, text/plain, */*",
            }
        else:
            body = urllib.parse.urlencode(data).encode("utf-8")
            headers = {"User-Agent": _USER_AGENT, "Content-Type": "application/x-www-form-urlencoded"}
        cookies = xc.merge_cookies(dict(cookies or {}), list(extra_cookies or []))
        if cookies:
            headers["Cookie"] = cookie_header(cookies)
        for k, v in (request_headers or {}).items():
            # Caller-set request headers (e.g. Referer for the login-form POST); never hop-by-hop ones.
            if k and k.lower() not in ("cookie", "host", "content-type", "content-length"):
                headers[str(k)] = "" if v is None else str(v)
        headers = xh.merge_extra_headers(headers, list(extra_headers or []))
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        got: dict[str, str] = {}
        status = 200
        final = url
        resp_headers: dict[str, str] = {}
        try:
            with opener.open(req, timeout=timeout_s) as resp:  # noqa: S310 - host allowlisted
                status = int(getattr(resp, "status", 200) or 200)
                final = getattr(resp, "geturl", lambda: url)() or url
                text = resp.read(200_000).decode("utf-8", "replace")
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", None)
            status = int(code) if isinstance(code, int) else 599
            text = ""
            hdrs = getattr(exc, "headers", None)
            if hdrs is not None:
                try:
                    resp_headers = {str(k).lower(): str(v) for k, v in hdrs.items()}
                except Exception:
                    resp_headers = {}
            try:
                read = getattr(exc, "read", None)
                if callable(read):
                    text = read(200_000).decode("utf-8", "replace")
            except Exception:
                pass
        for ck in jar:
            got[ck.name] = ck.value or ""
        return otp_mod.HttpReply(status=status, body=text, cookies=got, final_url=final, headers=resp_headers)

    # Login-page GET for CSRF-protected form logins (same allowlist / extras).
    _post.http_get = live_http_get(  # type: ignore[attr-defined]
        allowed_hosts, timeout_s=timeout_s, extra_headers=extra_headers, extra_cookies=extra_cookies
    )
    return _post


def live_http_get(
    allowed_hosts: set[str],
    *,
    timeout_s: float = _FETCH_TIMEOUT_S,
    extra_headers: list[tuple[str, str]] | None = None,
    extra_cookies: list[tuple[str, str]] | None = None,
) -> HttpGet:
    """A urllib-based GET restricted to the allowlisted hosts (login page, for CSRF fields).

    Redirects are followed only while they stay on allowlisted hosts. Returns the page body
    and the cookies it set on the ``HttpReply``; nothing is logged.
    """
    import urllib.error
    import urllib.request
    from http.cookiejar import CookieJar

    class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
        """Follow redirects only to allowlisted hosts (used by the login-page GET)."""

        def __init__(self, allowed_hosts: set[str]) -> None:
            self._allowed = allowed_hosts

        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
            if not _host_ok(newurl, self._allowed):
                raise urllib.error.HTTPError(req.full_url, code, "redirect to a host outside scope", headers, fp)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    def _get(url: str) -> otp_mod.HttpReply:
        if not _host_ok(url, allowed_hosts):
            raise ScanAuthError("login page URL host is not in scope for this target")
        jar = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar), _ScopedRedirectHandler(allowed_hosts)
        )
        headers = {"User-Agent": _USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
        extra_ck = xc.merge_cookies({}, list(extra_cookies or []))
        if extra_ck:
            headers["Cookie"] = cookie_header(extra_ck)
        headers = xh.merge_extra_headers(headers, list(extra_headers or []))
        req = urllib.request.Request(url, headers=headers, method="GET")
        got: dict[str, str] = {}
        status = 200
        final = url
        text = ""
        resp_headers: dict[str, str] = {}
        try:
            with opener.open(req, timeout=timeout_s) as resp:  # noqa: S310 - host allowlisted
                status = int(getattr(resp, "status", 200) or 200)
                final = getattr(resp, "geturl", lambda: url)() or url
                text = resp.read(500_000).decode("utf-8", "replace")
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            status = int(exc.code) if getattr(exc, "code", None) else 599
            try:
                text = exc.read(500_000).decode("utf-8", "replace")
            except Exception:
                text = ""
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", None)
            status = int(code) if isinstance(code, int) else 599
        for ck in jar:
            got[ck.name] = ck.value or ""
        return otp_mod.HttpReply(status=status, body=text, cookies=got, final_url=final, headers=resp_headers)

    return _get



def live_refresh_http(
    allowed_hosts: set[str],
    *,
    timeout_s: float = _FETCH_TIMEOUT_S,
    extra_headers: list[tuple[str, str]] | None = None,
) -> Callable:
    """A urllib request helper for mid-scan token refresh, restricted to allowlisted hosts.

    Unlike :func:`live_http_post` this can send a JSON or form body with a chosen method
    and request headers. Cookies are only those the caller passes (typically the refresh
    cookie). The response body is returned on the ``HttpReply`` for the caller to parse
    in memory; this helper does not log it.
    """
    import urllib.error
    import urllib.request
    from http.cookiejar import CookieJar

    def _request(
        url: str,
        *,
        method: str = "POST",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> otp_mod.HttpReply:
        if not _host_ok(url, allowed_hosts):
            raise ScanAuthError("refresh URL host is not in scope for this target")
        method = (method or "POST").upper()
        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        hdrs = {"User-Agent": _USER_AGENT}
        for k, v in (headers or {}).items():
            if k:
                hdrs[str(k)] = "" if v is None else str(v)
        if cookies and not any(k.lower() == "cookie" for k in hdrs):
            hdrs["Cookie"] = cookie_header(dict(cookies))
        hdrs = xh.merge_extra_headers(hdrs, list(extra_headers or []))
        data = None if method == "GET" else (body if body is not None else b"")
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        got: dict[str, str] = {}
        status = 200
        final = url
        text = ""
        resp_headers: dict[str, str] = {}
        try:
            with opener.open(req, timeout=timeout_s) as resp:  # noqa: S310 - host allowlisted
                status = int(getattr(resp, "status", 200) or 200)
                final = getattr(resp, "geturl", lambda: url)() or url
                text = resp.read(200_000).decode("utf-8", "replace")
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            status = int(exc.code) if getattr(exc, "code", None) else 599
            try:
                text = exc.read(200_000).decode("utf-8", "replace")
            except Exception:
                text = ""
            try:
                resp_headers = {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}
            except Exception:
                resp_headers = {}
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", None)
            status = int(code) if isinstance(code, int) else 599
            text = ""
            hdrs_err = getattr(exc, "headers", None)
            if hdrs_err is not None:
                try:
                    resp_headers = {str(k).lower(): str(v) for k, v in hdrs_err.items()}
                except Exception:
                    resp_headers = {}
        for ck in jar:
            got[ck.name] = ck.value or ""
        return otp_mod.HttpReply(status=status, body=text, cookies=got, final_url=final, headers=resp_headers)

    return _request


def live_login_probe(allowed_hosts: set[str], *, timeout_s: float = _FETCH_TIMEOUT_S) -> LoginProbe:
    """A urllib GET restricted to allowlisted hosts (for the pre-scan login check)."""
    import urllib.request

    def _probe(url: str, headers: dict[str, str]) -> tuple[int | None, str]:
        if not _host_ok(url, allowed_hosts):
            raise ScanAuthError("verify URL host is not in scope for this target")
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 - host allowlisted
                status = int(getattr(resp, "status", 200) or 200)
                text = resp.read(500_000).decode("utf-8", "replace")
                return status, text
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", None)
            if isinstance(code, int):
                body = ""
                try:
                    body = exc.read(200_000).decode("utf-8", "replace")  # type: ignore[attr-defined]
                except Exception:
                    pass
                return code, body
            raise

    return _probe


def _redaction_values(
    secret: str,
    headers: dict[str, str],
    cookies: dict[str, str],
    *,
    extra_values: list[str] | tuple[str, ...] = (),
) -> tuple[str, ...]:
    vals = {secret or ""}
    vals.update(str(v) for v in extra_values or ())
    vals.update(headers.values())
    vals.update(cookies.values())
    for v in list(vals):
        if v.lower().startswith("bearer "):
            vals.add(v[7:].strip())
    try:
        vals.update(otp_mod.parse_profile_secret(secret).values())
    except Exception:  # noqa: BLE001
        pass
    return tuple(sorted((v for v in vals if isinstance(v, str) and len(v) >= 4), key=len, reverse=True))



def _load_extra_cookies(profile, method: str, cfg: dict[str, Any]) -> list[tuple[str, str]]:
    """Decrypt + parse the profile's extra cookies (``[]`` when none). Value-free errors."""
    ref = (getattr(profile, "extra_cookies_ref", "") or "").strip()
    if not ref:
        return []
    from attestra import credentials

    try:
        text = credentials.get_secret(ref)
    except Exception as exc:  # noqa: BLE001 - never surface store internals
        raise ScanAuthError("auth profile extra cookies could not be decrypted; set them again") from exc
    try:
        pairs = xc.parse_extra_cookies(text)
    except xc.ExtraCookiesError as exc:
        raise ScanAuthError(f"auth profile extra cookies are invalid: {exc}") from exc
    own = xc.own_cookie_name(method, cfg)
    return [(k, v) for k, v in pairs if k != own]


def load_profile_for_run(s, run) -> Any | None:
    """Load the AuthCredentialProfile referenced by ``run.auth_profile_id`` (or None)."""
    pid = getattr(run, "auth_profile_id", None)
    if not pid:
        return None
    from attestra.models import AuthCredentialProfile

    row = s.get(AuthCredentialProfile, pid)
    if row is None:
        raise ScanAuthError(f"auth profile {pid} not found")
    if row.engagement_id != run.engagement_id:
        raise ScanAuthError("auth profile does not belong to this engagement")
    if (row.status or "") == "revoked":
        raise ScanAuthError("auth profile is revoked")
    return row


def prepare_for_run(
    s,
    run,
    out_dir: Path | str,
    *,
    tool: str,
    target_url: str,
    http_post: otp_mod.HttpPost | None = None,
    http_request=None,
    imap_search: otp_mod.ImapSearch | None = None,
    login_probe: LoginProbe | None = None,
    verify: bool = True,
    secret_dir: Path | str | None = None,
) -> ScanAuthPlan:
    """Prepare authenticated-scan artifacts for one ScanRun + tool.

    ``out_dir`` is the scan's raw artifact dir: NO secret is written there (legacy
    leaked files in it are purged). Secret files go to ``secret_dir`` (default: a
    fresh :func:`new_secret_dir`), which the caller MUST release with
    :meth:`ScanAuthPlan.cleanup` in a ``finally`` block.

    Returns a :class:`ScanAuthPlan`. Raises :class:`ScanAuthError` when a profile
    was requested but authentication could not be established (the caller fails
    the scan with the returned message); no secret dir survives that case.
    """
    try:
        purge_legacy_secret_files(out_dir)
    except Exception:  # noqa: BLE001 - housekeeping only
        pass
    profile = load_profile_for_run(s, run)
    if profile is None:
        return ScanAuthPlan(status="skipped", note="unauthenticated scan")

    method = (profile.method or "").strip().lower()
    plan = ScanAuthPlan(
        status="skipped",
        method=method,
        profile_id=profile.id,
        profile_label=profile.label or "",
        role_name=profile.role_name or "",
    )
    if method in ("", "none"):
        plan.note = "profile method=none; unauthenticated scan"
        return plan
    if method == "sso_bootstrap":
        plan.status = "blocked"
        plan.note = "sso_bootstrap cannot be automated; use a cookie or header profile"
        raise ScanAuthError(plan.note)

    from attestra import credentials

    ref = (profile.secret_ref or "").strip()
    if not ref:
        raise ScanAuthError("auth profile has no stored secret")
    secret = credentials.get_secret(ref)

    cfg = _profile_cfg(profile)
    try:
        extra = xh.parse_extra_headers(
            getattr(profile, "extra_headers", "") or "", own_header_name=xh.own_header_name(method, cfg)
        )
    except xh.ExtraHeadersError as exc:
        raise ScanAuthError(f"auth profile extra headers are invalid: {exc}") from exc
    extra_cookies = _load_extra_cookies(profile, method, cfg)
    allowed = _allowed_hosts(profile, target_url)
    if http_post is None:
        http_post = live_http_post(allowed, extra_headers=extra, extra_cookies=extra_cookies)
    if http_request is None:
        http_request = live_refresh_http(allowed, extra_headers=extra)
    if login_probe is None:
        login_probe = live_login_probe(allowed)

    headers, cookies, note = session_material(
        method, cfg, secret, http_post=http_post, imap_search=imap_search
    )
    if not headers and not cookies:
        raise ScanAuthError("no session header or cookie could be prepared")
    # A form login that yielded a token (no cookie) is header auth: ZAP's native form
    # context (urlencoded POST + cookie session) cannot reproduce it, so skip that fallback.
    form_token_session = method == "form" and bool(headers)
    # Encrypted extra cookies join the session cookies in ONE Cookie header (session wins).
    cookies = xc.merge_cookies(cookies, extra_cookies)
    # Redact the session material incl. every extra cookie value; extra headers are
    # non-secret by contract.
    redact = _redaction_values(secret, headers, cookies, extra_values=[v for _, v in extra_cookies])
    # Extra headers ride with the session everywhere it is injected (verify, ZAP, Nuclei);
    # session headers always win on a name clash.
    headers = xh.merge_extra_headers(headers, extra)

    if verify:
        ok, vnote = verify_logged_in(cfg, headers, cookies, login_probe=login_probe)
        if not ok:
            # Header/cookie profiles with refresh_url: try one JSON/cookie refresh before
            # failing setup. HarmonyPM-style access tokens often 401 while refreshToken is
            # still valid; mid-scan guard already renews, but prepare used to refuse first.
            refresh_url = str(cfg.get("refresh_url") or "").strip()
            if method in ("header", "cookie") and refresh_url:
                from attestra.auth_web import session_guard as sg

                fail_bag: dict[str, str] = {"note": ""}
                mat = sg.attempt_relogin(
                    method,
                    cfg,
                    secret,
                    http_post=http_post,
                    login_probe=login_probe,
                    imap_search=imap_search,
                    extra_headers=extra,
                    extra_cookies=extra_cookies,
                    current_cookies=cookies,
                    verify=True,
                    http_request=http_request,
                    failure_note=fail_bag,
                )
                if mat is None:
                    rnote = (fail_bag.get("note") or "refresh failed").strip()
                    raise ScanAuthError(f"{vnote}; {rnote}"[:480])
                headers = mat.headers
                cookies = mat.cookies
                if mat.redact_values:
                    redact = tuple(mat.redact_values)
                else:
                    redact = _redaction_values(
                        secret, headers, cookies, extra_values=[v for _, v in extra_cookies]
                    )
                note = f"{note}; setup refresh after failed login check; {mat.note}"
            else:
                raise ScanAuthError(vnote)
        else:
            note = f"{note}; {vnote}"

    created = secret_dir is None
    sdir = new_secret_dir(getattr(run, "id", None)) if created else Path(secret_dir)
    plan.secret_dir = str(sdir)
    plan.redact_values = redact
    try:
        if tool == "zap":
            plan.zap_auth_opts = {
                "headers_file": write_zap_hook(sdir, headers, cookies, target_url=target_url),
                "secret_dir": str(sdir),
            }
            # Keep a native ZAP form context as a fallback for full (active) scans.
            if method == "form" and not form_token_session:
                try:
                    from attestra.auth_web.zap_auth import prepare_zap_auth

                    res = prepare_zap_auth(sdir, profile, secret)
                    if res.get("status") == "ready" and res.get("auth_context_path"):
                        plan.zap_auth_context_path = res["auth_context_path"]
                        plan.zap_auth_opts["context_path"] = res["auth_context_path"]
                        if res.get("zap_user"):
                            plan.zap_auth_opts["user"] = res["zap_user"]
                except Exception:
                    pass
        elif tool == "nuclei":
            plan.nuclei_secret_file = write_nuclei_secret_file(sdir, target_url, headers, cookies)
        # Mid-scan guard: liveness via verify_url, bounded re-login, and a renew hook that
        # rewrites the mounted tool file so the running scanner picks up the new session.
        from attestra.auth_web import session_guard as sg

        guard = sg.build_guard(
            method=method, cfg=cfg, secret=secret, headers=headers, cookies=cookies,
            http_post=http_post, login_probe=login_probe, imap_search=imap_search,
            extra_headers=extra, extra_cookies=extra_cookies, redact_values=redact,
            http_request=http_request,
        )
        if tool == "zap":
            guard.on_renew.append(lambda m: write_zap_hook(sdir, m.headers, m.cookies, target_url=target_url))
        elif tool == "nuclei":
            guard.on_renew.append(lambda m: write_nuclei_secret_file(sdir, target_url, m.headers, m.cookies))
        plan.guard = guard
    except BaseException:
        if created:
            plan.cleanup()
        raise

    plan.injected_names = sorted(list(headers.keys()) + (["Cookie"] if cookies else []))
    plan.authenticated = True
    plan.status = "ready"
    plan.note = note[:480]
    return plan
