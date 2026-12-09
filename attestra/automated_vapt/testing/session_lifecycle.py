"""Session lifecycle checks (D-01, case id ``SESSLIFE``).

Three questions, answered with an authorized test account only:

* **Rotation** (WSTG-SESS-03 / ASVS V3.2.1): does a new login issue a new session id,
  or does the server keep a session id the client presented before login?
* **Logout invalidation** (WSTG-SESS-06 / ASVS V3.3.1): after logout, is the old
  session id refused when replayed?
* **Expiry** (WSTG-SESS-07 / ASVS V3.3.2): cookie ``Max-Age``/``Expires`` and JWT
  lifetime, observed passively.

Lab mock clients get controlled login/logout (``controlled_lab``). A live engagement
``_session_auth`` alone stays **passive** (expiry only): never login/logout on that
profile. When **disposable** lifecycle credentials are supplied (see
``_extract_lifecycle_disposable``), ``run`` uses ``active_session`` on a **fresh
cookie jar** — independent of the engagement SessionAuth headers, which are never
cleared or used for login/logout. Results record an identity label only, never
passwords, cookies, or tokens.

Orchestrator / parent kwargs contract (first match wins)::

    kwargs["lifecycle_disposable"]  OR
    kwargs["ctx"].extra["_lifecycle_disposable"]  OR
    kwargs["_lifecycle_disposable"]

Dict fields: ``username``, ``password`` (required); optional ``login_url`` (default
``/login``), ``logout_url`` (``/logout``), ``login_method`` (``post_form``),
``username_field`` / ``password_field``, ``protected_path`` (``/app``),
``profile_label``. Incomplete config falls through to passive/lab behaviour.
"""

# @lat: [[run-validity-and-policy#Session lifecycle]]

from __future__ import annotations

import re
from collections.abc import Mapping
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

from attestra.automated_vapt.core.response_classifier import (
    ResponseClass,
    classify_httpx,
    is_blocking,
    is_security_control_evidence,
    samples_to_json,
    skip_reason_for,
)

TEST_ID = "SESSLIFE"
CATEGORY = "session"
LONG_COOKIE_S = 30 * 24 * 3600

ROTATED = "rotated"
NOT_ROTATED = "not_rotated"
INVALIDATED = "invalidated"
NOT_INVALIDATED = "not_invalidated"
NOT_ASSESSED = "not_assessed"
CONCURRENT_ALLOWED = "concurrent_allowed"
SINGLE_SESSION = "single_session"

# Reported as ``observations.test_mode``. ``active_session`` needs disposable creds.
MODE_CONTROLLED_LAB = "controlled_lab"
MODE_PASSIVE = "passive_observation"
MODE_ACTIVE_SESSION = "active_session"
MODE_NOT_TESTED = "not_tested"
_TIME_BASED_REASON = "needs a controlled clock or a long wait; never simulated against a live target"

_SESSION_NAME_RE = re.compile(r"(?i)(sess|sid$|^sid|token|auth|jwt|connect\.sid|aspxauth)")


def is_session_cookie_name(name: str) -> bool:
    return bool(_SESSION_NAME_RE.search(name or ""))


def session_values(cookies: Mapping[str, str] | None) -> dict[str, str]:
    """Session-like cookies only (values stay in memory; never returned in results)."""
    return {str(k): str(v) for k, v in (cookies or {}).items() if is_session_cookie_name(str(k))}


def assess_rotation(before: Mapping[str, str], after: Mapping[str, str]) -> dict[str, Any]:
    """Compare session cookie values across a login. Pure; returns names and booleans only."""
    b, a = session_values(before), session_values(after)
    common = sorted(set(b) & set(a))
    if not a:
        return {"result": NOT_ASSESSED, "reason": "no session cookie after login", "names": []}
    if not common:
        return {"result": ROTATED, "reason": "login issued new session cookie names", "names": sorted(a)}
    same = [n for n in common if b[n] == a[n]]
    if same:
        return {"result": NOT_ROTATED, "reason": "session id unchanged across login", "names": same}
    return {"result": ROTATED, "reason": "session id changed on login", "names": common}


def assess_logout(replay_status_class: ResponseClass | None) -> dict[str, Any]:
    """Classify the replay of a pre-logout session id against a protected page."""
    if replay_status_class is None:
        return {"result": NOT_ASSESSED, "reason": "no replay"}
    if replay_status_class is ResponseClass.APP_OK:
        return {"result": NOT_INVALIDATED, "reason": "old session id still accepted after logout"}
    if replay_status_class in (ResponseClass.APP_AUTH_DENIED, ResponseClass.AUTH_REDIRECT, ResponseClass.AUTH_EXPIRED):
        return {"result": INVALIDATED, "reason": "old session id refused after logout"}
    return {"result": NOT_ASSESSED, "reason": f"replay answered {replay_status_class.value}"}


def cookie_lifetime_s(set_cookie: str, *, now_ts: float | None = None) -> int | None:
    """Lifetime in seconds from a Set-Cookie line (Max-Age wins over Expires); None = session cookie."""
    import time

    low = set_cookie or ""
    m = re.search(r"(?i);\s*max-age\s*=\s*(-?\d+)", low)
    if m:
        return int(m.group(1))
    m = re.search(r"(?i);\s*expires\s*=\s*([^;]+)", low)
    if m:
        try:
            exp = parsedate_to_datetime(m.group(1).strip()).timestamp()
            return int(exp - (now_ts if now_ts is not None else time.time()))
        except (TypeError, ValueError):
            return None
    return None


def expiry_posture(set_cookie_lines: list[str], jwt_summary: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Passive expiry observations (cookie names + lifetimes, JWT lifetimes). Value-free."""
    cookies: list[dict[str, Any]] = []
    long_lived: list[str] = []
    for line in set_cookie_lines or []:
        name = (line.split("=", 1)[0] or "").strip()
        if not is_session_cookie_name(name):
            continue
        life = cookie_lifetime_s(line)
        cookies.append({"name": name, "persistent": life is not None and life > 0, "lifetime_s": life})
        if life is not None and life > LONG_COOKIE_S:
            long_lived.append(name)
    jwt_lifetimes = [t.get("lifetime_s") for t in ((jwt_summary or {}).get("tokens") or []) if t.get("lifetime_s") is not None]
    return {
        "session_cookies": cookies,
        "long_lived_session_cookies": long_lived,
        "jwt_lifetimes_s": jwt_lifetimes,
        "observed": bool(cookies or jwt_lifetimes),
    }


def cookie_flag_posture(set_cookie_lines: list[str], *, https: bool) -> dict[str, Any]:
    """HttpOnly / Secure / SameSite / Path / Domain on session-like Set-Cookie lines. Value-free.

    Observation only: the ``SESSION`` case owns cookie-flag findings, so SESSLIFE never
    raises a duplicate finding from these rows.
    """
    from attestra.automated_vapt.testing._http import parse_set_cookie_header

    rows: list[dict[str, Any]] = []
    for line in set_cookie_lines or []:
        attrs = parse_set_cookie_header(line)
        if not attrs or not is_session_cookie_name(attrs["_name"]):
            continue
        if attrs.get("max-age") == "0":
            continue  # deletion, not an issued session cookie
        samesite = (attrs.get("samesite") or "").strip().lower() or None
        row: dict[str, Any] = {
            "name": attrs["_name"],
            "httponly": "httponly" in attrs,
            "secure": "secure" in attrs,
            "samesite": samesite,
            "path": attrs.get("path") or None,
            "domain_set": bool(attrs.get("domain")),
        }
        issues = []
        if not row["httponly"]:
            issues.append("missing_httponly")
        if https and not row["secure"]:
            issues.append("missing_secure")
        if samesite == "none" and not row["secure"]:
            issues.append("samesite_none_without_secure")
        if not samesite:
            issues.append("samesite_not_set")
        row["issues"] = issues
        rows.append(row)
    return {
        "cookies": rows,
        "observed": bool(rows),
        "issues": sorted({f"{r['name']}:{i}" for r in rows for i in r["issues"]}),
        "finding_owner": "SESSION",
    }


def tested_properties(
    *,
    rotation: Mapping[str, Any],
    logout: Mapping[str, Any],
    expiry: Mapping[str, Any],
    cookie_flags: Mapping[str, Any],
    concurrent: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Per-property coverage: ``tested`` only when a result was actually obtained."""

    def st(res: Mapping[str, Any]) -> str:
        return "tested" if res.get("result") not in (None, NOT_ASSESSED) else "not_tested"

    fixation = {ROTATED: "protected", NOT_ROTATED: "vulnerable"}.get(str(rotation.get("result")), NOT_ASSESSED)
    return {
        "session_rotation_on_login": {"status": st(rotation), "result": rotation.get("result")},
        "session_fixation": {"status": st(rotation), "result": fixation},
        "logout_invalidation": {"status": st(logout), "result": logout.get("result")},
        "old_session_replay_after_logout": {"status": st(logout), "result": logout.get("result")},
        "cookie_flags": {"status": "tested" if cookie_flags.get("observed") else "not_tested"},
        "expiry_attributes": {"status": "tested" if expiry.get("observed") else "not_tested"},
        "idle_timeout": {"status": "not_tested", "reason": _TIME_BASED_REASON},
        "absolute_timeout": {"status": "not_tested", "reason": _TIME_BASED_REASON},
        "concurrent_sessions": {"status": st(concurrent), "result": concurrent.get("result")},
    }


def _not_run(reason: str) -> dict[str, Any]:
    return {"result": NOT_ASSESSED, "reason": reason}


def _extract_lifecycle_disposable(kwargs: dict[str, Any] | None) -> dict[str, Any] | None:
    """Resolve disposable lifecycle credentials for ``MODE_ACTIVE_SESSION``.

    First match wins (orchestrator should prefer ``lifecycle_disposable``)::

        1. kwargs["lifecycle_disposable"]
        2. kwargs["ctx"].extra["_lifecycle_disposable"]  (ctx may be nested)
        3. kwargs["_lifecycle_disposable"]

    Required for activation: non-empty ``username`` and ``password``. Optional:
    ``login_url``, ``logout_url``, ``login_method`` (only ``post_form`` supported),
    ``username_field``, ``password_field``, ``protected_path``, ``profile_label``.

    Returns a normalized dict, or ``None`` when missing/incomplete so ``run`` falls
    through to engagement passive or lab behaviour. Never invents credentials.
    Does not mutate engagement ``SessionAuth.headers``.
    """
    if not kwargs:
        return None
    raw: Any = kwargs.get("lifecycle_disposable")
    if not isinstance(raw, dict):
        ctx = kwargs.get("ctx")
        extra = getattr(ctx, "extra", None) if ctx is not None else None
        if isinstance(extra, dict):
            raw = extra.get("_lifecycle_disposable")
        if not isinstance(raw, dict):
            raw = kwargs.get("_lifecycle_disposable")
    if not isinstance(raw, dict):
        return None
    user = str(raw.get("username") or "").strip()
    password = str(raw.get("password") or "")
    if not user or not password:
        return None
    method = str(raw.get("login_method") or "post_form").strip().lower() or "post_form"
    if method != "post_form":
        return None
    out: dict[str, Any] = {
        "username": user,
        "password": password,
        "login_url": str(raw.get("login_url") or "/login").strip() or "/login",
        "logout_url": str(raw.get("logout_url") or "/logout").strip() or "/logout",
        "login_method": method,
        "username_field": str(raw.get("username_field") or "username").strip() or "username",
        "password_field": str(raw.get("password_field") or "password").strip() or "password",
        "protected_path": str(raw.get("protected_path") or "/app").strip() or "/app",
    }
    label = str(raw.get("profile_label") or "").strip()
    if label:
        out["profile_label"] = label[:80]
    return out


def _absolute_or_url(base_url: str, path_or_url: str) -> str:
    """Join path to base, or return absolute http(s) URLs unchanged."""
    from attestra.automated_vapt.testing._http import absolute

    raw = (path_or_url or "").strip()
    if not raw:
        return absolute(base_url, "/")
    scheme = (urlsplit(raw).scheme or "").lower()
    if scheme in ("http", "https"):
        return raw
    return absolute(base_url, raw)


def _check_previous_session(client, protected: str, first_jar: Mapping[str, str], second_jar: Mapping[str, str]) -> dict[str, Any]:
    """After a second login, is the FIRST session still accepted? Informational (lab only)."""
    from attestra.automated_vapt.testing._http import clear_cookies

    first, second = session_values(first_jar), session_values(second_jar)
    if not first or first == second:
        return _not_run("no distinct earlier session to compare")
    cls = None
    clear_cookies(client)
    try:
        for k, v in first.items():
            client.cookies.set(k, v)
        cls = classify_httpx(client.get(protected, follow_redirects=False))
    except Exception:
        cls = None
    finally:
        clear_cookies(client)
        try:
            for k, v in dict(second_jar).items():
                client.cookies.set(k, v)
        except Exception:
            pass
    if cls is None:
        return _not_run("earlier-session probe failed")
    if cls.cls is ResponseClass.APP_OK:
        return {"result": CONCURRENT_ALLOWED, "reason": "earlier session still accepted after a new login"}
    if cls.cls in (ResponseClass.APP_AUTH_DENIED, ResponseClass.AUTH_REDIRECT, ResponseClass.AUTH_EXPIRED):
        return {"result": SINGLE_SESSION, "reason": "earlier session refused after a new login"}
    return _not_run(f"earlier-session probe answered {cls.cls.value}")


def _set_cookie_lines(resp: Any) -> list[str]:
    headers = getattr(resp, "headers", None)
    if headers is None:
        return []
    get_list = getattr(headers, "get_list", None)
    if callable(get_list):
        return [str(v) for v in get_list("set-cookie")]
    raw = headers.get("set-cookie") if hasattr(headers, "get") else None
    return [str(raw)] if raw else []


def _jar(client: Any) -> dict[str, str]:
    jar = getattr(client, "cookies", None)
    try:
        return {str(k): str(v) for k, v in dict(jar or {}).items()}
    except Exception:
        return {}


def _identity_label(auth: Any) -> str:
    pid = getattr(auth, "profile_id", None)
    return f"profile#{pid}" if pid is not None else "lab-mock-account"


def _run_lab(client, base_url: str, **kwargs) -> dict[str, Any]:
    """Login twice / logout / replay against an in-process lab mock (never a live target)."""
    from attestra.automated_vapt.testing._http import absolute, clear_cookies

    user = str(kwargs.get("lab_user") or "viewer")
    pw = str(kwargs.get("lab_password") or "viewer-pass")
    protected = absolute(base_url, str(kwargs.get("protected_path") or "/app"))
    samples = []

    def do_login() -> Any:
        return client.post(absolute(base_url, "/login"), data={"username": user, "password": pw}, follow_redirects=False)

    clear_cookies(client)
    first = do_login()
    first_jar = _jar(client)
    lines = _set_cookie_lines(first)
    if int(getattr(first, "status_code", 0) or 0) not in (200, 302, 303) or not session_values(first_jar):
        return {
            "test_id": TEST_ID, "category": CATEGORY, "status_hint": "NOT_TESTED", "skip_reason": "no_lab_login",
            "observations": {"detail": "lab login did not yield a session cookie", "test_mode": MODE_NOT_TESTED,
                             "properties": _all_not_tested("lab login did not yield a session cookie")},
            "finding_candidate": False, "evidence_hints": [], "validity_samples": [],
        }
    # Second login while presenting the first session id (fixation / static id check).
    do_login()
    second_jar = _jar(client)
    rotation = assess_rotation(first_jar, second_jar)
    concurrent = _check_previous_session(client, protected, first_jar, second_jar)
    cookie_flags = cookie_flag_posture(lines, https=str(base_url).lower().startswith("https://"))

    authed = client.get(protected, follow_redirects=False)
    authed_cls = classify_httpx(authed, authed=True)
    samples.append(authed_cls)
    old_cookies = session_values(second_jar)
    client.get(absolute(base_url, "/logout"), follow_redirects=False)
    clear_cookies(client)
    replay = None
    if old_cookies:
        try:
            for k, v in old_cookies.items():
                client.cookies.set(k, v)
        except Exception:
            pass
        replay = client.get(protected, follow_redirects=False)
    replay_cls = classify_httpx(replay) if replay is not None else None
    if replay_cls is not None:
        samples.append(replay_cls)
    logout = assess_logout(replay_cls.cls if replay_cls is not None else None)
    if authed_cls.cls is not ResponseClass.APP_OK:
        logout = {"result": NOT_ASSESSED, "reason": "protected page not reachable with the session"}
    clear_cookies(client)
    expiry = expiry_posture(lines)
    if any(is_blocking(c) for c in samples):
        return {
            "test_id": TEST_ID, "category": CATEGORY, "status_hint": "BLOCKED", "skip_reason": skip_reason_for(samples),
            "observations": {
                "mode": "lab", "test_mode": MODE_CONTROLLED_LAB, "rotation": rotation,
                "logout": {"result": NOT_ASSESSED}, "expiry": expiry, "cookie_flags": cookie_flags,
                "concurrent_sessions": concurrent,
                "properties": tested_properties(rotation=rotation, logout=_not_run("blocked"), expiry=expiry,
                                                cookie_flags=cookie_flags, concurrent=concurrent),
            },
            "finding_candidate": False, "evidence_hints": [], "validity_samples": samples_to_json(samples),
        }
    finding = rotation["result"] == NOT_ROTATED or logout["result"] == NOT_INVALIDATED
    result = {
        "test_id": TEST_ID,
        "category": CATEGORY,
        "observations": {
            "mode": "lab",
            "test_mode": MODE_CONTROLLED_LAB,
            "identity": "lab-mock-account",
            "rotation": rotation,
            "logout": logout,
            "expiry": expiry,
            "cookie_flags": cookie_flags,
            "concurrent_sessions": concurrent,
            "properties": tested_properties(
                rotation=rotation, logout=logout, expiry=expiry, cookie_flags=cookie_flags, concurrent=concurrent
            ),
            "replay_class": replay_cls.cls.value if replay_cls is not None else None,
            "replay_denied": bool(replay_cls is not None and is_security_control_evidence(replay_cls)),
        },
        "finding_candidate": finding,
        "detail": ", ".join(
            x for x in (
                "session id not rotated on login" if rotation["result"] == NOT_ROTATED else "",
                "logout does not invalidate the session" if logout["result"] == NOT_INVALIDATED else "",
            ) if x
        ) or "session rotated on login and invalidated on logout",
        "evidence_hints": ["POST /login x2 (session ids compared, values not stored)", "GET /logout", "GET protected with old id"],
        "validity_samples": samples_to_json(samples),
    }
    if not finding and NOT_ASSESSED in (rotation["result"], logout["result"]):
        result["status_hint"] = "INCONCLUSIVE"
        result["skip_reason"] = "lifecycle_partially_assessed"
    return result


def _run_active_session(client, base_url: str, disposable: Mapping[str, Any], **kwargs) -> dict[str, Any]:
    """Login/logout/replay with disposable credentials on a fresh cookie jar.

    Never reads or clears engagement ``SessionAuth.headers``. WSTG-SESS-03/06/10:
    rotation, logout invalidation, and cross-jar old-session replay after logout.
    """
    from attestra.automated_vapt.testing._http import clear_cookies

    user = str(disposable["username"])
    password = str(disposable["password"])
    login_url = _absolute_or_url(base_url, str(disposable["login_url"]))
    logout_url = _absolute_or_url(base_url, str(disposable["logout_url"]))
    protected = _absolute_or_url(base_url, str(disposable["protected_path"]))
    user_field = str(disposable.get("username_field") or "username")
    pass_field = str(disposable.get("password_field") or "password")
    identity = str(disposable.get("profile_label") or "disposable-lifecycle")
    samples = []

    def do_login() -> Any:
        return client.post(
            login_url,
            data={user_field: user, pass_field: password},
            follow_redirects=False,
        )

    # Fresh jar: do not carry primary engagement cookies into disposable login.
    clear_cookies(client)
    first = do_login()
    first_jar = _jar(client)
    lines = _set_cookie_lines(first)
    status = int(getattr(first, "status_code", 0) or 0)
    first_cls = classify_httpx(first)
    if is_blocking(first_cls):
        samples.append(first_cls)
        return {
            "test_id": TEST_ID,
            "category": CATEGORY,
            "status_hint": "BLOCKED",
            "skip_reason": skip_reason_for(samples),
            "observations": {
                "mode": "active_session",
                "test_mode": MODE_ACTIVE_SESSION,
                "identity": identity,
                "detail": "login answered by a security control",
                "properties": _all_not_tested("login blocked by security control"),
            },
            "finding_candidate": False,
            "evidence_hints": ["POST disposable login (blocked)"],
            "validity_samples": samples_to_json(samples),
        }
    if status not in (200, 302, 303) or not session_values(first_jar):
        return {
            "test_id": TEST_ID,
            "category": CATEGORY,
            "status_hint": "NOT_TESTED",
            "skip_reason": "no_disposable_login_session",
            "observations": {
                "mode": "active_session",
                "test_mode": MODE_NOT_TESTED,
                "identity": identity,
                "detail": "disposable login did not yield a session cookie",
                "properties": _all_not_tested("disposable login did not yield a session cookie"),
            },
            "finding_candidate": False,
            "evidence_hints": [],
            "validity_samples": [],
        }

    # Second login while presenting the first session id (fixation / rotation).
    do_login()
    second_jar = _jar(client)
    rotation = assess_rotation(first_jar, second_jar)
    concurrent = _check_previous_session(client, protected, first_jar, second_jar)
    cookie_flags = cookie_flag_posture(lines, https=str(base_url).lower().startswith("https://"))

    authed = client.get(protected, follow_redirects=False)
    authed_cls = classify_httpx(authed, authed=True)
    samples.append(authed_cls)
    old_cookies = session_values(second_jar)

    client.get(logout_url, follow_redirects=False)

    # Multi-browser / cross-jar replay (WSTG-SESS-10): fresh jar + old session cookies.
    clear_cookies(client)
    replay = None
    if old_cookies:
        try:
            for k, v in old_cookies.items():
                client.cookies.set(k, v)
        except Exception:
            pass
        replay = client.get(protected, follow_redirects=False)
    replay_cls = classify_httpx(replay) if replay is not None else None
    if replay_cls is not None:
        samples.append(replay_cls)
    logout = assess_logout(replay_cls.cls if replay_cls is not None else None)
    if authed_cls.cls is not ResponseClass.APP_OK:
        logout = {"result": NOT_ASSESSED, "reason": "protected page not reachable with the session"}
    clear_cookies(client)
    expiry = expiry_posture(lines)

    if any(is_blocking(c) for c in samples):
        return {
            "test_id": TEST_ID,
            "category": CATEGORY,
            "status_hint": "BLOCKED",
            "skip_reason": skip_reason_for(samples),
            "observations": {
                "mode": "active_session",
                "test_mode": MODE_ACTIVE_SESSION,
                "identity": identity,
                "rotation": rotation,
                "logout": {"result": NOT_ASSESSED},
                "expiry": expiry,
                "cookie_flags": cookie_flags,
                "concurrent_sessions": concurrent,
                "cross_jar_replay": True,
                "properties": tested_properties(
                    rotation=rotation,
                    logout=_not_run("blocked"),
                    expiry=expiry,
                    cookie_flags=cookie_flags,
                    concurrent=concurrent,
                ),
            },
            "finding_candidate": False,
            "evidence_hints": [],
            "validity_samples": samples_to_json(samples),
        }

    finding = rotation["result"] == NOT_ROTATED or logout["result"] == NOT_INVALIDATED
    result: dict[str, Any] = {
        "test_id": TEST_ID,
        "category": CATEGORY,
        "observations": {
            "mode": "active_session",
            "test_mode": MODE_ACTIVE_SESSION,
            "identity": identity,
            "rotation": rotation,
            "logout": logout,
            "expiry": expiry,
            "cookie_flags": cookie_flags,
            "concurrent_sessions": concurrent,
            "cross_jar_replay": True,
            "properties": tested_properties(
                rotation=rotation,
                logout=logout,
                expiry=expiry,
                cookie_flags=cookie_flags,
                concurrent=concurrent,
            ),
            "replay_class": replay_cls.cls.value if replay_cls is not None else None,
            "replay_denied": bool(replay_cls is not None and is_security_control_evidence(replay_cls)),
        },
        "finding_candidate": finding,
        "detail": ", ".join(
            x
            for x in (
                "session id not rotated on login" if rotation["result"] == NOT_ROTATED else "",
                "logout does not invalidate the session" if logout["result"] == NOT_INVALIDATED else "",
            )
            if x
        )
        or "session rotated on login and invalidated on logout",
        "evidence_hints": [
            "POST disposable login x2 (session ids compared, values not stored)",
            "GET disposable logout",
            "GET protected with old id on fresh cookie jar (cross-jar replay)",
        ],
        "validity_samples": samples_to_json(samples),
    }
    if not finding and NOT_ASSESSED in (rotation["result"], logout["result"]):
        # Never claim PASS when rotation/logout were not assessed.
        result["status_hint"] = "INCONCLUSIVE"
        result["skip_reason"] = "lifecycle_partially_assessed"
    return result


def _run_engagement(client, base_url: str, auth: Any, **kwargs) -> dict[str, Any]:
    """Passive only: never logs the engagement session in or out."""
    from attestra.automated_vapt.testing._http import find_jwt_candidates
    from attestra.automated_vapt.testing._session import probe_urls, request_auth
    from attestra.automated_vapt.testing.jwt_posture import assess_tokens

    header_map = {str(k): str(v) for k, v in dict(getattr(auth, "headers", None) or {}).items()}
    jwt = assess_tokens(find_jwt_candidates(*[f"{k}={v}" for k, v in header_map.items()]))
    lines: list[str] = []
    samples = []
    for url in probe_urls(base_url, kwargs, api=False, limit=2):
        try:
            pair = request_auth(client, "GET", url, auth, base_url)
        except Exception:
            continue
        from attestra.automated_vapt.core.response_classifier import classify_pair

        samples.append(classify_pair(pair, authed=True))
        for k, v in (pair.response_headers or {}).items():
            if str(k).lower() == "set-cookie":
                lines.extend(str(v).split("\n"))
    expiry = expiry_posture(lines, jwt)
    cookie_flags = cookie_flag_posture(lines, https=str(base_url).lower().startswith("https://"))
    rotation = _not_run("needs a login flow; not run against the live engagement session")
    logout = _not_run("logging out would end the engagement session; not run")
    concurrent = _not_run("needs a second login; not run against the live engagement session")
    finding = bool(expiry["long_lived_session_cookies"]) or "missing_exp" in jwt.get("high_issues", [])
    result: dict[str, Any] = {
        "test_id": TEST_ID,
        "category": CATEGORY,
        "observations": {
            "mode": "engagement_session",
            "test_mode": MODE_PASSIVE,
            "identity": _identity_label(auth),
            "rotation": rotation,
            "logout": logout,
            "expiry": expiry,
            "cookie_flags": cookie_flags,
            "concurrent_sessions": concurrent,
            "properties": tested_properties(
                rotation=rotation, logout=logout, expiry=expiry, cookie_flags=cookie_flags, concurrent=concurrent
            ),
        },
        "finding_candidate": finding,
        "evidence_hints": ["passive Set-Cookie / JWT lifetime observation"],
        "validity_samples": samples_to_json(samples),
    }
    if any(is_blocking(c) for c in samples) and not finding:
        result["status_hint"] = "BLOCKED"
        result["skip_reason"] = skip_reason_for(samples)
    elif not finding:
        # Rotation/logout were not assessed: never claim a full PASS.
        result["status_hint"] = "INCONCLUSIVE"
        result["skip_reason"] = "lifecycle_passive_only"
    return result


def _all_not_tested(reason: str) -> dict[str, dict[str, Any]]:
    none = _not_run(reason)
    props = tested_properties(rotation=none, logout=none, expiry={}, cookie_flags={}, concurrent=none)
    for row in props.values():
        row.setdefault("reason", reason)
    return props


def run(client, base_url: str, **kwargs) -> dict[str, Any]:
    """SESSLIFE entry point (same signature as other authz modules).

    Disposable lifecycle credentials (see module docstring /
    ``_extract_lifecycle_disposable``) take precedence over engagement
    ``_session_auth`` and run ``active_session`` on a fresh cookie jar.
    """
    from attestra.automated_vapt.testing._session import resolve_mode

    disposable = _extract_lifecycle_disposable(kwargs)
    if disposable is not None:
        return _run_active_session(client, base_url, disposable, **kwargs)

    mode, auth = resolve_mode(client, kwargs)
    if mode == "engagement":
        return _run_engagement(client, base_url, auth, **kwargs)
    if mode == "lab":
        return _run_lab(client, base_url, **kwargs)
    return {
        "test_id": TEST_ID,
        "category": CATEGORY,
        "status_hint": "NOT_TESTED",
        "skip_reason": "no_auth_session",
        "observations": {
            "detail": "no ready engagement login profile; session lifecycle not tested",
            "test_mode": MODE_NOT_TESTED,
            "properties": _all_not_tested("no ready engagement login profile"),
        },
        "finding_candidate": False,
        "evidence_hints": [],
        "validity_samples": [],
    }
