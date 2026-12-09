"""Cross-identity authorization checks for automated VAPT (docx Phase 1 §2.1 / §2.2).

* :func:`run_function_level` — T19 broken *function-level* authorization (BFLA): the same
  API function is requested with the primary and the secondary engagement login profile
  (two independently authenticated roles) plus once without credentials, and the answers
  are compared.
* :func:`run_object_level` — T20 *object-level* authorization (IDOR / BOLA): object ids
  are harvested from each identity's **own** authenticated responses; each identity then
  asks for the other identity's objects. No ids are guessed or enumerated.

Safety: GET only, capped and paced, every request goes through ``capture_request`` and the
engagement scope validator (``replay_checks._do_get``). Evidence pairs are redacted with
both profiles' secret values. A missing / unready / identical second identity always
yields ``NOT_TESTED`` with a reason, never ``PASSED``. HTTP 200 alone is never a finding:
the lower identity must receive *substantive* data shaped like the owner's data while the
unauthenticated request is denied (so the function / object is genuinely protected).
"""

# @lat: [[architecture#Elite automated security testing#Authz test modules]]

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from attestra.automated_vapt.core import replay_checks as rc

NOT_TESTED = "NOT_TESTED"
INCONCLUSIVE = "INCONCLUSIVE"
BLOCKED = "BLOCKED"

# Value-free reason codes (persisted; never rename).
REASON_NO_PRIMARY = "no_auth_session"
REASON_NO_SECOND_ROLE = "no_second_role"
REASON_SAME_IDENTITY = "secondary_same_identity"
REASON_SAME_ROLE = "secondary_same_role"
REASON_ROLES_UNDECLARED = "role_names_not_declared"
REASON_NO_ROUTES = "no_authorized_routes"
REASON_NO_OWNED_OBJECTS = "no_identity_owned_objects"
REASON_NO_OBJECT_ENDPOINTS = "no_object_endpoints"

DEFAULT_FUNCTION_CAP = 15  # routes (3 requests each)
DEFAULT_OBJECT_CAP = 12  # object URLs (3 requests each)
EVIDENCE_BODY_BYTES = 4_000

# Paths never replayed even with GET (state-changing words in the path).
_UNSAFE_PATH_RE = re.compile(
    r"(?i)(?:^|[/_\-.])(logout|log-out|signout|sign-out|delete|remove|destroy|revoke|disable|"
    r"deactivate|reset|unsubscribe|cancel|approve|reject|purge|wipe|terminate|refresh)(?:$|[/_\-.?])"
)

# Sensitive function kinds, most specific first.
_FUNCTION_KINDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("admin", re.compile(r"(?i)/(?:admin|administrator|superuser|sudo|root|system|internal|debug|actuator|"
                         r"backoffice|back-office|management|manage|ops|"
                         r"get-admin-details)(?:/|$|\?)")),
    ("user_management", re.compile(r"(?i)/(?:users?|members?|accounts?|roles?|permissions?|invites?|"
                                   r"invitations?|staff|groups?|employees?)(?:/|$|\?)")),
    ("tenant_management", re.compile(r"(?i)/(?:tenants?|orgs?|organi[sz]ations?|workspaces?|companies|"
                                     r"company|customers?)(?:/|$|\?)")),
    ("billing", re.compile(r"(?i)/(?:billing|subscriptions?|invoices?|payments?|plans?|credits?|stripe|"
                           r"checkout|pricing-admin)(?:/|$|\?)")),
    # Eng14 / HarmonyPM-shaped write surfaces (also used when a GET twin appears in inventory).
    ("sensitive_write", re.compile(r"(?i)/(?:update-stakeholders|stakeholders?(?:/|$|\?)|"
                                   r"mass-?assign|bulk-?(?:update|edit|assign))")),
    ("privileged", re.compile(r"(?i)/(?:settings|config|configuration|audit|audit-log|keys?|api-keys|tokens?|"
                              r"secrets?|webhooks?|integrations?|exports?|reports?)(?:/|$|\?)")),
)
SENSITIVE_KINDS = frozenset(k for k, _ in _FUNCTION_KINDS)

# Object-level / IDOR-relevant path shapes (Eng14 meeting analytics and similar).
_OBJECT_LEVEL_PATH_RE = re.compile(
    r"(?i)/(?:get-meeting-analytic-data|meeting-analytic(?:s)?(?:-data)?|"
    r"get-(?:[a-z0-9\-]+-)?(?:detail|details|data|record|item)s?)/[^/?#]+"
)

# Role privilege rank (higher = more privileged). Attestra roles plus common names.
_ROLE_RANK: dict[str, int] = {
    "superadmin": 100, "super_admin": 100, "owner": 90, "admin": 90, "administrator": 90, "root": 100,
    "manager": 70, "lead": 70, "org_admin": 80, "tenant_admin": 80, "staff": 60,
    "editor": 50, "tester": 50, "member": 40, "user": 40, "standard": 40, "reviewer": 35,
    "auditor": 30, "client_viewer": 20, "viewer": 20, "readonly": 20, "read_only": 20, "guest": 10,
    "customer": 40, "client": 30,
}


def classify_function(url: str) -> str:
    """Return the sensitive function kind of a URL path, or ``"standard"``."""
    path = urlsplit(url or "").path or "/"
    for kind, rx in _FUNCTION_KINDS:
        if rx.search(path):
            return kind
    return "standard"


def role_rank(name: str | None) -> int | None:
    key = re.sub(r"[\s\-]+", "_", (name or "").strip().lower())
    if not key:
        return None
    if key in _ROLE_RANK:
        return _ROLE_RANK[key]
    for token, rank in sorted(_ROLE_RANK.items(), key=lambda kv: -len(kv[0])):
        if token in key:
            return rank
    return None


def role_name(auth: Any) -> str:
    """Declared role name of a login profile (non-secret), if the loader recorded it."""
    raw = getattr(auth, "role_name", "") or (getattr(auth, "cfg", None) or {}).get("role_name", "")
    return str(raw or "").strip()[:100]


def _fingerprint(auth: Any) -> str:
    """Value-free identity fingerprint (hash of auth header values) to detect a reused session."""
    headers = getattr(auth, "headers", None) or {}
    material = "|".join(
        f"{str(k).lower()}={v}" for k, v in sorted(headers.items())
        if str(k).lower() in ("authorization", "cookie", "x-auth-token", "x-access-token", "x-api-key")
    )
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest() if material else ""


def _ready(auth: Any) -> bool:
    return auth is not None and getattr(auth, "status", "") == "ready"


def identity_gate(ctx: Any) -> tuple[Any, Any, str, str]:
    """``(primary, secondary, reason, detail)``; ``reason`` empty when two identities are usable."""
    extra = getattr(ctx, "extra", {}) or {}
    primary = extra.get("_session_auth")
    secondary = extra.get("_secondary_session_auth")
    if not _ready(primary):
        return primary, secondary, REASON_NO_PRIMARY, "primary login profile not ready"
    if not _ready(secondary):
        st = getattr(secondary, "status", "none") if secondary is not None else "not configured"
        return primary, secondary, REASON_NO_SECOND_ROLE, (
            f"secondary (second-role) login profile {st}; two independently authenticated identities are required"
        )
    same_pid = (
        getattr(primary, "profile_id", None) is not None
        and getattr(primary, "profile_id", None) == getattr(secondary, "profile_id", None)
    )
    fp_a, fp_b = _fingerprint(primary), _fingerprint(secondary)
    if same_pid or (fp_a and fp_a == fp_b):
        return primary, secondary, REASON_SAME_IDENTITY, (
            "primary and secondary profiles resolve to the same identity / session; configure a second account"
        )
    return primary, secondary, "", ""


# ------------------------------------------------------------------ verdicts


def verdict(cap: rc.CaptureResult, *, authed: bool) -> str:
    """``data`` | ``denied`` | ``auth_401`` | ``auth_expired`` | ``blocked`` | ``error`` | ``network`` | ``other``."""
    from attestra.automated_vapt.core.response_classifier import BLOCKING_CLASSES, ResponseClass, classify_pair

    if not cap.ok or cap.pair is None:
        return "network"
    c = classify_pair(cap.pair, authed=authed)
    if c.cls in BLOCKING_CLASSES:
        return "blocked"
    if c.cls == ResponseClass.NETWORK_FAILED:
        return "network"
    if c.cls == ResponseClass.ORIGIN_ERROR:
        return "error"
    if c.cls == ResponseClass.AUTH_EXPIRED:
        return "auth_401" if int(cap.status or 0) == 401 else "auth_expired"
    if c.cls in (ResponseClass.APP_AUTH_DENIED, ResponseClass.AUTH_REDIRECT, ResponseClass.NOT_FOUND):
        return "denied"
    if c.cls == ResponseClass.APP_OK and cap.substantive:
        return "data"
    return "other"


def _resolve_401(v: str, alive: bool) -> str:
    """An authed 401 is a denial once the same identity proved its session elsewhere."""
    if v == "auth_401":
        return "denied" if alive else "auth_expired"
    return v


# ------------------------------------------------------------------ route discovery


@dataclass
class Route:
    url: str
    source: str
    kind: str = "standard"


def _safe_get_url(url: str) -> bool:
    if not url or not url.lower().startswith(("http://", "https://")):
        return False
    p = urlsplit(url)
    return not _UNSAFE_PATH_RE.search(p.path or "/")


def _in_origin(ctx: Any, url: str) -> bool:
    from attestra.automated_vapt.testing._session import same_origin

    root = getattr(ctx, "target_base_url", "") or ""
    api = rc._api_root(ctx) if root else ""
    return same_origin(url, root) or bool(api and same_origin(url, api))


def discover_routes(ctx: Any, *, cap: int = DEFAULT_FUNCTION_CAP) -> list[Route]:
    """Authorized API routes from configured lists, OpenAPI/HAR inventory, crawl captures and JS discovery.

    Sources (in priority order): ``ctx.extra['_authz_routes']`` (explicit configured route
    list), ``_api_inventory_ops`` (imported OpenAPI / Swagger / Postman / HAR; replay-safe GETs
    only), T01 200 API captures, ``_capture_api_urls``, then capture-safe JS endpoints. Only
    same-origin GET URLs without state-changing path words; sensitive functions first.
    """
    extra = getattr(ctx, "extra", {}) or {}
    root = rc._api_root(ctx) or getattr(ctx, "target_base_url", "")
    out: list[Route] = []
    seen: set[str] = set()

    def add(url: str, source: str) -> None:
        u = str(url or "").strip()
        if not u or u in seen or not _safe_get_url(u) or not _in_origin(ctx, u):
            return
        seen.add(u)
        out.append(Route(url=u, source=source, kind=classify_function(u)))

    for item in extra.get("_authz_routes") or []:
        if isinstance(item, dict):
            if str(item.get("method") or "GET").upper() != "GET":
                continue
            item = item.get("url") or item.get("path") or ""
        u = str(item or "")
        add(u if u.lower().startswith("http") else rc._abs(root, u), "configured")
    for op in extra.get("_api_inventory_ops") or []:
        try:
            if not getattr(op, "replay_safe", False):
                continue
            base = getattr(op, "server", "") or root
            add(rc._abs(base, getattr(op, "path", "")), f"inventory:{getattr(op, 'source', '') or 'api'}")
        except Exception:  # noqa: BLE001 - malformed inventory row
            continue
    from attestra.automated_vapt.testing._session import _pair_url_status

    for pair in extra.get("_http_pairs") or []:
        u, code = _pair_url_status(pair)
        if code == 200 and "/api" in (urlsplit(u).path or "").lower():
            add(u, "crawl")
    for u in extra.get("_capture_api_urls") or []:
        add(u, "capture")
    for ep in rc._endpoints_from_ctx(ctx):
        if getattr(ep, "capture_safe", False) and getattr(ep, "gettable", True) and not getattr(ep, "dynamic", False):
            add(rc._abs(root, ep.path), "js")
    # Sensitive functions first, stable otherwise.
    out.sort(key=lambda r: 0 if r.kind in SENSITIVE_KINDS else 1)
    return out[: max(1, int(cap))]


# ------------------------------------------------------------------ shared helpers


def _get(ctx: Any, url: str, auth: Any, *, strip: bool = False) -> rc.CaptureResult:
    headers = auth.headers_for(url, ctx.target_base_url) if auth is not None else {}
    if strip:
        headers = rc._strip_auth_headers(headers)
    return rc._do_get(
        url,
        headers=headers,
        scope=rc._build_scope(ctx, [url]),
        profile=getattr(ctx, "profile", "baseline"),
        client=(getattr(ctx, "extra", {}) or {}).get("httpx_client"),
        check_dns=not getattr(ctx, "allow_private", False),
        auth=auth,
    )


def _evidence(cap: rc.CaptureResult, *auths: Any) -> Any:
    from attestra.automated_vapt.testing._session import scrub_pair

    pair = cap.pair
    if pair is None:
        return None
    scrub_pair(pair, *auths)
    body = getattr(pair, "response_body", "") or ""
    if len(body) > EVIDENCE_BODY_BYTES:
        pair.response_body = body[:EVIDENCE_BODY_BYTES] + "\n…[truncated]"
    return pair


def _overall(outcomes: list[dict[str, Any]], findings: int) -> str:
    if findings:
        return "FINDING"
    if not outcomes:
        return NOT_TESTED
    states = {o["status"] for o in outcomes}
    if "PASSED" in states:
        return "PASSED"
    if states <= {BLOCKED}:
        return BLOCKED
    return INCONCLUSIVE


def _not_tested(test_id: str, check: str, reason: str, detail: str, **extra: Any) -> dict[str, Any]:
    return {
        "test_id": test_id,
        "check": check,
        "status": NOT_TESTED,
        "skip_reason": reason,
        "detail": detail,
        "category": "authorization",
        "endpoints": [],
        "finding_count": 0,
        "evidence_pairs": [],
        "finding_evidence_pairs": [],
        **extra,
    }


# ------------------------------------------------------------------ T19 function level


def run_function_level(
    ctx: Any,
    *,
    cap: int = DEFAULT_FUNCTION_CAP,
    sleep_s: float = rc.DEFAULT_SLEEP_S,
    clock_sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """T19 BFLA: compare one API function across two authorized roles (+ unauthenticated)."""
    check = "function_level_authz"
    primary, secondary, reason, detail = identity_gate(ctx)
    if reason:
        return _not_tested("T19", check, reason, detail)
    role_a, role_b = role_name(primary), role_name(secondary)
    rank_a, rank_b = role_rank(role_a), role_rank(role_b)
    roles = {"primary": role_a or None, "secondary": role_b or None, "primary_rank": rank_a, "secondary_rank": rank_b}
    if rank_a is not None and rank_b is not None and rank_a == rank_b:
        return _not_tested("T19", check, REASON_SAME_ROLE,
                           f"both profiles declare the same privilege level ({role_a!r} / {role_b!r})", roles=roles)
    routes = discover_routes(ctx, cap=cap)
    if not routes:
        return _not_tested("T19", check, REASON_NO_ROUTES,
                           "no authorized API routes from configured list, OpenAPI/HAR inventory, crawl or JS discovery",
                           roles=roles)
    # Which identity is the lower-privileged one (None = undeclared).
    lower: str | None = None
    if rank_a is not None and rank_b is not None:
        lower = "primary" if rank_a < rank_b else "secondary"

    raw: list[tuple[Route, rc.CaptureResult, rc.CaptureResult, rc.CaptureResult]] = []
    for r in routes:
        a = _get(ctx, r.url, primary)
        clock_sleep(sleep_s)
        b = _get(ctx, r.url, secondary)
        clock_sleep(sleep_s)
        n = _get(ctx, r.url, primary, strip=True)
        clock_sleep(sleep_s)
        raw.append((r, a, b, n))
    alive_a = any(verdict(a, authed=True) == "data" for _, a, _, _ in raw)
    alive_b = any(verdict(b, authed=True) == "data" for _, _, b, _ in raw)

    outcomes: list[dict[str, Any]] = []
    evidence: list[Any] = []
    finding_pairs: list[Any] = []
    findings = 0
    confirmed = 0
    for r, a, b, n in raw:
        va = _resolve_401(verdict(a, authed=True), alive_a)
        vb = _resolve_401(verdict(b, authed=True), alive_b)
        vn = verdict(n, authed=False)
        row: dict[str, Any] = {
            "url": r.url, "check": check, "function_kind": r.kind, "source": r.source,
            "primary_status": a.status, "secondary_status": b.status, "unauth_status": n.status,
            "primary": va, "secondary": vb, "unauth": vn, "finding": False,
        }
        pairs = [p for p in (_evidence(a, primary, secondary), _evidence(b, primary, secondary),
                             _evidence(n, primary, secondary)) if p is not None]
        if "blocked" in (va, vb, vn):
            row.update(status=BLOCKED, detail="WAF / challenge / rate limit answered; authorization not observable")
        elif "auth_expired" in (va, vb):
            row.update(status=INCONCLUSIVE, detail="a session looked expired (401 / login redirect) on this route")
        elif "error" in (va, vb) or "network" in (va, vb):
            row.update(status=INCONCLUSIVE, detail="server error or network failure; not evidence either way")
        elif vn == "data" and rc.responses_similar(a if va == "data" else b, n):
            row.update(status="PASSED", detail="public function (unauthenticated request receives the same data)",
                       public=True)
        elif va == "data" and vb == "data":
            similar = rc.responses_similar(a, b)
            if r.kind in SENSITIVE_KINDS and similar and vn != "data":
                if lower is None:
                    row.update(status=INCONCLUSIVE, detail=(
                        f"both identities reach sensitive {r.kind} function; role names not declared on the "
                        "profiles, so the expected access cannot be decided — review manually"),
                        reason=REASON_ROLES_UNDECLARED)
                else:
                    findings += 1
                    strong = r.kind in ("admin", "user_management", "tenant_management", "billing")
                    confirmed += 1 if strong else 0
                    row.update(status="FINDING", finding=True, detail=(
                        f"lower-privileged {lower} identity received substantive {r.kind} data shaped like the "
                        "higher role's response while unauthenticated access is denied"),
                        lower_identity=lower)
                    finding_pairs.extend(pairs)
            else:
                row.update(status="PASSED", detail=(
                    "shared non-sensitive function available to both roles" if r.kind not in SENSITIVE_KINDS
                    else "responses differ in shape between roles (role-specific views)"))
        elif {va, vb} == {"data", "denied"}:
            denied_side = "secondary" if vb == "denied" else "primary"
            if lower is not None and denied_side != lower:
                row.update(status=INCONCLUSIVE, detail=(
                    "the higher role is denied while the lower role receives data — unexpected; review manually"))
            else:
                row.update(status="PASSED", detail=f"role enforced: {denied_side} identity denied")
        elif va == "denied" and vb == "denied":
            row.update(status=INCONCLUSIVE, detail="both identities denied; function not usable by either test role")
        else:
            row.update(status=INCONCLUSIVE, detail="no substantive data for either role; nothing to compare")
        outcomes.append(row)
        evidence.extend(pairs)

    status = _overall(outcomes, findings)
    validation: dict[str, Any] = {}
    if findings:
        validation = {
            "status": "CONFIRMED" if confirmed == findings else "POTENTIAL",
            "confidence": "high" if confirmed == findings else "medium",
            "reasons": [f"{findings} sensitive function(s) answered the lower-privileged role like the higher role"],
            "cwe": 285,
            "title_suffix": "broken function-level authorization",
            "recommendation": (
                "Enforce role checks server-side on every privileged API function (deny by default); do not rely "
                "on hiding UI controls. Retest with the lower-privileged profile."
            ),
        }
    counts: dict[str, int] = {}
    for o in outcomes:
        counts[o["status"]] = counts.get(o["status"], 0) + 1
    return {
        "test_id": "T19",
        "check": check,
        "status": status,
        "detail": (
            f"function-level authz: {findings} finding(s) over {len(outcomes)} route(s) "
            f"({', '.join(f'{k}={v}' for k, v in sorted(counts.items()))}); roles primary={role_a or '?'} "
            f"secondary={role_b or '?'}"
        ),
        "category": "authorization",
        "roles": roles,
        "endpoints": outcomes,
        "finding_count": findings,
        "outcome_counts": counts,
        "validation": validation,
        "evidence_pairs": evidence,
        "finding_evidence_pairs": finding_pairs,
        "finding_title": "Broken function-level authorization on API endpoints" if findings else "",
        "finding_location": next((o["url"] for o in outcomes if o.get("finding")), ctx.target_base_url),
        "finding_cwe": 285,
        "finding_recommendation": validation.get("recommendation", ""),
    }


# ------------------------------------------------------------------ T20 object level


_ID_VALUE_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")


def _usable_id(v: str) -> bool:
    """Skip trivially shared ids (0/1, booleans) that cannot prove ownership."""
    s = str(v or "").strip()
    if not s or not _ID_VALUE_RE.match(s):
        return False
    if s.isdigit() and int(s) < 2:
        return False
    return s.lower() not in {"true", "false", "null", "none"}


def _ids(text: str) -> dict[str, set[str]]:
    return {k: {v for v in vals if _usable_id(v)} for k, vals in rc.harvest_ids(text or "").items()}


def _flat(d: dict[str, set[str]]) -> set[str]:
    out: set[str] = set()
    for vals in d.values():
        out |= vals
    return out


def _url_ids(url: str) -> set[str]:
    p = urlsplit(url)
    segs = {s for s in (p.path or "").split("/") if s}
    vals = {v for _, v in parse_qsl(p.query or "", keep_blank_values=False)}
    return {x for x in segs | vals if _usable_id(x)}


_TEMPLATE_RE = re.compile(r"\{[^/{}]+\}|:[A-Za-z_][A-Za-z0-9_]*")


def _fill_template(path: str, oid: str) -> str | None:
    if len(_TEMPLATE_RE.findall(path)) != 1:
        return None
    return _TEMPLATE_RE.sub(oid, path, count=1)


@dataclass
class _Harvest:
    ids: dict[str, set[str]] = field(default_factory=dict)
    seen_urls: list[str] = field(default_factory=list)
    alive: bool = False


_VERSION_SEG_RE = re.compile(r"(?i)^v\d{1,3}$")


def is_object_level_url(url: str) -> bool:
    """True when the path looks like an object lookup (trailing id / Eng14 meeting analytics)."""
    path = urlsplit(url or "").path or "/"
    if _OBJECT_LEVEL_PATH_RE.search(path):
        return True
    return not is_collection_url(url)


def is_collection_url(url: str) -> bool:
    """True when no path segment / query value looks like an object id (digits, uuid-ish)."""
    path = urlsplit(url or "").path or "/"
    if _OBJECT_LEVEL_PATH_RE.search(path):
        return False
    p = urlsplit(url)
    parts = [s for s in (p.path or "").split("/") if s] + [v for _, v in parse_qsl(p.query or "")]
    for seg in parts:
        if _VERSION_SEG_RE.match(seg):
            continue
        if any(ch.isdigit() for ch in seg) and _ID_VALUE_RE.match(seg):
            return False
    return True


def _harvest(ctx: Any, auth: Any, urls: list[str], sleep_s: float, clock_sleep: Callable[[float], None]) -> _Harvest:
    """Ownership inventory from collection endpoints only (object URLs are what we test)."""
    h = _Harvest()
    for u in [x for x in urls if is_collection_url(x)]:
        c = _get(ctx, u, auth)
        clock_sleep(sleep_s)
        if verdict(c, authed=True) != "data":
            continue
        h.alive = True
        h.seen_urls.append(u)
        for k, vals in _ids(c.body).items():
            h.ids.setdefault(k, set()).update(vals)
    return h


def object_candidates(ctx: Any, owned: set[str], *, cap: int) -> list[tuple[str, str, str]]:
    """``[(url, object_id, source)]`` for objects owned by one identity (no guessing).

    Concrete URLs already observed in authorized traffic whose path or query carries an
    owned id come first; then single-parameter inventory templates and JS IDOR-candidate
    endpoints filled with owned ids. ``ctx.extra['_authz_fixture_objects']`` (explicit
    controlled fixtures: ``{"url":..., "owner": "primary"|"secondary"}``) is handled by the caller.
    """
    extra = getattr(ctx, "extra", {}) or {}
    root = rc._api_root(ctx) or getattr(ctx, "target_base_url", "")
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    def add(url: str, oid: str, src: str) -> None:
        if url and url not in seen and _safe_get_url(url) and _in_origin(ctx, url):
            seen.add(url)
            out.append((url, oid, src))

    from attestra.automated_vapt.testing._session import _pair_url_status

    observed = [_pair_url_status(p)[0] for p in extra.get("_http_pairs") or []]
    observed += [str(u) for u in extra.get("_capture_api_urls") or []]
    observed += [str(u) for u in extra.get("_capture_urls") or []]
    for u in observed:
        hit = _url_ids(u) & owned
        if hit:
            add(u, sorted(hit)[0], "observed")
    ordered = sorted(owned, key=lambda x: (not x.isdigit(), x))[:3]
    for op in extra.get("_api_inventory_ops") or []:
        try:
            if str(getattr(op, "method", "")).upper() != "GET" or not getattr(op, "in_scope", True):
                continue
            path = str(getattr(op, "path", "") or "")
            if not getattr(op, "templated", False):
                continue
            for oid in ordered[:1]:
                filled = _fill_template(path, oid)
                if filled:
                    add(rc._abs(getattr(op, "server", "") or root, filled), oid, "inventory_template")
        except Exception:  # noqa: BLE001
            continue
    for ep in rc._endpoints_from_ctx(ctx):
        if not getattr(ep, "idor_candidate", False):
            continue
        for oid in ordered[:1]:
            u = rc._fill_idor_url(root, ep, oid)
            if u:
                add(u, oid, "js_candidate")
    return out[: max(1, int(cap))]


def run_object_level(
    ctx: Any,
    *,
    cap: int = DEFAULT_OBJECT_CAP,
    sleep_s: float = rc.DEFAULT_SLEEP_S,
    clock_sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """T20 object-level authz between two identities using only objects each identity owns."""
    check = "object_level_authz"
    primary, secondary, reason, detail = identity_gate(ctx)
    if reason:
        return _not_tested("T20", check, reason, detail)
    extra = getattr(ctx, "extra", {}) or {}
    seeds = [r.url for r in discover_routes(ctx, cap=max(cap, 10))]
    ha = _harvest(ctx, primary, seeds, sleep_s, clock_sleep)
    hb = _harvest(ctx, secondary, seeds, sleep_s, clock_sleep)
    ids_a, ids_b = _flat(ha.ids), _flat(hb.ids)
    own_a, own_b = ids_a - ids_b, ids_b - ids_a
    tenants_a, tenants_b = ha.ids.get("tenant_id", set()), hb.ids.get("tenant_id", set())
    scope_label = "cross_tenant" if tenants_a and tenants_b and not (tenants_a & tenants_b) else "cross_user"

    plan: list[tuple[str, str, str, str]] = []  # (url, oid, source, owner)
    for item in extra.get("_authz_fixture_objects") or []:
        if isinstance(item, dict) and item.get("url") and item.get("owner") in ("primary", "secondary"):
            plan.append((str(item["url"]), str(item.get("id") or ""), "fixture", str(item["owner"])))
    half = max(1, cap // 2)
    plan += [(u, o, s, "primary") for u, o, s in object_candidates(ctx, own_a, cap=half)] if own_a else []
    plan += [(u, o, s, "secondary") for u, o, s in object_candidates(ctx, own_b, cap=half)] if own_b else []
    plan = [p for p in plan if _safe_get_url(p[0]) and _in_origin(ctx, p[0])][: max(1, int(cap))]
    info = {"harvested_primary": len(ids_a), "harvested_secondary": len(ids_b),
            "owned_primary": len(own_a), "owned_secondary": len(own_b), "scope": scope_label}
    if not plan:
        if not own_a and not own_b:
            return _not_tested("T20", check, REASON_NO_OWNED_OBJECTS, (
                "no object ids exclusive to one test identity were found in authorized responses "
                "(ids are never guessed); add controlled fixture objects or more crawl coverage"), objects=info)
        return _not_tested("T20", check, REASON_NO_OBJECT_ENDPOINTS,
                           "identity-owned ids found but no object endpoint (observed URL / template) takes them",
                           objects=info)

    outcomes: list[dict[str, Any]] = []
    evidence: list[Any] = []
    finding_pairs: list[Any] = []
    findings = 0
    strong = 0
    for url, oid, src, owner in plan:
        own_auth, other_auth = (primary, secondary) if owner == "primary" else (secondary, primary)
        other = "secondary" if owner == "primary" else "primary"
        o = _get(ctx, url, own_auth)
        clock_sleep(sleep_s)
        x = _get(ctx, url, other_auth)
        clock_sleep(sleep_s)
        n = _get(ctx, url, own_auth, strip=True)
        clock_sleep(sleep_s)
        vo = _resolve_401(verdict(o, authed=True), ha.alive if owner == "primary" else hb.alive)
        vx = _resolve_401(verdict(x, authed=True), hb.alive if owner == "primary" else ha.alive)
        vn = verdict(n, authed=False)
        row: dict[str, Any] = {
            "url": url, "check": check, "source": src, "owner": owner, "probe_identity": other,
            "owner_status": o.status, "probe_status": x.status, "unauth_status": n.status,
            "owner_verdict": vo, "probe_verdict": vx, "unauth_verdict": vn, "finding": False,
            "object_id_present": bool(oid),
        }
        pairs = [p for p in (_evidence(o, primary, secondary), _evidence(x, primary, secondary),
                             _evidence(n, primary, secondary)) if p is not None]
        if "blocked" in (vo, vx, vn):
            row.update(status=BLOCKED, detail="WAF / challenge / rate limit answered; not observable")
        elif vo != "data":
            row.update(status=INCONCLUSIVE, detail=f"owner baseline not substantive ({vo}); object not usable")
        elif vn == "data" and rc.responses_similar(o, n):
            row.update(status="PASSED", detail="public object (unauthenticated request gets the same data)", public=True)
        elif vx == "data" and rc.responses_similar(o, x):
            findings += 1
            echoed = bool(oid) and oid in _flat(_ids(x.body))
            strong += 1 if echoed else 0
            row.update(status="FINDING", finding=True, scope=scope_label, owned_id_echoed=echoed, detail=(
                f"{other} identity read an object owned by the {owner} identity ({scope_label}); "
                + ("response carries the owner's object id" if echoed else "response shaped like the owner's data")))
            finding_pairs.extend(pairs)
        elif vx == "denied":
            row.update(status="PASSED", detail=f"object access denied for the {other} identity")
        elif vx in ("auth_expired", "error", "network"):
            row.update(status=INCONCLUSIVE, detail=f"probe identity answer not usable ({vx})")
        else:
            row.update(status="PASSED", detail="probe identity received no matching object data")
        outcomes.append(row)
        evidence.extend(pairs)

    status = _overall(outcomes, findings)
    validation: dict[str, Any] = {}
    if findings:
        validation = {
            "status": "CONFIRMED" if strong == findings else "POTENTIAL",
            "confidence": "high" if strong == findings else "medium",
            "reasons": [f"{findings} identity-owned object(s) were readable by the other test identity"],
            "cwe": 639,
            "title_suffix": "broken object-level authorization",
            "recommendation": (
                "Check object ownership / tenant membership server-side on every object lookup and answer 403/404 "
                "for objects the caller does not own."
            ),
        }
    counts: dict[str, int] = {}
    for r in outcomes:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {
        "test_id": "T20",
        "check": check,
        "status": status,
        "detail": (
            f"object-level authz: {findings} finding(s) over {len(outcomes)} object(s) "
            f"({', '.join(f'{k}={v}' for k, v in sorted(counts.items()))}); {scope_label}"
        ),
        "category": "authorization",
        "objects": info,
        "endpoints": outcomes,
        "finding_count": findings,
        "outcome_counts": counts,
        "validation": validation,
        "evidence_pairs": evidence,
        "finding_evidence_pairs": finding_pairs,
        "finding_title": "Broken object-level authorization (IDOR / BOLA)" if findings else "",
        "finding_location": next((r["url"] for r in outcomes if r.get("finding")), ctx.target_base_url),
        "finding_cwe": 639,
        "finding_recommendation": validation.get("recommendation", ""),
    }


__all__ = [
    "NOT_TESTED", "SENSITIVE_KINDS", "classify_function", "discover_routes", "identity_gate",
    "is_collection_url", "is_object_level_url", "object_candidates", "role_name", "role_rank",
    "run_function_level", "run_object_level", "verdict",
]
