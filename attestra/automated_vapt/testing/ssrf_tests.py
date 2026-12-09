"""Scoped SSRF canary (catalogue SSRF).

Probes in-scope URL-fetcher parameters with an Attestra-controlled canary marker.
Never targets cloud metadata / link-local as the *payload destination*. Runs only
when the FND-02 target-environment policy allowed it for this execution
(``ctx.extra["_intrusive_policy"]["SSRF"]``, see
[[attestra/automated_vapt/core/intrusive_policy.py]]); Attestra's own environment
setting plays no part. Lab fixtures may reflect a canary when they fetch the
supplied URL; findings require canary reflection or a clear fetch-error proof.

Fetcher discovery uses captured API URLs and query keys matching
``_URL_PARAM_NAMES`` (not only paths containing ``fetch``), JS-discovered
endpoints with those query keys, and OpenAPI/inventory ops with matching query
params. Operators may set ``ATTESTRA_SSRF_CANARY_URL`` to an Attestra-controlled
callback host (must not be metadata/loopback — see
[[attestra/automated_vapt/testing/ssrf_tests.py#is_blocked_ssrf_destination]]).
"""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from attestra.automated_vapt.core import intrusive_policy
from attestra.automated_vapt.core.response_classifier import classify_pair, mark_blocked_if_needed, samples_to_json
from attestra.automated_vapt.testing._http import absolute, request_pair
from attestra.automated_vapt.testing._session import (
    SKIP_NO_AUTH_SESSION,
    is_lab_client,
    request_auth,
    resolve_mode,
    skip_result,
)

# @lat: [[architecture#Remaining gaps plan (auth depth)]]

CANARY_TOKEN = "attestra-ssrf-canary-7f3a"
_DEFAULT_CANARY_URL = f"https://canary.attestra.invalid/probe?token={CANARY_TOKEN}"

# Destinations we never ask the target to fetch in production (metadata / link-local).
_BLOCKED_HOST_RE = re.compile(
    r"(?i)^(169\.254\.|127\.|0\.0\.0\.0|\[?::1\]?|metadata\.google|"
    r"metadata\.azure|instance-data|localhost)$"
)

_URL_PARAM_NAMES = ("url", "uri", "target", "src", "source", "webhook", "callback", "fetch", "link")
_URL_PARAM_SET = frozenset(_URL_PARAM_NAMES)
_PATH_FETCHER_HINTS = ("fetch", "proxy", "webhook", "callback", "outbound", "preview")
_MAX_PROBES = 6

SKIP_DISABLED = "ssrf_probe_disabled"
SKIP_POLICY_DENIED = "policy_denied"
SKIP_NO_FETCHER = "no_ssrf_fetcher_param"


def probe_enabled(ctx: Any | None = None) -> bool:
    """True only when the FND-02 decision for this execution allows SSRF (absent => False)."""
    return intrusive_policy.decision_from_ctx(ctx, "SSRF").allow


def _forced(client: Any, kwargs: dict[str, Any]) -> bool:
    """``force=True`` is a unit-test hook honoured only for in-process lab mock clients."""
    return bool(kwargs.get("force")) and is_lab_client(client)


def is_blocked_ssrf_destination(url: str) -> bool:
    host = (urlsplit(url or "").hostname or "").strip().lower()
    if not host:
        return True
    if host in {"localhost", "metadata.google.internal", "metadata"}:
        return True
    if host.startswith("169.254.") or host.startswith("127.") or host == "::1":
        return True
    return bool(_BLOCKED_HOST_RE.match(host))


def canary_url() -> str:
    """Operator-controlled callback via ``ATTESTRA_SSRF_CANARY_URL``, else built-in invalid host."""
    return (os.environ.get("ATTESTRA_SSRF_CANARY_URL") or _DEFAULT_CANARY_URL).strip()


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


def _op_as_dict(op: Any) -> dict[str, Any]:
    if hasattr(op, "to_dict"):
        return op.to_dict()
    if isinstance(op, dict):
        return dict(op)
    return {}


def _param_name_location(raw: Any) -> tuple[str, str]:
    if isinstance(raw, dict):
        return str(raw.get("name") or "").lower(), str(raw.get("location") or "").lower()
    return str(getattr(raw, "name", "") or "").lower(), str(getattr(raw, "location", "") or "").lower()


def _candidate_urls(base_url: str, ctx: Any | None, *, include_lab_default: bool = True) -> list[tuple[str, str]]:
    """Return (url, param_name) pairs that look like URL fetchers.

    Discovery sources (Eng14 Sprint 3):
    - Lab default ``/api/fetch?url=`` when ``include_lab_default``
    - Captured API URLs whose query keys match ``_URL_PARAM_NAMES`` (even without
      ``fetch`` in the path), plus path-hint fetchers defaulting to ``url``
    - JS-discovered endpoints listing those query keys
    - OpenAPI / inventory ops (``_api_inventory_ops``) with matching query params
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(endpoint: str, param: str) -> None:
        ep = (endpoint or "").split("?", 1)[0].strip()
        pname = (param or "url").lower()
        if not ep or "{" in ep:
            return
        key = f"{ep}|{pname}"
        if key in seen:
            return
        seen.add(key)
        out.append((ep, pname))

    if include_lab_default:
        add(absolute(base_url, "/api/fetch"), "url")

    if ctx is None:
        return out[:_MAX_PROBES]

    extra = getattr(ctx, "extra", {}) or {}
    api_root = str(extra.get("_api_base_url") or base_url)

    for raw in list(extra.get("_capture_api_urls") or []):
        u = str(raw or "").strip()
        if not u:
            continue
        parts = urlsplit(u if "://" in u else absolute(api_root, u))
        endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        qnames = {k.lower() for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
        matched = [n for n in _URL_PARAM_NAMES if n in qnames]
        if matched:
            for name in matched:
                add(endpoint, name)
            continue
        path_low = (parts.path or "").lower()
        if any(h in path_low for h in _PATH_FETCHER_HINTS):
            add(endpoint, "url")

    js = extra.get("_js_api") or {}
    for ep in (js.get("endpoints_list") or []) if isinstance(js, dict) else []:
        path = ep.get("path") if isinstance(ep, dict) else getattr(ep, "path", "")
        qkeys = ep.get("query_keys") if isinstance(ep, dict) else getattr(ep, "query_keys", ()) or ()
        for q in qkeys or ():
            qn = str(q).lower()
            if qn in _URL_PARAM_SET and path:
                add(absolute(api_root, str(path)), qn)

    for op in extra.get("_api_inventory_ops") or []:
        d = _op_as_dict(op)
        path = str(d.get("path") or "")
        method = str(d.get("method") or "GET").upper()
        if method not in ("GET", "HEAD") or not path or "{" in path:
            continue
        if d.get("in_scope") is False:
            continue
        for raw_p in d.get("params") or []:
            name, loc = _param_name_location(raw_p)
            if name not in _URL_PARAM_SET:
                continue
            if loc and loc not in ("query", "querystring"):
                continue
            server = str(d.get("server") or "").strip()
            add(absolute(server or api_root, path), name)

    return out[:_MAX_PROBES]


def run(client, base_url: str, **kwargs) -> dict[str, Any]:
    ctx = kwargs.get("ctx")
    decision = intrusive_policy.decision_from_ctx(ctx, "SSRF")
    if not decision.allow and not _forced(client, kwargs):
        return intrusive_policy.skip_payload("SSRF", "injection", decision, disabled_reason=SKIP_DISABLED)

    mode, auth = resolve_mode(client, kwargs)
    if mode == "skip":
        return skip_result(
            "SSRF",
            "injection",
            SKIP_NO_AUTH_SESSION,
            "engagement login profile not ready; skipped lab /api/fetch SSRF probes",
        )

    canary = canary_url()
    if is_blocked_ssrf_destination(canary):
        # Misconfigured canary — refuse rather than point at metadata.
        return {
            "test_id": "SSRF",
            "category": "injection",
            "status_hint": "SKIPPED",
            "skip_reason": SKIP_DISABLED,
            "observations": {"detail": "canary URL host is blocked (metadata/loopback)"},
            "finding_candidate": False,
            "evidence_hints": [],
        }

    candidates = _candidate_urls(base_url, ctx, include_lab_default=(mode != "engagement"))
    if not candidates:
        return {
            "test_id": "SSRF",
            "category": "injection",
            "status_hint": "SKIPPED",
            "skip_reason": SKIP_NO_FETCHER,
            "observations": {
                "detail": "no URL-fetcher parameters discovered",
                "params_tried": [],
                "paths_tried": [],
            },
            "finding_candidate": False,
            "evidence_hints": [],
        }

    observations: list[dict[str, Any]] = []
    evidence = []
    samples = []
    finding = False
    for endpoint, param in candidates:
        probe = _with_param(endpoint, param, canary)
        if auth is not None:
            pair = request_auth(client, "GET", probe, auth, base_url, follow_redirects=False)
        else:
            pair = request_pair(client, "GET", probe, follow_redirects=False)
        body = pair.response_body or ""
        samples.append(classify_pair(pair, authed=auth is not None))
        reflected = CANARY_TOKEN in body or "attestra-ssrf-canary" in body.lower()
        # Lab vulnerable fetcher echoes body with canary= from our token query.
        lab_proof = "canary=" in body and CANARY_TOKEN.split("-")[-1] in body
        # Also accept lab's internal-service-banner when it fetched a blocked host *if* the
        # caller forced a metadata URL in tests — production path never sends those.
        row = {
            "path": urlsplit(endpoint).path or endpoint,
            "status": pair.status,
            "canary_reflected": reflected or lab_proof,
            "param": param,
            "response_class": samples[-1].cls.value,
        }
        observations.append(row)
        if reflected or lab_proof:
            finding = True
            evidence.append(pair)
            break

    canary_host = (urlsplit(canary).hostname or "").lower()
    result = {
        "test_id": "SSRF",
        "category": "injection",
        "observations": {
            "probes": observations,
            "canary_host": canary_host,
            "canary_from_env": bool((os.environ.get("ATTESTRA_SSRF_CANARY_URL") or "").strip()),
            "params_tried": sorted({p for _, p in candidates}),
            "paths_tried": [urlsplit(u).path or u for u, _ in candidates],
            "finding": finding,
        },
        "finding_candidate": finding,
        "evidence_pairs": evidence,
        "evidence_hints": [f"SSRF canary via {p}" for _, p in candidates[:3]],
        "policy_decision": decision.to_json(),
        "validity_samples": samples_to_json(samples),
    }
    return mark_blocked_if_needed(result, samples)
