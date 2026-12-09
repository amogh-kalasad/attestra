"""Per-run WAF / CDN challenge status and authorized scanner allowlist header support.

Value-free summaries only: class names, hostnames, counts — never bodies, cookies,
tokens, or allowlist secret values. Challenges stay BLOCKED/INCONCLUSIVE via the
response classifier; this module never solves or conceals them.
"""

# @lat: [[run-validity-and-policy#WAF status and scanner allowlist]]

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from attestra.automated_vapt.core.response_classifier import BLOCKING_CLASSES, ResponseClass

# Infrastructure answers that mean WAF/CDN/rate-limit (not APP_AUTH_DENIED).
WAF_STATUS_CLASSES = frozenset(
    {ResponseClass.WAF_BLOCK.value, ResponseClass.CHALLENGE.value, ResponseClass.RATE_LIMITED.value}
)

_ENV_HEADER = "ATTESTRA_SCANNER_ALLOWLIST_HEADER"
_ENV_VALUE = "ATTESTRA_SCANNER_ALLOWLIST_VALUE"


def empty_waf_status() -> dict[str, Any]:
    """Fresh value-free WAF status object for ``ctx.extra['_waf']`` / result_json."""
    return {
        "detected": False,
        "classes_seen": [],
        "by_host": {},
        "by_module": {},
        "sample_count": 0,
        "allowlist_header": None,
    }


def _class_name(sample: Any) -> str:
    if sample is None:
        return ""
    if isinstance(sample, Mapping):
        raw = sample.get("cls") or sample.get("class") or ""
        return str(raw).strip().lower()
    cls = getattr(sample, "cls", None)
    if cls is None:
        return ""
    return str(getattr(cls, "value", cls) or "").strip().lower()


def _host_of(url: str | None) -> str:
    if not url:
        return ""
    try:
        host = (urlsplit(str(url)).hostname or "").lower()
    except Exception:  # noqa: BLE001 - bad URL → empty host bucket
        return ""
    return host


def merge_case_into_waf(
    status: dict[str, Any] | None,
    test_id: str,
    validity_samples_or_classifications: Sequence[Any] | None,
    url: str | None = None,
) -> dict[str, Any]:
    """Merge one case's validity samples into a WAF status object (mutates and returns it).

    Only ``waf_block`` / ``challenge`` / ``rate_limited`` set ``detected``. Ordinary
    ``app_auth_denied`` (application 403) does not.
    """
    out = status if isinstance(status, dict) else empty_waf_status()
    out.setdefault("detected", False)
    out.setdefault("classes_seen", [])
    out.setdefault("by_host", {})
    out.setdefault("by_module", {})
    out.setdefault("sample_count", 0)
    out.setdefault("allowlist_header", out.get("allowlist_header"))

    samples = list(validity_samples_or_classifications or ())
    if not samples:
        return out

    tid = str(test_id or "").strip().upper() or "UNKNOWN"
    host = _host_of(url)
    seen_infra: list[str] = []
    for sample in samples:
        name = _class_name(sample)
        if not name:
            continue
        out["sample_count"] = int(out.get("sample_count") or 0) + 1
        if name not in WAF_STATUS_CLASSES:
            continue
        if name not in seen_infra:
            seen_infra.append(name)
        if name not in out["classes_seen"]:
            out["classes_seen"].append(name)
        out["detected"] = True

    if not seen_infra:
        return out

    mod = out["by_module"].setdefault(tid, {"detected": False, "classes": []})
    mod["detected"] = True
    for name in seen_infra:
        if name not in mod["classes"]:
            mod["classes"].append(name)

    if host:
        bucket = out["by_host"].setdefault(host, {"detected": False, "classes": [], "sample_count": 0})
        bucket["detected"] = True
        bucket["sample_count"] = int(bucket.get("sample_count") or 0) + len(samples)
        for name in seen_infra:
            if name not in bucket["classes"]:
                bucket["classes"].append(name)

    return out


def seed_waf_from_prior(
    status: dict[str, Any] | None,
    *,
    prior_waf: Mapping[str, Any] | None = None,
    previous_validity: str | None = None,
) -> dict[str, Any]:
    """Optionally seed ``_waf`` from a prior run summary or run_validity state.

    Same-run planner often runs before cases; seeding from a previous execution lets
    ``cdn_detected`` / rate_profile reflect known edge blocks. Never copies secrets.
    """
    out = status if isinstance(status, dict) else empty_waf_status()
    if isinstance(prior_waf, Mapping) and prior_waf.get("detected"):
        out["detected"] = True
        for name in prior_waf.get("classes_seen") or ():
            n = str(name).strip().lower()
            if n in WAF_STATUS_CLASSES and n not in out["classes_seen"]:
                out["classes_seen"].append(n)
        # Keep prior host/module maps only as presence markers (no bodies).
        for host, bucket in (prior_waf.get("by_host") or {}).items():
            if not isinstance(bucket, Mapping) or not bucket.get("detected"):
                continue
            h = str(host).lower()
            dst = out["by_host"].setdefault(h, {"detected": False, "classes": [], "sample_count": 0})
            dst["detected"] = True
            for name in bucket.get("classes") or ():
                n = str(name).strip().lower()
                if n in WAF_STATUS_CLASSES and n not in dst["classes"]:
                    dst["classes"].append(n)
        return out

    state = (previous_validity or "").strip().upper()
    if state in {"CHALLENGE_DETECTED", "RATE_LIMITED", "PARTIALLY_BLOCKED"}:
        out["detected"] = True
        mapped = {
            "CHALLENGE_DETECTED": ResponseClass.CHALLENGE.value,
            "RATE_LIMITED": ResponseClass.RATE_LIMITED.value,
            "PARTIALLY_BLOCKED": ResponseClass.WAF_BLOCK.value,
        }.get(state)
        if mapped and mapped not in out["classes_seen"]:
            out["classes_seen"].append(mapped)
    return out


def public_waf_status(status: Mapping[str, Any] | None) -> dict[str, Any]:
    """Copy safe for result_json (header name only; no secret values)."""
    src = status if isinstance(status, Mapping) else {}
    header = src.get("allowlist_header")
    return {
        "detected": bool(src.get("detected")),
        "classes_seen": list(src.get("classes_seen") or []),
        "by_host": {
            str(h): {
                "detected": bool((b or {}).get("detected")),
                "classes": list((b or {}).get("classes") or []),
                "sample_count": int((b or {}).get("sample_count") or 0),
            }
            for h, b in (src.get("by_host") or {}).items()
            if isinstance(b, Mapping) or b is None
        },
        "by_module": {
            str(tid): {
                "detected": bool((b or {}).get("detected")),
                "classes": list((b or {}).get("classes") or []),
            }
            for tid, b in (src.get("by_module") or {}).items()
            if isinstance(b, Mapping) or b is None
        },
        "sample_count": int(src.get("sample_count") or 0),
        "allowlist_header": str(header)[:120] if header else None,
    }


def resolve_scanner_allowlist(extra: Mapping[str, Any] | None = None) -> dict[str, str] | None:
    """Resolve authorized scanner allowlist header name+value (in-memory only).

    Priority: ``extra['scanner_allowlist']`` dict → env header+value (with optional
    ``extra['scanner_allowlist_header']`` name override). Returns ``None`` when incomplete.
    Never log the value.
    """
    extra = extra or {}
    raw = extra.get("scanner_allowlist")
    if isinstance(raw, Mapping):
        name = str(raw.get("header") or raw.get("name") or "").strip()
        value = str(raw.get("value") or "").strip()
        if name and value:
            return {"header": name, "value": value}

    name = str(extra.get("scanner_allowlist_header") or "").strip()
    env_name = (os.environ.get(_ENV_HEADER) or "").strip()
    env_value = (os.environ.get(_ENV_VALUE) or "").strip()
    header = name or env_name
    if header and env_value:
        return {"header": header, "value": env_value}
    if env_name and env_value:
        return {"header": env_name, "value": env_value}
    return None


def allowlist_public_name(extra: Mapping[str, Any] | None = None) -> str | None:
    """Header name only for result_json / ``_waf.allowlist_header``."""
    resolved = resolve_scanner_allowlist(extra)
    if resolved:
        return resolved["header"]
    extra = extra or {}
    name = str(extra.get("scanner_allowlist_header") or "").strip()
    if name:
        return name
    env_name = (os.environ.get(_ENV_HEADER) or "").strip()
    return env_name or None


def apply_scanner_allowlist(auth: Any, extra: Mapping[str, Any] | None = None) -> str | None:
    """Inject resolved allowlist into ``SessionAuth.non_auth_headers`` (and ready headers).

    Returns the header **name** when applied, else ``None``. Adds the secret to
    ``redact_values``. Same origin rules as existing Extra Headers via ``extra_headers_for``.
    """
    resolved = resolve_scanner_allowlist(extra)
    if not resolved or auth is None:
        return None
    name, value = resolved["header"], resolved["value"]
    non_auth = getattr(auth, "non_auth_headers", None)
    if not isinstance(non_auth, dict):
        try:
            auth.non_auth_headers = {}
            non_auth = auth.non_auth_headers
        except Exception:  # noqa: BLE001
            return None
    # Do not overwrite an Extra Header already configured on the profile with the same name.
    if name not in non_auth:
        non_auth[name] = value
    headers = getattr(auth, "headers", None)
    if isinstance(headers, dict) and getattr(auth, "status", "") == "ready":
        headers.setdefault(name, value)
    redacts = tuple(getattr(auth, "redact_values", ()) or ())
    if value and value not in redacts:
        auth.redact_values = tuple(sorted(set(redacts) | {value}, key=len, reverse=True))
    return name


def samples_from_case_result(case_result: Mapping[str, Any] | None) -> list[Any]:
    """Pull validity samples from a case/module result before they are stripped."""
    if not isinstance(case_result, Mapping):
        return []
    module = case_result.get("module") if isinstance(case_result.get("module"), dict) else case_result
    samples = (module or {}).get("validity_samples") if isinstance(module, Mapping) else None
    if samples:
        return list(samples)
    # Fallback: case_validity by_class keys are not per-sample; skip.
    return []


def update_ctx_waf_from_case(ctx_extra: dict[str, Any], test_id: str, case_result: Mapping[str, Any], *, url: str | None = None) -> dict[str, Any]:
    """Ensure ``ctx_extra['_waf']`` exists and merge this case's samples into it."""
    status = ctx_extra.get("_waf")
    if not isinstance(status, dict):
        status = empty_waf_status()
        name = allowlist_public_name(ctx_extra)
        if name:
            status["allowlist_header"] = name
        ctx_extra["_waf"] = status
    samples = samples_from_case_result(case_result)
    target = url or str(case_result.get("finding_location") or "") or None
    return merge_case_into_waf(status, test_id, samples, url=target)


# Re-export classifier blocking set for callers that only import waf_status.
INFRA_BLOCKING = frozenset(c.value for c in BLOCKING_CLASSES)

