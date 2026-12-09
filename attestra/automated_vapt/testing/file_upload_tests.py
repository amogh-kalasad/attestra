"""Safe file-upload probe (catalogue UPLOAD).

Uploads a benign HTML marker file only when the FND-02 target-environment policy
allowed UPLOAD for this execution (``ctx.extra["_intrusive_policy"]["UPLOAD"]``: env
flag on, active profile, scope policy, asset environment in the dev/demo allowlist and
a cleanup-plan acknowledgement). Never plants executable content intended for shared
hosting. Verifies whether the stored URL is reachable anonymously.

Prefers upload/multipart sinks from capture / JS / write-body inventory
([[attestra/automated_vapt/testing/sink_discovery.py#resolve_sinks]]); falls back to lab
``/api/upload`` when inventory is empty. No usable sink (all 404/405) → SKIPPED
``no_upload_endpoint`` — never PASSED.
"""

from __future__ import annotations

from typing import Any

from attestra.automated_vapt.core import intrusive_policy
from attestra.automated_vapt.core.response_classifier import (
    classify_httpx,
    classify_pair,
    is_blocking,
    mark_blocked_if_needed,
    samples_to_json,
    skip_reason_for,
)
from attestra.automated_vapt.testing._http import absolute, clear_cookies, login, request_pair
from attestra.automated_vapt.testing._session import (
    SKIP_NO_AUTH_SESSION,
    is_lab_client,
    resolve_mode,
    skip_result,
)
from attestra.automated_vapt.testing import sink_discovery as sinks

# @lat: [[architecture#Remaining gaps plan (auth depth)]]

MARKER = b"<html><!-- attestra-upload-marker --></html>"
MARKER_NAME = "attestra-probe.html"
SKIP_DISABLED = "upload_probe_disabled"
SKIP_POLICY_DENIED = "policy_denied"
SKIP_NO_ENDPOINT = sinks.SKIP_NO_UPLOAD_ENDPOINT


def probe_enabled(ctx: Any | None = None) -> bool:
    """True only when the FND-02 decision for this execution allows UPLOAD (absent => False)."""
    return intrusive_policy.decision_from_ctx(ctx, "UPLOAD").allow


def run(client, base_url: str, **kwargs) -> dict[str, Any]:
    decision = intrusive_policy.decision_from_ctx(kwargs.get("ctx"), "UPLOAD")
    # force=True is a unit-test hook honoured only for in-process lab mock clients.
    if not decision.allow and not (kwargs.get("force") and is_lab_client(client)):
        return intrusive_policy.skip_payload("UPLOAD", "file", decision, disabled_reason=SKIP_DISABLED)

    mode, auth = resolve_mode(client, kwargs)
    if mode == "skip":
        return skip_result(
            "UPLOAD",
            "file",
            SKIP_NO_AUTH_SESSION,
            "engagement login profile not ready; skipped upload probes",
        )

    resolved = sinks.resolve_sinks(
        base_url, kwargs.get("ctx"), kind=sinks.KIND_UPLOAD, max_sinks=sinks.MAX_SINKS
    )

    if mode == "lab" and auth is None:
        # Prefer authenticated session when lab login works; anon is also informative.
        try:
            clear_cookies(client)
            login(client, base_url, "account_a", "account-a-pass")
        except Exception:
            pass

    samples: list = []
    sinks_tried: list[dict[str, Any]] = []
    missing_only = True

    for sink in resolved.sinks:
        upload_url = sink.write_url
        session_headers = {}
        if auth is not None and hasattr(auth, "headers_for"):
            session_headers = auth.headers_for(upload_url, base_url) or {}
        try:
            r = client.request(
                sink.method or "POST",
                upload_url,
                files={"file": (MARKER_NAME, MARKER, "text/html")},
                headers=session_headers or None,
            )
        except Exception as exc:  # noqa: BLE001
            sinks_tried.append({"path": sink.path, "error": type(exc).__name__, "source": sink.source})
            continue

        status = int(getattr(r, "status_code", 0) or 0)
        body_text = getattr(r, "text", "") or ""
        up_cls = classify_httpx(r, authed=auth is not None)
        samples.append(up_cls)
        sinks_tried.append(
            {"path": sink.path, "upload_status": status, "source": sink.source, "response_class": up_cls.cls.value}
        )

        if is_blocking(up_cls):
            return {
                "test_id": "UPLOAD",
                "category": "file",
                "status_hint": "BLOCKED",
                "skip_reason": skip_reason_for(samples),
                "observations": {
                    "upload_status": status,
                    "response_class": up_cls.cls.value,
                    "sink_source": sink.source,
                    "sink_path": sink.path,
                    "sinks_tried": sinks_tried,
                    "paths_tried": [s.get("path") for s in sinks_tried if s.get("path")],
                    "detail": "upload answered by WAF/challenge/rate limit, not the application",
                },
                "finding_candidate": False,
                "evidence_hints": [],
                "validity_samples": samples_to_json(samples),
            }

        if sinks.is_missing_endpoint_status(status):
            continue

        missing_only = False
        stored_url = ""
        try:
            data = r.json()
            stored_url = str((data or {}).get("url") or "")
        except Exception:
            data = None

        if status in (401, 403):
            return {
                "test_id": "UPLOAD",
                "category": "file",
                "observations": {
                    "upload_status": status,
                    "stored_url": stored_url,
                    "anon_fetch_status": None,
                    "marker_served": False,
                    "detail": "upload rejected or unavailable",
                    "response_class": up_cls.cls.value,
                    "sink_source": sink.source,
                    "sink_path": sink.path,
                    "sinks_tried": sinks_tried,
                    "paths_tried": [s.get("path") for s in sinks_tried if s.get("path")],
                    "lab_default_used": sink.source == sinks.SOURCE_LAB_DEFAULT,
                },
                "finding_candidate": False,
                "evidence_hints": [f"POST {sink.path} rejected"],
                "validity_samples": samples_to_json(samples),
                "policy_decision": decision.to_json(),
            }

        if status not in (200, 201) or not stored_url:
            # Endpoint answered but not a usable upload success — try next sink if any.
            continue

        # Anonymous fetch of stored URL (clear cookies, no session headers).
        clear_cookies(client)
        fetch = request_pair(client, "GET", absolute(base_url, stored_url), follow_redirects=False)
        served = (fetch.response_body or "").encode("utf-8", "replace") if isinstance(fetch.response_body, str) else b""
        marker_served = b"attestra-upload-marker" in served or "attestra-upload-marker" in (fetch.response_body or "")
        ct = (fetch.response_headers or {}).get("content-type") or (fetch.response_headers or {}).get("Content-Type") or ""
        finding = marker_served and int(fetch.status or 0) == 200 and "text/html" in ct.lower()
        samples.append(classify_pair(fetch))

        result = {
            "test_id": "UPLOAD",
            "category": "file",
            "observations": {
                "upload_status": status,
                "stored_url": stored_url,
                "anon_fetch_status": fetch.status,
                "marker_served": marker_served,
                "content_type": ct,
                "sink_source": sink.source,
                "sink_path": sink.path,
                "sinks_tried": sinks_tried,
                "paths_tried": [s.get("path") for s in sinks_tried if s.get("path")],
                "lab_default_used": sink.source == sinks.SOURCE_LAB_DEFAULT,
            },
            "finding_candidate": finding,
            "evidence_pairs": [fetch] if finding else [],
            "evidence_hints": [f"POST {sink.path} → GET {stored_url}"],
            "policy_decision": decision.to_json(),
            "validity_samples": samples_to_json(samples),
        }
        return mark_blocked_if_needed(result, samples)

    if missing_only:
        return {
            "test_id": "UPLOAD",
            "category": "file",
            "status_hint": "SKIPPED",
            "skip_reason": SKIP_NO_ENDPOINT,
            "observations": {
                "detail": "no usable upload endpoint after discovery / lab default (404/405)",
                "sink_source": resolved.sink_source,
                "sinks_tried": sinks_tried,
                "paths_tried": [s.get("path") for s in sinks_tried if s.get("path")],
                "inventory_paths": resolved.inventory_paths[:20],
                "lab_default_used": resolved.sink_source == sinks.SOURCE_LAB_DEFAULT,
            },
            "finding_candidate": False,
            "evidence_hints": [],
            "policy_decision": decision.to_json(),
            "validity_samples": samples_to_json(samples),
        }

    # Sinks answered but none produced a stored URL / success — still not a pass.
    return {
        "test_id": "UPLOAD",
        "category": "file",
        "status_hint": "SKIPPED",
        "skip_reason": SKIP_NO_ENDPOINT,
        "observations": {
            "detail": "upload endpoints answered without a stored URL",
            "sink_source": resolved.sink_source,
            "sinks_tried": sinks_tried,
            "paths_tried": [s.get("path") for s in sinks_tried if s.get("path")],
        },
        "finding_candidate": False,
        "evidence_hints": [],
        "policy_decision": decision.to_json(),
        "validity_samples": samples_to_json(samples),
    }
