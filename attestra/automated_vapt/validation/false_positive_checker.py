"""False-positive heuristics for Elite validation results."""

from __future__ import annotations

from typing import Any

# @lat: [[architecture#Elite automated security testing#Validation engine]]


def check_false_positive(ctx: dict[str, Any]) -> dict[str, Any]:
    """Return whether a result is likely a false positive.

    Does not suppress a legitimate vulnerability merely because the response
    looks normal. Always allows manual review.
    """
    reasons: list[str] = []
    status_code = ctx.get("status_code")
    protected_exposed = bool(ctx.get("protected_data_exposed", False))
    authz_bypass = bool(ctx.get("authorization_bypass", False))
    finding_candidate = bool(ctx.get("finding_candidate", False))

    if ctx.get("public_resource"):
        reasons.append("resource is intentionally public")
    if ctx.get("authorized_access") and not protected_exposed:
        reasons.append("access appears authorized")
    if ctx.get("cached_response"):
        reasons.append("response may be cached")
    if status_code in (401, 403, 404) and not protected_exposed:
        reasons.append("error/deny response without data exposure")
    if status_code and int(status_code) >= 500 and not protected_exposed:
        reasons.append("server error response")
    # Only when callers pass response_body explicitly. Authz modules often omit it;
    # treating a missing body as "empty" blocked FINDING (POTENTIAL) create (no Findings row).
    if "response_body" in ctx and not str(ctx.get("response_body") or "").strip() and not protected_exposed:
        reasons.append("empty response body")
    if ctx.get("auth_failure"):
        reasons.append("authentication failure")
    if ctx.get("env_inconsistent"):
        reasons.append("test environment inconsistency")
    if ctx.get("expected_behavior"):
        reasons.append("matches expected application behavior")

    # Never treat clear exposure/bypass/module finding as FP just because status looks normal.
    if protected_exposed or authz_bypass or finding_candidate:
        return {
            "is_likely_fp": False,
            "reasons": [
                "protected exposure, bypass, or module finding_candidate present; not suppressed"
            ],
            "allow_manual_review": True,
        }

    return {
        "is_likely_fp": bool(reasons),
        "reasons": reasons,
        "allow_manual_review": True,
    }
