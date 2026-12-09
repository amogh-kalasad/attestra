"""API routes: read a finding's verification lifecycle and record a human validation review."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from attestra import db, services
from attestra.models import Finding

router = APIRouter()


def _require(permission: str):
    from attestra.api import require

    return require(permission)


def _call(fn):
    try:
        with db.session() as s:
            return fn(s)
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception

        denied = entitlement_http_exception(e)
        if denied is not None:
            raise denied from e
        raise HTTPException(409, str(e)) from e


def _finding(s, fid: int, principal) -> Finding:
    f = s.get(Finding, fid)
    if not f:
        raise LookupError(f"finding {fid} not found")
    services.assert_engagement_access(s, f.engagement_id, principal)  # tenant isolation: 404 elsewhere
    return f


class ReviewIn(BaseModel):
    validation_status: str = Field(description="confirmed | false_positive | needs_manual_validation | potential | informational | not_reproducible | unvalidated")
    rationale: str = Field(min_length=10, max_length=1000)
    confidence: str = Field("", description="high | medium | low (optional)")
    adjusted_severity: str = Field("", description="critical | high | medium | low | info (optional; scanner severity is kept)")


@router.get("/api/findings/{fid}/validation")
def get_validation(fid: int, principal=Depends(_require("finding.read"))):
    from attestra.finding_validation import review

    def fn(s):
        return review.review_view(s, _finding(s, fid, principal))

    return _call(fn)


@router.post("/api/findings/{fid}/validation")
def post_validation(fid: int, body: ReviewIn, principal=Depends(_require("finding.write"))):
    from attestra.finding_validation import review

    def fn(s):
        _finding(s, fid, principal)
        f = review.review_finding(
            s, fid, actor=principal.actor, validation_status=body.validation_status,
            rationale=body.rationale, confidence=body.confidence, adjusted_severity=body.adjusted_severity,
        )
        return review.review_view(s, f)

    return _call(fn)
