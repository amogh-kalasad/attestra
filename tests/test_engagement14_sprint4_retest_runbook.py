"""Engagement #14 V7 Sprint 4: Eng #15 retest runbook doc + outcome constant checks."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from attestra import retest
from attestra.models import ENGAGEMENT_TYPES, NEW_ENGAGEMENT_TYPES
from attestra.remediation import lifecycle
from attestra.reports.render import KINDS

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "security" / "ENGAGEMENT_15_RETEST_RUNBOOK.md"


def _finalized(outcome: str) -> SimpleNamespace:
    return SimpleNamespace(
        finalized_at=datetime.now(UTC),
        note="",
        result=retest.OUTCOME_TO_LEGACY.get(outcome, "inconclusive"),
        outcome_detail_json=json.dumps({"outcome": outcome, "version": "rt1"}),
        asset_reached=True,
    )


# @lat: [[tests#Engagement 14 Sprint 4 Eng15 runbook#Runbook file exists]]
def test_engagement15_retest_runbook_exists():
    assert RUNBOOK.is_file()
    text = RUNBOOK.read_text(encoding="utf-8")
    assert "ENGAGEMENT_14_V7_GAP_AUDIT.md" in text
    assert "ENGAGEMENT_14_WAF_ALLOWLIST.md" in text
    assert "confirmed_fixed" in text
    assert "flag_not_rediscovered" in text or "not_rediscovered" in text
    assert "NEW_ENGAGEMENT_TYPES" in text or "type=retest" in text


# @lat: [[tests#Engagement 14 Sprint 4 Eng15 runbook#Closing outcome only confirmed_fixed]]
def test_only_confirmed_fixed_closes_and_maps_to_FIXED():
    assert retest.can_close("confirmed_fixed")
    for o in retest.OUTCOMES:
        if o != "confirmed_fixed":
            assert not retest.can_close(o)
    assert lifecycle.report_outcome(_finalized("confirmed_fixed")) == "FIXED"
    for blocked in ("blocked", "challenged", "auth_expired", "not_reached"):
        assert blocked in retest.OUTCOMES
        assert lifecycle.report_outcome(_finalized(blocked)) != "FIXED"


# @lat: [[tests#Engagement 14 Sprint 4 Eng15 runbook#Retest kind without new type create]]
def test_retest_report_kind_and_historical_engagement_type():
    assert "retest" in KINDS
    assert "retest" in ENGAGEMENT_TYPES
    assert "retest" not in NEW_ENGAGEMENT_TYPES
