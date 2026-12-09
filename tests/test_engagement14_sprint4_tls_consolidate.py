"""Engagement #14 V7 Sprint 4: report-time TLS weak-cipher grouping.

Consolidate folds same-host weak-cipher rows (testssl / nuclei) into one
report card while keeping TLS 1.0/1.1 and cert issues separate. DB rows unchanged.
"""
# @lat: [[tests#Engagement 14 Sprint 4 TLS weak-cipher consolidate]]

from __future__ import annotations

from types import SimpleNamespace

from attestra.reports import consolidate as consolidate_mod
from attestra.reports.consolidate import ReportFinding

_HOST = "tls.example.com"


def _f(
    *,
    id: int,
    title: str,
    tools: list[str],
    rule_ids: list[str],
    location: str = _HOST,
    severity: str = "medium",
    status: str = "new",
) -> SimpleNamespace:
    return SimpleNamespace(
        id=id,
        title=title,
        location=location,
        tools=tools,
        rule_ids=rule_ids,
        severity=severity,
        status=status,
        validation_status="unvalidated",
        param="",
        cwe=326,
        description="",
        occurrences=1,
        risk_score=1.0,
        evidence=[],
        affected_urls=[],
        references=[],
        cves=[],
        kev=False,
        cvss_score=None,
        epss=None,
        asset=None,
        cross_related=[],
        report_members=None,
        member_ids=None,
    )


def _obs_by(*ids: int) -> dict[int, list]:
    return {i: [] for i in ids}


# @lat: [[tests#Engagement 14 Sprint 4 TLS weak-cipher consolidate#Same-tool testssl folds]]
def test_same_tool_testssl_weak_ciphers_fold_into_one_card():
    a = _f(
        id=1,
        title="TLS: weak cipher offered (cipher-tls1_2_CBC_SHA)",
        tools=["testssl"],
        rule_ids=["cipher-tls1_2_CBC_SHA"],
    )
    b = _f(
        id=2,
        title="TLS: weak cipher offered (cipherlist_LOW)",
        tools=["testssl"],
        rule_ids=["cipherlist_LOW"],
    )
    out = consolidate_mod.consolidate(None, [a, b], obs_by=_obs_by(1, 2))
    assert len(out) == 1
    card = out[0]
    assert isinstance(card, ReportFinding)
    assert card.title == "Weak TLS cipher suites offered"
    assert set(card.member_ids) == {1, 2}
    covered = set(card.issues_covered or [])
    assert a.title in covered
    assert b.title in covered
    assert "report:tls-weak-cipher" in (card.report_merge_rationale or "")


# @lat: [[tests#Engagement 14 Sprint 4 TLS weak-cipher consolidate#TLS1.0 stays separate]]
def test_tls10_protocol_does_not_fold_into_weak_cipher():
    weak = _f(
        id=1,
        title="TLS: weak cipher offered (cipher-tls1_2_CBC_SHA)",
        tools=["testssl"],
        rule_ids=["cipher-tls1_2_CBC_SHA"],
    )
    weak2 = _f(
        id=2,
        title="TLS: weak cipher offered (cipherlist_LOW)",
        tools=["testssl"],
        rule_ids=["cipherlist_LOW"],
    )
    tls10 = _f(
        id=3,
        title="TLS: TLS 1.0 protocol offered",
        tools=["testssl"],
        rule_ids=["TLS1"],
        severity="high",
    )
    out = consolidate_mod.consolidate(None, [weak, weak2, tls10], obs_by=_obs_by(1, 2, 3))
    assert len(out) == 2
    by_title = {(getattr(x, "title", None) or ""): x for x in out}
    assert "Weak TLS cipher suites offered" in by_title
    assert "TLS: TLS 1.0 protocol offered" in by_title
    cipher_card = by_title["Weak TLS cipher suites offered"]
    assert set(cipher_card.member_ids) == {1, 2}
    assert 3 not in cipher_card.member_ids


# @lat: [[tests#Engagement 14 Sprint 4 TLS weak-cipher consolidate#Cross-tool nuclei and testssl]]
def test_cross_tool_nuclei_and_testssl_weak_cipher_merge():
    testssl = _f(
        id=10,
        title="TLS: weak cipher offered (cipher-tls1_2_CBC_SHA)",
        tools=["testssl"],
        rule_ids=["cipher-tls1_2_CBC_SHA"],
    )
    nuclei = _f(
        id=11,
        title="Weak Cipher Suites",
        tools=["nuclei"],
        rule_ids=["weak-cipher-suites"],
    )
    out = consolidate_mod.consolidate(None, [testssl, nuclei], obs_by=_obs_by(10, 11))
    assert len(out) == 1
    card = out[0]
    assert isinstance(card, ReportFinding)
    assert card.title == "Weak TLS cipher suites offered"
    assert set(card.member_ids) == {10, 11}
    tools = {str(t).lower() for t in (card.tools or [])}
    assert tools == {"testssl", "nuclei"}


# @lat: [[tests#Engagement 14 Sprint 4 TLS weak-cipher consolidate#Cert issues stay apart]]
def test_cert_expired_does_not_fold_into_weak_cipher():
    weak = _f(
        id=1,
        title="TLS: weak cipher offered (cipherlist_LOW)",
        tools=["testssl"],
        rule_ids=["cipherlist_LOW"],
    )
    cert = _f(
        id=2,
        title="TLS: certificate expired",
        tools=["testssl"],
        rule_ids=["cert_expirationStatus"],
        severity="critical",
    )
    cert.cwe = 295
    out = consolidate_mod.consolidate(None, [weak, cert], obs_by=_obs_by(1, 2))
    assert len(out) == 2
    titles = {(getattr(x, "title", None) or "") for x in out}
    assert "TLS: weak cipher offered (cipherlist_LOW)" in titles
    assert "TLS: certificate expired" in titles
