"""Sprint 4 gap remediation (docx section 5): evidence persistence / redaction / integrity,
finding-level PoC, retest lifecycle and the report sign-off gate.

Pure unit tests with in-memory fakes (no MongoDB, no browser, no network). The DB-backed
end-to-end check at the bottom is marked and skips when MongoDB is not reachable.
"""

from __future__ import annotations

import json
import struct
import zlib
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace

import pytest

from attestra import retest
from attestra.remediation import lifecycle

_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00"
    b"\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _chunk(ctype: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)


def _png_with_text(text: bytes) -> bytes:
    """Well-formed 1x1 RGB PNG carrying a tEXt chunk."""
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"tEXt", b"Comment\x00" + text)
            + _chunk(b"IDAT", idat) + _chunk(b"IEND", b""))


def _now():
    return datetime.now(UTC)


def _rt(outcome=None, *, finalized=True, note="", result="", signoff=None, **kw):
    detail = {}
    if outcome:
        detail["outcome"] = outcome
    if signoff:
        detail["signoff"] = signoff
    return SimpleNamespace(
        id=kw.get("id", 1), finding_id=kw.get("finding_id", 10), result=result or retest.OUTCOME_TO_LEGACY.get(outcome or "", ""),
        finalized_at=_now() if finalized else None, finalized_by=kw.get("finalized_by", "tester1"),
        note=note, asset_reached=True, outcome_detail_json=json.dumps(detail) if detail else "",
        created_at=_now(), requested_by="tester1",
    )


class _Audit:
    def __init__(self):
        self.events = []

    def __call__(self, s, actor, action, entity, entity_id=None, **details):
        self.events.append((actor, action, entity, entity_id, details))


@pytest.fixture
def audit_log(monkeypatch):
    from attestra import audit

    rec = _Audit()
    monkeypatch.setattr(audit, "record", rec)
    return rec


# ---------------------------------------------------------------- 5.3 retest outcomes


@pytest.mark.parametrize(
    "outcome,expected",
    [
        ("confirmed_fixed", "FIXED"),
        ("still_present", "NOT_FIXED"),
        ("partially_fixed", "PARTIALLY_FIXED"),
        ("regression", "REGRESSION"),
        ("inconclusive", "INCONCLUSIVE"),
        ("blocked", "INCONCLUSIVE"),
        ("challenged", "INCONCLUSIVE"),
        ("auth_expired", "INCONCLUSIVE"),
        ("environment_changed", "INCONCLUSIVE"),
        ("not_reached", "NOT_TESTED"),
    ],
)
def test_report_outcome_vocabulary(outcome, expected):
    assert lifecycle.report_outcome(_rt(outcome)) == expected


def test_report_outcome_unfinished_cancelled_and_legacy():
    assert lifecycle.report_outcome(_rt(finalized=False)) == "NOT_TESTED"
    assert lifecycle.report_outcome(_rt(result="inconclusive", note="x [cancelled]")) == "NOT_TESTED"
    assert lifecycle.report_outcome(_rt(result="fixed")) == "FIXED"
    assert lifecycle.report_outcome(None) == "NOT_TESTED"
    dist = lifecycle.outcome_distribution([_rt("confirmed_fixed"), _rt("blocked"), _rt(finalized=False)])
    assert dist["FIXED"] == 1 and dist["INCONCLUSIVE"] == 1 and dist["NOT_TESTED"] == 1
    assert set(dist) == set(lifecycle.REPORT_OUTCOMES)


def test_new_outcomes_never_close_and_map_to_still_open():
    for o in ("partially_fixed", "regression"):
        assert o in retest.OUTCOMES
        assert not retest.can_close(o)
        assert retest.OUTCOME_TO_LEGACY[o] == "still_open"
        assert o in retest.STILL_PRESENT_OUTCOMES
        outcome, _ = retest.decide_outcome(o, asset_reached=True, run_validity="CHALLENGE_DETECTED")
        assert outcome == o  # positive observation kept on a degraded run
    assert [o for o in retest.OUTCOMES if retest.can_close(o)] == ["confirmed_fixed"]


def test_scanner_failure_is_not_remediation():
    outcome, reasons = retest.decide_outcome("fixed", asset_reached=True, run_validity="NETWORK_FAILED")
    assert outcome == "not_reached" and not retest.can_close(outcome) and reasons
    assert lifecycle.report_outcome(_rt(outcome)) == "NOT_TESTED"


class _FinalizeSession:
    def __init__(self, row, finding, run=None):
        self.row, self.finding, self.run = row, finding, run

    def get(self, model, ident):
        name = model.__name__
        return {"Retest": self.row, "Finding": self.finding, "ScanRun": self.run}.get(name)


def _patch_finalize(monkeypatch):
    from attestra import services
    from attestra.webhooks import service as wh

    transitions = []

    def _transition(s, fid, *, to, actor, note=""):
        transitions.append(to)
        s.finding.status = to

    monkeypatch.setattr(services, "transition", _transition)
    monkeypatch.setattr(wh, "safe_emit_finding", lambda *a, **k: None)
    return transitions


@pytest.mark.parametrize("outcome", ["partially_fixed", "regression", "still_open"])
def test_finalize_non_fixed_reopens_and_snapshots(monkeypatch, audit_log, outcome):
    transitions = _patch_finalize(monkeypatch)
    f = SimpleNamespace(id=10, status="fixed", severity="high", cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N",
                        validation_status="confirmed", dedup_confidence=None, evidence=[SimpleNamespace(id=5)],
                        asset_id=None, location="")
    row = SimpleNamespace(id=3, finding_id=10, scan_run_id=None, finalized_at=None, note="", result="",
                          asset_reached=False, finalized_by="", outcome_detail_json="")
    retest.finalize_retest(_FinalizeSession(row, f), 3, result=outcome, actor="tester2", force_asset_reached=True)
    assert f.status == "validated" and transitions == []
    detail = json.loads(row.outcome_detail_json)
    assert detail["finding_snapshot"]["severity"] == "high"
    assert detail["finding_snapshot"]["status"] == "fixed"
    assert detail["finding_snapshot"]["evidence_ids"] == [5]
    assert detail["status_after"] == "validated"
    assert "regression_link" in detail
    assert any(e[1] == "finding.reopened" for e in audit_log.events)


def test_finalize_blocked_run_does_not_close(monkeypatch, audit_log):
    transitions = _patch_finalize(monkeypatch)
    f = SimpleNamespace(id=11, status="fixed", severity="critical", cvss_score=None, cvss_vector="",
                        validation_status="confirmed", dedup_confidence=None, evidence=[], asset_id=None, location="")
    row = SimpleNamespace(id=4, finding_id=11, scan_run_id=None, finalized_at=None, note="", result="",
                          asset_reached=False, finalized_by="", outcome_detail_json="")
    retest.finalize_retest(_FinalizeSession(row, f), 4, result="fixed", actor="t", force_asset_reached=True,
                           run_validity="PARTIALLY_BLOCKED")
    assert transitions == [] and f.status == "fixed"
    assert row.result == "inconclusive"
    assert lifecycle.report_outcome(row) == "INCONCLUSIVE"


def test_finalize_confirmed_fixed_closes(monkeypatch, audit_log):
    transitions = _patch_finalize(monkeypatch)
    f = SimpleNamespace(id=12, status="fixed", severity="medium", cvss_score=None, cvss_vector="",
                        validation_status="confirmed", dedup_confidence=None, evidence=[], asset_id=None, location="")
    row = SimpleNamespace(id=5, finding_id=12, scan_run_id=None, finalized_at=None, note="", result="",
                          asset_reached=False, finalized_by="", outcome_detail_json="")
    retest.finalize_retest(_FinalizeSession(row, f), 5, result="confirmed_fixed", actor="t",
                           force_asset_reached=True, run_validity="VALID")
    assert transitions == ["retest_passed"]
    assert json.loads(row.outcome_detail_json)["status_after"] == "retest_passed"


# ---------------------------------------------------------------- 5.3 lifecycle stages + snapshot


def test_lifecycle_stages_progress():
    f = SimpleNamespace(status="new", first_seen=_now(), validated_by="", ticket_ref="")
    stages = {r["stage"]: r["done"] for r in lifecycle.lifecycle_stages(f)}
    assert list(stages) == list(lifecycle.STAGES)
    assert stages["detected"] and not stages["reviewed"] and not stages["reviewer_signed_off"]

    f2 = SimpleNamespace(status="retest_passed", first_seen=_now(), validated_by="lead1", ticket_ref="")
    signed = _rt("confirmed_fixed", signoff={"by": "rev1", "at": _now().isoformat()})
    stages2 = lifecycle.lifecycle_stages(
        f2, retests=[signed], assignments=[SimpleNamespace(assignee="dev1", created_at=_now())],
        replays=[SimpleNamespace(status_code=200, suggested="fixed")],
    )
    assert all(r["done"] for r in stages2)
    assert [r for r in stages2 if r["stage"] == "reviewer_signed_off"][0]["by"] == "rev1"


def test_snapshot_changes_records_severity_and_confidence():
    a = lifecycle.finding_snapshot(SimpleNamespace(status="fixed", severity="high", cvss_score=7.0,
                                                   cvss_vector="", validation_status="potential", dedup_confidence=0.6))
    b = dict(a, severity="medium", validation_status="confirmed")
    ch = lifecycle.snapshot_changes(a, b)
    assert ch == {"severity": ["high", "medium"], "validation_status": ["potential", "confirmed"]}


# ---------------------------------------------------------------- 5.3 retest sign-off


class _GetSession:
    def __init__(self, row):
        self.row = row

    def get(self, model, ident):
        return self.row if ident == self.row.id else None


def test_signoff_requires_authorized_independent_reviewer(audit_log):
    from attestra.services import ServiceError

    row = _rt("confirmed_fixed", id=7, finalized_by="tester1")
    s = _GetSession(row)
    with pytest.raises(ServiceError, match="authorized reviewer"):
        lifecycle.signoff_retest(s, 7, actor="tester9", role="tester")
    with pytest.raises(ServiceError, match="four-eyes"):
        lifecycle.signoff_retest(s, 7, actor="tester1", role="lead")
    lifecycle.signoff_retest(s, 7, actor="rev1", role="reviewer", note="looks good")
    detail = json.loads(row.outcome_detail_json)
    assert detail["signoff"]["by"] == "rev1" and detail["signoff"]["outcome"] == "FIXED"
    assert detail["outcome"] == "confirmed_fixed"  # earlier record preserved
    assert lifecycle.retest_signed_off(row)
    assert audit_log.events[-1][1] == "retest.signoff"
    with pytest.raises(ServiceError, match="already signed off"):
        lifecycle.signoff_retest(s, 7, actor="lead2", role="lead")


def test_signoff_refuses_unfinished_or_cancelled(audit_log):
    from attestra.services import ServiceError

    with pytest.raises(ServiceError, match="not finalized"):
        lifecycle.signoff_retest(_GetSession(_rt(finalized=False, id=8)), 8, actor="rev1", role="reviewer")
    with pytest.raises(ServiceError, match="cancelled"):
        lifecycle.signoff_retest(_GetSession(_rt(result="inconclusive", note="[cancelled]", id=9)), 9,
                                 actor="rev1", role="reviewer")
    # admin may sign their own finalized retest (documented override)
    row = _rt("still_present", id=10, finalized_by="boss")
    lifecycle.signoff_retest(_GetSession(row), 10, actor="boss", role="admin")
    assert lifecycle.retest_signed_off(row)


# ---------------------------------------------------------------- 5.3 not rediscovered (flag only)


def _f(fid, *, status="validated", asset=1, tools=("zap",), merged=None):
    return SimpleNamespace(id=fid, status=status, asset_id=asset, tools=list(tools), merged_into_id=merged)


def test_not_rediscovered_candidates_filters():
    rows = [
        _f(1), _f(2), _f(3, asset=2), _f(4, tools=("nuclei",)), _f(5, status="false_positive"),
        _f(6, merged=1), _f(7, status="fixed"), _f(8, status="retest_passed"),
    ]
    ids = lifecycle.not_rediscovered_candidates(rows, tool="ZAP", asset_ids=[1], seen_ids=[2])
    assert ids == [1, 7]
    assert lifecycle.not_rediscovered_candidates(rows, tool="zap", asset_ids=[], seen_ids=[]) == []


class _FlagSession:
    def __init__(self, seen, findings):
        self.calls = [list(seen), list(findings)]

    @contextmanager
    def begin_nested(self):
        yield

    def scalars(self, stmt):
        return self.calls.pop(0)


def test_flag_not_rediscovered_audits_without_changing_status(audit_log):
    rows = [_f(1), _f(2), _f(3, status="fixed")]
    run = SimpleNamespace(id=55)
    ids = lifecycle.flag_not_rediscovered_safely(
        _FlagSession([2], rows), run, engagement_id=9, tool="zap", asset_ids={1}, parsed=4, actor="t")
    assert ids == [1, 3]
    assert [r.status for r in rows] == ["validated", "validated", "fixed"]  # nothing closed
    ev = audit_log.events[-1]
    assert ev[1] == "finding.not_rediscovered" and ev[4]["finding_ids"] == [1, 3]


def test_flag_skips_empty_import_and_never_raises(audit_log):
    run = SimpleNamespace(id=56)
    assert lifecycle.flag_not_rediscovered_safely(
        _FlagSession([], [_f(1)]), run, engagement_id=9, tool="zap", asset_ids={1}, parsed=0, actor="t") == []

    class _Broken:
        def begin_nested(self):
            raise RuntimeError("db down")

    assert lifecycle.flag_not_rediscovered_safely(
        _Broken(), run, engagement_id=9, tool="zap", asset_ids={1}, parsed=3, actor="t") == []
    assert audit_log.events == []


# ---------------------------------------------------------------- 5.4 sign-off gate


class _Ctx:
    def __init__(self, *, open_vulns=(), reportable=(), s=None, eng_id=1):
        self.open_vulns = list(open_vulns)
        self.reportable = list(reportable)
        self.s = s
        self.engagement = SimpleNamespace(id=eng_id)
        self.issues = []

    def add(self, code, severity, message, *, finding_id=None, details=None):
        self.issues.append(SimpleNamespace(code=code, severity=severity, message=message, details=details))


class _ScalarsSession:
    def __init__(self, rows):
        self.rows = list(rows)

    def scalars(self, stmt):
        return list(self.rows)


def _vf(fid, sev="high", status="validated", vstat="confirmed"):
    return SimpleNamespace(id=fid, severity=sev, status=status, validation_status=vstat)


@pytest.mark.parametrize("mode,expected", [("warn", "warning"), ("block", "critical"), ("off", None)])
def test_gate_modes(monkeypatch, mode, expected):
    from attestra.reports.qa import signoff_gate as g

    monkeypatch.setenv("ATTESTRA_SIGNOFF_GATE", mode)
    monkeypatch.delenv("ATTESTRA_SIGNOFF_GATE_BLOCK", raising=False)
    ctx = _Ctx(open_vulns=[_vf(1, "critical", vstat="unvalidated"), _vf(2, "low")])
    g.check_gate_unresolved_high_critical(ctx)
    g.check_gate_unvalidated_high_critical(ctx)
    if expected is None:
        assert ctx.issues == []
    else:
        assert {i.code for i in ctx.issues} == {"gate_unresolved_high_critical", "gate_unvalidated_high_critical"}
        assert all(i.severity == expected for i in ctx.issues)
        assert ctx.issues[0].details["finding_ids"] == [1]  # listed, never silently suppressed


def test_gate_block_codes_in_warn_mode(monkeypatch):
    from attestra.reports.qa import signoff_gate as g

    monkeypatch.setenv("ATTESTRA_SIGNOFF_GATE", "warn")
    monkeypatch.setenv("ATTESTRA_SIGNOFF_GATE_BLOCK", "gate_unresolved_high_critical, bogus")
    assert g.gate_severity("gate_unresolved_high_critical") == "critical"
    assert g.gate_severity("gate_retest_incomplete") == "warning"


def test_gate_risk_acceptance(monkeypatch):
    from attestra.reports.qa import signoff_gate as g

    monkeypatch.setenv("ATTESTRA_SIGNOFF_GATE", "block")
    today = date.today()
    acc = [
        SimpleNamespace(finding_id=1, revoked_at=None, expires_on=today + timedelta(days=30)),
        SimpleNamespace(finding_id=2, revoked_at=None, expires_on=today - timedelta(days=1)),
        SimpleNamespace(finding_id=3, revoked_at=_now(), expires_on=today + timedelta(days=30)),
    ]
    ctx = _Ctx(reportable=[_vf(i, status="risk_accepted") for i in (1, 2, 3, 4)], s=_ScalarsSession(acc))
    g.check_gate_risk_acceptance(ctx)
    assert len(ctx.issues) == 1 and ctx.issues[0].details["finding_ids"] == [2, 3, 4]

    class _Down:
        def scalars(self, stmt):
            raise RuntimeError("down")

    ctx2 = _Ctx(reportable=[_vf(1, status="risk_accepted")], s=_Down())
    g.check_gate_risk_acceptance(ctx2)
    assert ctx2.issues == []  # unreadable acceptances: skipped, not a false block


def test_gate_retests(monkeypatch):
    from attestra.reports.qa import signoff_gate as g

    monkeypatch.setenv("ATTESTRA_SIGNOFF_GATE", "warn")
    retests = [
        _rt(finalized=False, finding_id=2),
        _rt("confirmed_fixed", finding_id=3),
        _rt("confirmed_fixed", finding_id=4, signoff={"by": "rev", "at": "x"}),
    ]
    ctx = _Ctx(reportable=[_vf(1, status="fixed"), _vf(2), _vf(3, status="retest_passed"),
                           _vf(4, status="retest_passed")], s=_ScalarsSession(retests))
    g.check_gate_retests(ctx)
    by = {i.code: i for i in ctx.issues}
    assert by["gate_retest_incomplete"].details == {"fixed_not_retested": [1], "open_retest_findings": [2]}
    assert by["gate_retest_signoff_missing"].details["finding_ids"] == [3]


def test_gate_failed_modules_latest_run_only(monkeypatch):
    from attestra.reports.qa import signoff_gate as g

    runs = [
        SimpleNamespace(id=1, asset_id=1, tool="zap", status="failed"),
        SimpleNamespace(id=2, asset_id=1, tool="zap", status="done"),
        SimpleNamespace(id=3, asset_id=1, tool="nuclei", status="failed"),
        SimpleNamespace(id=4, asset_id=2, tool="zap", status="quarantined"),
        SimpleNamespace(id=5, asset_id=2, tool="testssl", status="running"),
    ]
    failed = g.latest_failed_runs(runs)
    assert [(r["scan_run_id"], r["tool"]) for r in failed] == [(3, "nuclei"), (4, "zap")]
    monkeypatch.setenv("ATTESTRA_SIGNOFF_GATE", "block")
    ctx = _Ctx(s=_ScalarsSession(runs))
    g.check_gate_scan_modules(ctx)
    assert ctx.issues[0].code == "gate_scan_module_failed" and ctx.issues[0].severity == "critical"


def test_gate_registered_in_runner_without_changing_all_checks():
    import inspect

    from attestra.reports.qa import checks, runner
    from attestra.reports.qa.signoff_gate import GATE_CHECKS

    assert "GATE_CHECKS" in inspect.getsource(runner.run_report_qa)
    assert not set(GATE_CHECKS) & set(checks.ALL_CHECKS)
    assert checks.ALL_CHECKS[-1].__name__ == "check_approval_status"


def test_gate_blocks_approval_in_block_mode(monkeypatch):
    from attestra.reports.qa.model import QaIssue, QaResult
    from attestra.reports.qa.runner import assert_qa_allows_approval
    from attestra.services import ServiceError

    issue = QaIssue(code="gate_unresolved_high_critical", severity="critical", message="2 open")
    with pytest.raises(ServiceError, match="gate_unresolved_high_critical"):
        assert_qa_allows_approval(QaResult(report_id=1, engagement_id=1, ok=False, issues=[issue],
                                           checked_at=_now()))


# ---------------------------------------------------------------- 5.1 evidence integrity


def test_evidence_integrity_statuses():
    from attestra.automated_vapt.evidence.evidence_hasher import sha256_hex
    from attestra.evidence import integrity as ei

    good = SimpleNamespace(id=1, finding_id=2, sha256=sha256_hex(b"abc"), path="x")
    bad = SimpleNamespace(id=2, finding_id=2, sha256=sha256_hex(b"other"), path="x")
    nohash = SimpleNamespace(id=3, finding_id=2, sha256="", path="x")
    gone = SimpleNamespace(id=4, finding_id=2, sha256="ab" * 32, path="missing")

    def reader(ev, tenant_id):
        if ev.path == "missing":
            raise LookupError("evidence not found")
        return b"abc"

    assert ei.verify_evidence_row(good, 1, reader=reader)["status"] == ei.VERIFIED
    assert ei.verify_evidence_row(bad, 1, reader=reader)["status"] == ei.MISMATCH
    assert ei.verify_evidence_row(nohash, 1, reader=reader)["status"] == ei.NO_HASH
    assert ei.verify_evidence_row(gone, 1, reader=reader)["status"] == ei.MISSING
    assert ei.read_verified_evidence_bytes(good, 1, reader=reader) == b"abc"
    with pytest.raises(ei.EvidenceIntegrityError):
        ei.read_verified_evidence_bytes(bad, 1, reader=reader)
    man = ei.evidence_integrity_manifest([good, bad], 1, reader=reader)
    assert man["counts"] == {"verified": 1, "mismatch": 1} and not man["all_verified"]
    assert "abc" not in json.dumps(man)  # hashes and status only, never bodies


def test_run_manifest_hash_and_tamper(tmp_path):
    from attestra.automated_vapt.evidence import run_manifest as rm

    (tmp_path / "a.png").write_bytes(_PNG)
    rm.record_file(tmp_path, "a.png", _PNG, execution_id=5, test_id="T01", capture_method="browser_screenshot")
    assert rm.verify_file(tmp_path, "a.png") == "verified"
    (tmp_path / "a.png").write_bytes(_PNG + b"x")
    assert rm.verify_file(tmp_path, "a.png") == "mismatch"
    assert rm.verify_file(tmp_path, "nope.png") == "missing"
    (tmp_path / "old.png").write_bytes(_PNG)
    assert rm.verify_file(tmp_path, "old.png") == "unrecorded"
    doc = json.loads((tmp_path / "manifest.json").read_text())
    assert doc["execution_id"] == 5 and doc["files"]["a.png"]["capture_method"] == "browser_screenshot"


def test_persist_case_evidence_strips_png_text_and_writes_manifest(tmp_path, monkeypatch):
    from attestra import config
    from attestra.automated_vapt.evidence import run_evidence

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    leaky = _png_with_text(b"session=SECRET123")
    assert b"SECRET123" in leaky
    names = run_evidence.persist_case_evidence(77, "T19", screenshots=[("shot", leaky)])
    assert names == ["T19_screenshot_1.png"]
    folder = run_evidence.run_dir(77)
    stored = (folder / names[0]).read_bytes()
    assert b"SECRET123" not in stored and stored.startswith(b"\x89PNG")
    from attestra.automated_vapt.evidence.run_manifest import verify_file

    assert verify_file(folder, names[0]) == "verified"


# ---------------------------------------------------------------- 5.1 capture scope / SSRF / selectors


def _scope(**kw):
    from attestra.runner.authorization import AuthorizedScope

    base = dict(name="e", allowed_hosts=frozenset({"shop.example.com"}),
                allowed_urls=("https://shop.example.com",), allowed_paths=(), allowed_images=())
    base.update(kw)
    return AuthorizedScope(**base)


def test_sensitive_selectors_configurable(monkeypatch):
    from attestra.proof import capture_policy as cp

    monkeypatch.delenv("ATTESTRA_SCREENSHOT_SENSITIVE_SELECTORS", raising=False)
    base = cp.sensitive_selectors()
    assert "input[type=password]" in base and "input[name*=token i]" in base
    monkeypatch.setenv("ATTESTRA_SCREENSHOT_SENSITIVE_SELECTORS", "#acct-no, .pii\n[name=dob]")
    sels = cp.sensitive_selectors()
    assert sels[-3:] == ["#acct-no", ".pii", "[name=dob]"] and len(sels) == len(set(sels))


def test_decide_capture_scope(monkeypatch):
    from attestra.proof import capture_policy as cp
    from attestra.runner import authorization as ra

    monkeypatch.delenv("ATTESTRA_SCREENSHOT_DISABLED_ENGAGEMENTS", raising=False)
    monkeypatch.setattr(ra, "scope_for_engagement", lambda s, eid, on=None: _scope(deny_urls=("*/admin*",)))
    f = SimpleNamespace(id=1, engagement_id=7)
    ok = cp.decide_capture(None, f, "https://shop.example.com/cart?x=1")
    assert ok.allowed and ok.crawl_scope.allowed_origins == frozenset({"https://shop.example.com"})
    assert not ok.crawl_scope.allow_private
    out = cp.decide_capture(None, f, "https://evil.example.net/?token=abc")
    assert not out.allowed and "out of scope" in out.reason and "token=abc" not in out.reason
    deny = cp.decide_capture(None, f, "https://shop.example.com/admin/users")
    assert not deny.allowed
    meta = cp.decide_capture(None, f, "http://169.254.169.254/latest/meta-data")
    assert not meta.allowed
    creds = cp.decide_capture(None, f, "https://user:pw@shop.example.com/")
    assert not creds.allowed and "pw" not in creds.reason


def test_decide_capture_without_authorization_and_policy(monkeypatch):
    from attestra.proof import capture_policy as cp
    from attestra.runner import authorization as ra

    def _no_auth(s, eid, on=None):
        raise ra.AuthorizationError("no valid authorization")

    monkeypatch.setattr(ra, "scope_for_engagement", _no_auth)
    d = cp.decide_capture(None, SimpleNamespace(id=1, engagement_id=7), "https://shop.example.com/")
    assert not d.allowed and "no valid authorization" in d.reason
    monkeypatch.setenv("ATTESTRA_SCREENSHOT_DISABLED_ENGAGEMENTS", "3,7")
    d2 = cp.decide_capture(None, SimpleNamespace(id=1, engagement_id=7), "https://shop.example.com/")
    assert not d2.allowed and d2.not_applicable


def test_capture_finding_screenshot_never_navigates_out_of_scope(monkeypatch):
    from attestra import services
    from attestra.proof import screenshots as shot
    from attestra.runner import authorization as ra

    monkeypatch.delenv("ATTESTRA_SCREENSHOT_DISABLED_ENGAGEMENTS", raising=False)
    monkeypatch.setattr(ra, "scope_for_engagement", lambda s, eid, on=None: _scope())
    monkeypatch.setattr(shot, "has_screenshot", lambda s, fid: False)
    failures, stored, calls = [], [], []
    monkeypatch.setattr(services, "record_capture_failure", lambda s, fid, **k: failures.append(k["reason"]) or "fail")
    monkeypatch.setattr(shot, "attach_redacted_screenshot", lambda s, fid, **k: stored.append(k) or "ev")

    def fn(url, scope=None):
        calls.append((url, scope))
        return _PNG

    fn.accepts_scope = True
    bad = SimpleNamespace(id=1, engagement_id=7, location="https://attacker.example.org/x")
    assert shot.capture_finding_screenshot(None, bad, capture_fn=fn, actor="t") == "fail"
    assert calls == [] and "out of scope" in failures[0]

    good = SimpleNamespace(id=2, engagement_id=7, location="https://shop.example.com/login [param: q]")
    assert shot.capture_finding_screenshot(None, good, capture_fn=fn, actor="t") == "ev"
    assert calls[0][0] == "https://shop.example.com/login" and calls[0][1] is not None

    legacy_calls = []
    assert shot.capture_finding_screenshot(None, good, capture_fn=lambda u: legacy_calls.append(u) or _PNG,
                                           actor="t") == "ev"
    assert legacy_calls == ["https://shop.example.com/login"]


def test_playwright_capture_fn_passes_scope_and_selectors(monkeypatch):
    from attestra.automated_vapt.capture import browser_capture
    from attestra.proof.playwright_capture import make_playwright_capture_fn

    seen = {}

    def fake_capture(url, **kw):
        seen.update(kw)
        return SimpleNamespace(screenshot_png=_PNG)

    monkeypatch.setattr(browser_capture, "capture_screenshot", fake_capture)
    fn = make_playwright_capture_fn()
    assert getattr(fn, "accepts_scope", False)
    sentinel = object()
    assert fn("https://shop.example.com/", scope=sentinel) == _PNG
    assert seen["scope"] is sentinel and "input[type=password]" in seen["sensitive_selectors"]


# ---------------------------------------------------------------- 5.1 durable Elite screenshots


class _PersistSession:
    def __init__(self, findings):
        self.findings = findings

    def get(self, model, ident):
        return self.findings.get(ident)

    @contextmanager
    def begin_nested(self):
        yield


def test_screenshot_manager_persist(monkeypatch):
    from attestra import services
    from attestra.automated_vapt.evidence.screenshot_manager import ScreenshotManager
    from attestra.proof import screenshot_redact

    stored, failures = [], []

    def fake_attach(s, fid, *, filename, data, actor, note=""):
        if fid == 3:
            raise RuntimeError("storage down")
        stored.append((fid, filename, note))
        return SimpleNamespace(id=100 + fid)

    monkeypatch.setattr(screenshot_redact, "attach_redacted_screenshot", fake_attach)
    monkeypatch.setattr(services, "record_capture_failure", lambda s, fid, **k: failures.append(fid))
    m = ScreenshotManager()
    a = m.add(engagement_id=1, execution_id=9, test_case_id="T19", png_bytes=_PNG, finding_id=1)
    b = m.add(engagement_id=1, execution_id=9, test_case_id="T20", png_bytes=_PNG, finding_id=2)
    c = m.add(engagement_id=1, execution_id=9, test_case_id="T21", png_bytes=_PNG, finding_id=3)
    d = m.add(engagement_id=1, execution_id=9, test_case_id="T22", png_bytes=_PNG)
    s = _PersistSession({1: SimpleNamespace(engagement_id=1), 2: SimpleNamespace(engagement_id=99),
                         3: SimpleNamespace(engagement_id=1)})
    done = m.persist(s, actor="elite")
    assert [r.finding_id for r in done] == [1] and a.evidence_id == 101
    assert b.evidence_id is None and "not found on this engagement" in b.persist_error
    assert c.evidence_id is None and failures == [3]
    assert d.evidence_id is None
    assert "execution=9" in stored[0][2]
    assert m.persist(s, actor="elite") == []  # idempotent for persisted rows


# ---------------------------------------------------------------- 5.2 proof of concept


def _ev(kind, ok=True, **kw):
    return SimpleNamespace(id=kw.get("id", 1), kind=kind, sha256="ab" * 32, captured_at=_now(),
                           capture_status="success" if ok else "failed", redaction_status="redacted",
                           source_tool="zap")


def test_poc_status_is_honest():
    from attestra.proof import poc

    confirmed = SimpleNamespace(validation_status="confirmed")
    alert = SimpleNamespace(validation_status="unvalidated")
    assert poc.poc_status(confirmed, []) == poc.SCANNER_ALERT_ONLY
    assert poc.poc_status(confirmed, [_ev("log")]) == poc.SCANNER_ALERT_ONLY
    assert poc.poc_status(confirmed, [_ev("screenshot", ok=False)]) == poc.SCANNER_ALERT_ONLY
    assert poc.poc_status(alert, [_ev("http_pair")]) == poc.EVIDENCE_UNVALIDATED
    assert poc.poc_status(confirmed, [_ev("http_pair")]) == poc.POC


def test_build_poc_sanitizes_and_never_invents_versions():
    from attestra.proof import poc
    from attestra.proof.pair import HttpPair

    pair = HttpPair(
        method="post", url="https://shop.example.com/login?token=abc123",
        request_headers={"Cookie": "sid=SESSIONVALUE", "Authorization": "Bearer XYZSECRET"},
        request_body="username=a&password=hunter2", status=200,
        response_headers={"Set-Cookie": "sid=NEWSESSION", "Content-Type": "text/html", "X-Other": "1"},
        response_body="<p>ok</p>", match="ok",
    )
    f = SimpleNamespace(id=4, validation_status="confirmed", location="https://shop.example.com/login [param: q]",
                        affected_urls=[], tools=["zap", "nuclei"], first_seen=_now(), last_seen=_now(),
                        validation_reasons=["reflected"])
    obs = [SimpleNamespace(tool="zap", tool_version="2.16.0", param="q", original_id="40012", observed_at=_now()),
           SimpleNamespace(tool="nuclei", tool_version="", param="", original_id="x", observed_at=_now())]
    b = poc.build_poc(f, [_ev("http_pair")], obs, [pair])
    dump = json.dumps(b, default=str)
    for secret in ("SESSIONVALUE", "XYZSECRET", "hunter2", "NEWSESSION", "abc123"):
        assert secret not in dump
    assert b["poc_status"] == poc.POC and b["affected_url"] == "https://shop.example.com/login"
    assert b["parameters"] == ["q"]
    assert {"tool": "nuclei", "version": "version not recorded"} in b["tools"]
    assert {"tool": "zap", "version": "2.16.0"} in b["tools"]
    assert "X-Other" not in b["http"][0]["response_headers"]
    assert b["reproduction_steps"][0].startswith("Send POST https://shop.example.com/login")
    none = poc.build_poc(SimpleNamespace(id=5, validation_status="unvalidated", location="", tools=[]), [], [], [])
    assert none["poc_status"] == poc.SCANNER_ALERT_ONLY and none["reproduction_steps"] == []


# ---------------------------------------------------------------- 5.4 report quality section


def test_build_quality_and_template_render():
    from pathlib import Path

    from jinja2 import Environment, FileSystemLoader

    from attestra.reports import quality_summary as qs

    reportable = [
        SimpleNamespace(id=1, status="validated", validation_status="confirmed", evidence=[_ev("http_pair")]),
        SimpleNamespace(id=2, status="new", validation_status="unvalidated", evidence=[]),
        SimpleNamespace(id=3, status="retest_passed", validation_status="informational", evidence=[]),
    ]
    data = qs.build_quality(
        engagement_id=12, observation_count=40, finding_rows=9, reportable=reportable,
        retests_by_finding={3: [_rt("confirmed_fixed")], 1: [_rt("blocked")]},
        failed_runs=[{"scan_run_id": 3, "asset_id": 1, "tool": "zap", "status": "failed"}],
        gate={"mode": "warn", "blocking": [], "warnings": ["gate_unresolved_high_critical"],
              "issues": [{"code": "gate_unresolved_high_critical", "severity": "warning",
                          "message": "1 Critical/High finding(s) are still unresolved", "details": {}}]},
    )
    assert data["counts"] == {"scanner_observations": 40, "finding_records": 9, "report_entries": 3}
    assert data["validation"]["confirmed"] == 1 and data["validation"]["unvalidated"] == 1
    assert data["poc"]["proof_of_concept"] == 1 and data["poc"]["scanner_alert_only"] == 2
    assert data["retest_outcomes"]["FIXED"] == 1 and data["retest_outcomes"]["INCONCLUSIVE"] == 1

    import attestra.reports as reports_pkg

    tdir = Path(reports_pkg.__file__).parent / "templates"
    env = Environment(loader=FileSystemLoader(str(tdir)), autoescape=True)
    tpl = env.from_string('{% set sec = namespace(n=4) %}{% include "_report_quality.html.j2" %}')
    html = tpl.render(report_quality=data)
    assert 'id="report-quality"' in html and "5. Report quality" in html
    assert "Scanner alert only" in html and "Fixed (verified by retest)" in html and "zap" in html
    assert "reportable finding" not in html.lower()  # must not confuse the QA count regex
    assert 'class="kpi"' not in html
    assert tpl.render(report_quality=None).strip() == ""


def test_report_quality_context_never_raises():
    from attestra.reports.quality_summary import report_quality_context

    class _Boom:
        def scalar(self, *a, **k):
            raise RuntimeError("down")

        def scalars(self, *a, **k):
            raise RuntimeError("down")

    out = report_quality_context(_Boom(), SimpleNamespace(id=1), all_findings=[], reportable=[],
                                 retests_by_finding={}, open_vulns=[])
    assert out["report_quality"] is not None
    assert out["report_quality"]["counts"]["scanner_observations"] is None
    assert report_quality_context(None, None, all_findings=[], reportable=[], retests_by_finding={}) == {
        "report_quality": None}


# ---------------------------------------------------------------- DB-backed end-to-end (skips without Mongo)


@pytest.mark.mongo
def test_reimport_reopens_retest_passed_and_never_closes_unseen(loaded):
    """Re-import the same ZAP file: a retest_passed finding that reappears is reopened as a
    regression; findings not seen again keep their status (flag only, never closed)."""
    from pathlib import Path

    from attestra import db, services
    from attestra.models import Finding

    fixtures = Path(__file__).parent / "fixtures"
    with db.session() as s:
        zap_ids = [f.id for f in services.list_findings(s, loaded) if "zap" in (f.tools or [])]
        assert zap_ids
        target = s.get(Finding, zap_ids[0])
        target.status = "retest_passed"
        s.flush()
        before = {f.id: f.status for f in services.list_findings(s, loaded) if f.id != zap_ids[0]}
        services.import_results(s, loaded, tool="zap", filename="zap.json",
                                data=(fixtures / "zap.json").read_bytes(), actor="tester")
        assert s.get(Finding, zap_ids[0]).status in ("validated", "triaged")
        after = {f.id: f.status for f in services.list_findings(s, loaded) if f.id in before}
        closed = {fid for fid, st in after.items() if st in ("fixed", "retest_passed") and before[fid] != st}
        assert not closed
