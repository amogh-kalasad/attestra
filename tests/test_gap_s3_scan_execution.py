"""Gap remediation Phase 3 (4.2): scanner execution states, coverage record, report rows."""
from __future__ import annotations

import json
from types import SimpleNamespace

from attestra.runner import scan_execution as se
from attestra.runner.scanners.base import ScannerResult


def _sr(**kw):
    extra = kw.pop("extra", {})
    sr = ScannerResult(tool="nuclei", tool_version="v3.3.0", extra=extra, **kw)
    return sr


def test_states_vocabulary_is_complete():
    assert set(se.STATES) == {
        "NOT_STARTED", "RUNNING", "COMPLETED", "PARTIAL", "SKIPPED", "FAILED", "BLOCKED", "INCONCLUSIVE",
    }
    assert se.COMPLETED not in se.INCOMPLETE_STATES


def test_completed_with_zero_findings_differs_from_failure(tmp_path):
    ok = _sr(raw_path=tmp_path / "r.json", extra={"returncode": 0})
    assert se.build_record(module="nuclei", result=ok)["status"] == se.COMPLETED
    bad = _sr(error="nuclei wrote no report (exit code 3): boom", extra={"returncode": 3})
    rec = se.build_record(module="nuclei", result=bad)
    assert rec["status"] == se.FAILED and rec["exit_code"] == 3 and "boom" in rec["error_reason"]


def test_blocked_skipped_and_timeouts():
    q = _sr(quarantine=True, quarantine_reason="https://evil.example is not in scope", extra={"returncode": 0})
    assert se.build_record(module="zap", result=q)["status"] == se.BLOCKED
    un = ScannerResult(tool="zap", error="zap cannot run on this machine: docker was not found")
    assert se.build_record(module="zap", result=un)["status"] == se.SKIPPED
    to = _sr(error="nuclei timed out after 900s", extra={"timed_out": True})
    rec = se.build_record(module="nuclei", result=to)
    assert rec["status"] == se.FAILED and rec["failure_kind"] == se.TIMED_OUT
    cancelled = _sr(extra={"cancelled": True})
    assert se.build_record(module="nuclei", result=cancelled)["status"] == se.SKIPPED
    assert se.build_record(module="x", result=None, error="x could not run: KeyError")["status"] == se.FAILED
    assert se.build_record(module="x", result=None, gate_blocked=True)["status"] == se.BLOCKED


def test_auth_lost_is_partial_and_record_fields_present(tmp_path):
    (tmp_path / "zap-report.json").write_text("{}")
    (tmp_path / "zap-output.log").write_text("log")
    sr = _sr(raw_path=tmp_path / "zap-report.json", extra={"returncode": 2, "auth": {"status": "lost"}, "adapter_version": "zap/1+sdk1"})
    rec = se.build_record(module="zap", result=sr, started_at="2026-12-09T05:00:00+00:00", finished_at="2026-12-09T05:20:00+00:00", out_dir=tmp_path)
    assert rec["status"] == se.PARTIAL and rec["auth_status"] == "lost"
    for key in ("module", "scanner_version", "started_at", "finished_at", "exit_code", "status", "error_reason",
                "urls_discovered", "urls_tested", "urls_excluded", "auth_status", "coverage_limitations",
                "retry_count", "evidence_refs"):
        assert key in rec
    assert rec["evidence_refs"] == ["zap-output.log", "zap-report.json"]


def test_error_text_is_redacted():
    sr = _sr(error="zap failed: Authorization: Bearer abcdefghijklmnop.qrstuv", extra={"returncode": 3})
    rec = se.build_record(module="zap", result=sr)
    assert "abcdefghijklmnop" not in rec["error_reason"]


def test_persist_and_read_roundtrip(tmp_path):
    run = SimpleNamespace(id=42, tool="zap", started_at=None, status="done", refuse_reason="", asset_id=1)
    rec = se.persist_for_run(tmp_path, run, _sr(error="zap wrote no report (exit code 3)", extra={"returncode": 3}))
    assert rec and rec["scan_run_id"] == 42
    doc = json.loads((tmp_path / se.FILE_NAME).read_text())
    assert doc["status"] == se.FAILED and se.read_record(tmp_path)["exit_code"] == 3


def test_record_for_run_legacy_and_override(tmp_path, monkeypatch):
    import attestra.config as cfg

    monkeypatch.setattr(cfg, "DATA_DIR", tmp_path)
    legacy = SimpleNamespace(id=7, tool="nuclei", status="failed", refuse_reason="import failed: bad json", asset_id=1)
    assert se.record_for_run(legacy)["status"] == se.FAILED
    assert se.record_for_run(SimpleNamespace(id=8, tool="zap", status="queued", refuse_reason="", asset_id=1))["status"] == se.NOT_STARTED
    # Scanner said COMPLETED but the import failed afterwards -> the run is not complete.
    d = tmp_path / "raw" / "scan-9"
    se.write_record(d, {"schema": se.SCHEMA, "module": "zap", "status": se.COMPLETED})
    run = SimpleNamespace(id=9, tool="zap", status="failed", refuse_reason="import failed: x", asset_id=1)
    assert se.record_for_run(run)["status"] == se.FAILED


def test_report_rows_only_incomplete_latest_per_tool_and_target(tmp_path, monkeypatch):
    import attestra.config as cfg

    monkeypatch.setattr(cfg, "DATA_DIR", tmp_path)
    newest_ok = SimpleNamespace(id=12, tool="zap", status="done", refuse_reason="", asset_id=1)
    older_fail = SimpleNamespace(id=11, tool="zap", status="failed", refuse_reason="zap wrote no report (exit code 3)", asset_id=1)
    nuclei_partial = SimpleNamespace(id=10, tool="nuclei", status="done", refuse_reason="", asset_id=1)
    se.write_record(tmp_path / "raw" / "scan-10", {"module": "nuclei", "status": se.PARTIAL,
                                                  "coverage_limitations": ["host errors cut the scan short"], "retry_count": 0})
    rows = se.report_rows([newest_ok, older_fail, nuclei_partial])
    assert [r["scan_run_id"] for r in rows] == [10]  # the later successful ZAP run supersedes the failure
    assert rows[0]["status_label"] == "Partial" and "host errors" in rows[0]["reason"]
    rows = se.report_rows([older_fail])
    assert rows[0]["status"] == se.FAILED and "exit code 3" in rows[0]["reason"]
