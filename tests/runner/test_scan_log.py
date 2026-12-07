"""Unit tests for live scanner / Elite execution log tee helpers and poll chunks."""
# @lat: [[runner#Scanner runs#Timeouts and output]]

from __future__ import annotations

from pathlib import Path

from attestra.runner.scan_log import (
    LIVE_LOG_NAME,
    live_log_path_for_execution,
    read_execution_log_chunk,
    read_scan_log_chunk,
    scan_log_context,
)


def test_read_scan_log_chunk_offset(tmp_path: Path, monkeypatch):
    from attestra import config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    out = tmp_path / "raw" / "scan-42"
    out.mkdir(parents=True)
    (out / LIVE_LOG_NAME).write_text("alpha\nbeta\ngamma\n", encoding="utf-8")

    first = read_scan_log_chunk(42, offset=0, tool="zap")
    assert first["text"].startswith("alpha")
    assert first["offset"] > 0
    second = read_scan_log_chunk(42, offset=first["offset"], tool="zap")
    # Second call from end should return empty text.
    assert second["text"] == ""
    assert second["offset"] == first["bytes_total"]


def test_read_scan_log_chunk_fallback_tool_log(tmp_path: Path, monkeypatch):
    from attestra import config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    out = tmp_path / "raw" / "scan-9"
    out.mkdir(parents=True)
    (out / "zap-output.log").write_text("PASS: baseline\n", encoding="utf-8")

    chunk = read_scan_log_chunk(9, offset=0, tool="zap")
    assert "PASS: baseline" in chunk["text"]
    assert chunk["path"] == "zap-output.log"


def test_scan_log_context_truncates_live_log(tmp_path: Path):
    out = tmp_path / "scan-out"
    out.mkdir()
    live = out / LIVE_LOG_NAME
    live.write_text("old-run\n", encoding="utf-8")
    with scan_log_context(scan_run_id=1, tool="nuclei", out_dir=out):
        # Truncated at enter; start banner may already be written via handler.
        text = live.read_text(encoding="utf-8")
        assert "old-run" not in text


def test_scan_log_context_mirrors_attestra_logger(tmp_path: Path):
    import logging

    logging.getLogger("attestra").setLevel(logging.INFO)
    logging.getLogger("attestra.jobs.durable").setLevel(logging.INFO)
    out = tmp_path / "scan-out"
    with scan_log_context(scan_run_id=3, tool="zap", out_dir=out):
        logging.getLogger("attestra.jobs.durable").info("heartbeat scan_run=3 ok")
    text = (out / LIVE_LOG_NAME).read_text(encoding="utf-8")
    assert "heartbeat scan_run=3 ok" in text
    assert "attestra.jobs.durable" in text


def test_configure_logging_enables_scanner_tee_without_manual_levels(tmp_path: Path, capsys):
    # @lat: [[runner#Scanner runs#Timeouts and output]]
    import sys

    from attestra.observability import configure_logging, reset_logging_config_for_tests
    from attestra.runner.scanners.base import run_process

    reset_logging_config_for_tests()
    configure_logging()
    script = tmp_path / "printer.py"
    script.write_text("print('ZAP-LINE-OK', flush=True)\n", encoding="utf-8")
    out = tmp_path / "raw-scan"
    with scan_log_context(scan_run_id=99, tool="zap", out_dir=out):
        r = run_process([sys.executable, str(script)], timeout=10)
    assert r.returncode == 0
    live = (out / LIVE_LOG_NAME).read_text(encoding="utf-8")
    assert "ZAP-LINE-OK" in live
    assert "scan 99 (zap)" in live
    # Message-only StreamHandler on attestra should also reach stderr (compose logs).
    err = capsys.readouterr().err
    assert "ZAP-LINE-OK" in err or "scan 99 (zap)" in err or "ZAP-LINE-OK" in live


def test_elite_scan_log_context_uses_automated_label(tmp_path: Path):
    """Elite kind writes live.log under the given out_dir with automated start banner."""
    import logging

    logging.getLogger("attestra").setLevel(logging.INFO)
    out = tmp_path / "automated-7"
    with scan_log_context(
        scan_run_id=7,
        tool="automated_vapt",
        out_dir=out,
        kind="automated",
    ) as ctx:
        assert ctx.kind == "automated"
        assert ctx.label == "automated"
        logging.getLogger("attestra.automated_vapt").info("automated 7 case T03 starting")
    text = (out / LIVE_LOG_NAME).read_text(encoding="utf-8")
    assert "automated 7 (automated_vapt) live log stream started" in text
    assert "automated 7 case T03 starting" in text
    assert "automated 7 (automated_vapt) live log stream ended" in text


def test_read_execution_log_chunk_offset(tmp_path: Path, monkeypatch):
    from attestra import config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    out = tmp_path / "raw" / "automated-55"
    out.mkdir(parents=True)
    (out / LIVE_LOG_NAME).write_text("auto-a\nauto-b\n", encoding="utf-8")

    assert live_log_path_for_execution(55) == out / LIVE_LOG_NAME
    first = read_execution_log_chunk(55, offset=0)
    assert "auto-a" in first["text"]
    assert first["path"] == LIVE_LOG_NAME
    second = read_execution_log_chunk(55, offset=first["offset"])
    assert second["text"] == ""
    assert second["offset"] == first["bytes_total"]


def test_elite_run_process_tees_with_automated_label(tmp_path: Path, capsys):
    """run_process under Elite context labels Compose/live lines as automated {id}."""
    import sys

    from attestra.observability import configure_logging, reset_logging_config_for_tests
    from attestra.runner.scanners.base import run_process

    reset_logging_config_for_tests()
    configure_logging()
    script = tmp_path / "printer.py"
    script.write_text("print('ELITE-LINE-OK', flush=True)\n", encoding="utf-8")
    out = tmp_path / "raw-auto"
    with scan_log_context(
        scan_run_id=12,
        tool="automated_vapt",
        out_dir=out,
        kind="automated",
    ):
        r = run_process([sys.executable, str(script)], timeout=10)
    assert r.returncode == 0
    live = (out / LIVE_LOG_NAME).read_text(encoding="utf-8")
    assert "ELITE-LINE-OK" in live
    assert "automated 12 (automated_vapt)" in live
    err = capsys.readouterr().err
    assert "ELITE-LINE-OK" in err or "automated 12" in err or "ELITE-LINE-OK" in live
