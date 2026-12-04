"""Unit tests for live scanner log tee helpers and poll chunks."""
# @lat: [[runner#Scanner runs#Timeouts and output]]

from __future__ import annotations

from pathlib import Path

from attestra.runner.scan_log import LIVE_LOG_NAME, read_scan_log_chunk, scan_log_context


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
