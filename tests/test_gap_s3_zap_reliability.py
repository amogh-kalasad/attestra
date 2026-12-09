"""Gap remediation Phase 3 (4.1): ZAP exit code 3 / headless-browser failures, bounded retries,
partial-crawl evidence, SPA (AJAX) crawling and scope exclusions inside the hook."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from attestra.runner import crawl
from attestra.runner import scan_execution as se
from attestra.runner.dns_pin import PinnedTarget
from attestra.runner.scanners import base as scanner_base
from attestra.runner.scanners import zap as zap_mod
from attestra.runner.scanners import zap_crawl
from attestra.runner.scanners.base import ScannerResult
from attestra.runner.scanners.zap import ZapAdapter

PIN = PinnedTarget(host="demo.example.com", ip="93.184.216.34", port=443, scheme="https")


def _plan(urls=(), spider=5, ajax=5):
    return crawl.CrawlPlan(root_url="https://demo.example.com/", start_urls=list(urls), spider_minutes=spider, ajax_minutes=ajax)


# ---------------------------------------------------------------- classification


def test_exit_code_3_with_ajax_is_browser_related_and_recoverable():
    f = se.classify_failure(3, "zap wrote no report (exit code 3)", ajax_enabled=True)
    assert f.kind == se.INTERNAL_EXIT_3 and f.recoverable and f.browser_related
    f2 = se.classify_failure(3, "zap wrote no report (exit code 3)", ajax_enabled=False)
    assert f2.recoverable and not f2.browser_related


@pytest.mark.parametrize(
    "text,kind",
    [
        ("org.openqa.selenium.SessionNotCreatedException: Could not start a new session", se.BROWSER_CRASH),
        ("Failed to start browser firefox-headless", se.BROWSER_CRASH),
        ("Firefox process crashed unexpectedly", se.BROWSER_CRASH),
        ("No space left on device: /dev/shm", se.SHM_EXHAUSTED),
        ("java.lang.OutOfMemoryError: Java heap space", se.OUT_OF_MEMORY),
        ("org.openqa.selenium.TimeoutException: page load", se.NAV_TIMEOUT),
        ("JavascriptException: x is undefined", se.JS_FAILURE),
        ("ConnectionRefusedError: [Errno 111] Connection refused", se.DAEMON_DIED),
    ],
)
def test_browser_and_daemon_failures_are_classified(text, kind):
    f = se.classify_failure(3, text, ajax_enabled=True)
    assert f.kind == kind and f.recoverable
    assert f.browser_related


def test_non_recoverable_failures_are_not_retried():
    assert not se.classify_failure(3, "WARNING No URLs found - is the target URL accessible?").recoverable
    assert not se.classify_failure(1, "PermissionError: [Errno 13] Permission denied: '/zap/wrk/x'").recoverable
    assert se.classify_failure(None, "", timed_out=True).kind == se.TIMED_OUT
    assert not se.classify_failure(None, "", timed_out=True).recoverable
    assert se.classify_failure(None, "", cancelled=True).kind == se.CANCELLED
    assert se.classify_failure(137, "", ajax_enabled=True).kind == se.OUT_OF_MEMORY


def test_retry_limit_is_bounded(monkeypatch):
    rec = se.classify_failure(3, "", ajax_enabled=True)
    monkeypatch.delenv("ATTESTRA_ZAP_MAX_RETRIES", raising=False)
    assert se.max_retries() == 1
    assert se.should_retry(rec, 1) and not se.should_retry(rec, 2)
    monkeypatch.setenv("ATTESTRA_ZAP_MAX_RETRIES", "50")
    assert se.max_retries() == se.HARD_MAX_RETRIES == 2
    assert not se.should_retry(rec, 3)
    monkeypatch.setenv("ATTESTRA_ZAP_MAX_RETRIES", "0")
    assert not se.should_retry(rec, 1)
    assert not se.should_retry(rec, 1, limit=2, cancelled=True)


# ---------------------------------------------------------------- adapter retry loop


class _FakeRuns:
    """Stands in for ScannerAdapter.scan: plays back scripted attempts and writes their logs."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def __call__(self, adapter, pin, *, out_dir, cancel=None, profile="baseline", **opts):
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        step = self.script.pop(0)
        self.calls.append({"ajax": int(getattr(opts.get("crawl"), "ajax_minutes", -1)), "opts": opts})
        (out_dir / zap_mod.OUTPUT_LOG_NAME).write_text(step.get("log", ""), encoding="utf-8")
        if step.get("crawl"):
            (out_dir / zap_crawl.RESULT_NAME).write_text(json.dumps(step["crawl"]), encoding="utf-8")
        if step.get("browser"):
            (out_dir / zap_crawl.BROWSER_STATUS_NAME).write_text(json.dumps(step["browser"]), encoding="utf-8")
        extra = {"returncode": step.get("rc")}
        extra.update(step.get("extra") or {})
        sr = ScannerResult(tool="zap", tool_version="zap (docker)", import_tool="zap", extra=extra)
        if step.get("error") or extra.get("cancelled") or extra.get("timed_out"):
            sr.error = step.get("error", "")
        else:
            report = out_dir / "zap-report.json"
            report.write_text('{"site": []}', encoding="utf-8")
            sr.raw_path = report
        return sr


@pytest.fixture
def zap_env(monkeypatch):
    import attestra.config as cfg

    monkeypatch.setitem(cfg.SCANNER_IMAGES, "zap", "ghcr.io/zaproxy/zaproxy@sha256:" + "a" * 64)
    monkeypatch.delenv("ATTESTRA_ZAP_MAX_RETRIES", raising=False)


def _run(monkeypatch, tmp_path, script, plan=None, cancel=None):
    fake = _FakeRuns(script)
    monkeypatch.setattr(scanner_base.ScannerAdapter, "scan", fake)
    sr = ZapAdapter().scan(PIN, out_dir=tmp_path, cancel=cancel, crawl=plan or _plan(spider=2, ajax=4))
    return sr, fake


def test_exit3_browser_crash_retries_once_without_ajax_and_is_partial(zap_env, monkeypatch, tmp_path):
    sr, fake = _run(
        monkeypatch,
        tmp_path,
        [
            {"rc": 3, "error": "zap wrote no report (exit code 3): ERROR", "log": "SessionNotCreatedException firefox",
             "crawl": {"urls_discovered": 7, "other_hosts_removed": 0}},
            {"rc": 2, "log": "WARN-NEW: 3", "crawl": {"urls_discovered": 5, "other_hosts_removed": 0}},
        ],
    )
    assert len(fake.calls) == 2
    assert fake.calls[0]["ajax"] == 4 and fake.calls[1]["ajax"] == 0  # retried WITHOUT the browser
    assert not sr.error and sr.raw_path is not None
    ex = sr.extra["execution"]
    assert ex["retry_count"] == 1
    assert ex["attempts"][0]["failure_kind"] == se.BROWSER_CRASH and ex["attempts"][0]["exit_code"] == 3
    assert any("without the AJAX spider" in x for x in ex["coverage_limitations"])
    # The failed attempt's log and partial crawl evidence are preserved, not overwritten.
    assert (tmp_path / f"attempt1-{zap_mod.OUTPUT_LOG_NAME}").read_text() == "SessionNotCreatedException firefox"
    assert json.loads((tmp_path / f"attempt1-{zap_crawl.RESULT_NAME}").read_text())["urls_discovered"] == 7
    rec = se.build_record(module="zap", result=sr, out_dir=tmp_path)
    assert rec["status"] == se.PARTIAL and rec["retry_count"] == 1
    assert rec["urls_discovered"] == 5
    assert f"attempt1-{zap_mod.OUTPUT_LOG_NAME}" in rec["evidence_refs"]


def test_repeated_exit3_stops_after_retry_budget_and_is_failed(zap_env, monkeypatch, tmp_path):
    fail = {"rc": 3, "error": "zap wrote no report (exit code 3): ERROR", "log": "Unexpected error"}
    sr, fake = _run(monkeypatch, tmp_path, [dict(fail), dict(fail), dict(fail), dict(fail)])
    assert len(fake.calls) == 2  # 1 attempt + 1 retry (default), never a loop
    assert sr.error  # never silently marked successful
    rec = se.build_record(module="zap", result=sr)
    assert rec["status"] == se.FAILED and rec["exit_code"] == 3 and rec["retry_count"] == 1


def test_retry_disabled_and_hard_cap(zap_env, monkeypatch, tmp_path):
    fail = {"rc": 3, "error": "zap wrote no report (exit code 3)", "log": ""}
    monkeypatch.setenv("ATTESTRA_ZAP_MAX_RETRIES", "0")
    _sr, fake = _run(monkeypatch, tmp_path, [dict(fail)] * 5)
    assert len(fake.calls) == 1
    monkeypatch.setenv("ATTESTRA_ZAP_MAX_RETRIES", "99")
    _sr, fake = _run(monkeypatch, tmp_path / "b", [dict(fail)] * 5)
    assert len(fake.calls) == 1 + se.HARD_MAX_RETRIES


def test_timeout_cancel_and_no_urls_are_not_retried(zap_env, monkeypatch, tmp_path):
    _sr, fake = _run(monkeypatch, tmp_path, [{"rc": None, "error": "zap timed out after 1800s", "extra": {"timed_out": True}}] * 2)
    assert len(fake.calls) == 1
    sr, fake = _run(monkeypatch, tmp_path / "c", [{"rc": None, "error": "", "extra": {"cancelled": True}}] * 2)
    assert len(fake.calls) == 1
    assert se.build_record(module="zap", result=sr)["status"] == se.SKIPPED
    sr, fake = _run(monkeypatch, tmp_path / "n", [{"rc": 3, "error": "zap wrote no report (exit code 3)", "log": "No URLs found"}] * 2)
    assert len(fake.calls) == 1 and sr.extra["execution"]["failure_kind"] == se.NO_URLS


def test_ajax_failure_inside_zap_with_report_is_partial_not_complete(zap_env, monkeypatch, tmp_path):
    browser = {"ajax_runs": [{"url": "https://demo.example.com/", "outcome": "failed", "error": "ScanNotStartedException: "}],
               "ajax_failed": True, "seeds_skipped": 1, "urls_excluded": 2}
    sr, fake = _run(monkeypatch, tmp_path, [{"rc": 2, "browser": browser, "crawl": {"urls_discovered": 9, "other_hosts_removed": 0}}])
    assert len(fake.calls) == 1 and not sr.error
    rec = se.build_record(module="zap", result=sr)
    assert rec["status"] == se.PARTIAL
    assert rec["urls_excluded"] == 2 and rec["urls_tested"] == 7
    joined = " ".join(rec["coverage_limitations"])
    assert "AJAX spider" in joined and "start URL" in joined


def test_clean_run_is_completed_and_zero_urls_is_inconclusive(zap_env, monkeypatch, tmp_path):
    sr, _ = _run(monkeypatch, tmp_path, [{"rc": 0, "crawl": {"urls_discovered": 4, "other_hosts_removed": 0},
                                           "browser": {"ajax_runs": [{"url": "x", "outcome": "completed"}], "ajax_failed": False}}])
    assert se.build_record(module="zap", result=sr)["status"] == se.COMPLETED
    sr, _ = _run(monkeypatch, tmp_path / "z", [{"rc": 0, "crawl": {"urls_discovered": 0, "other_hosts_removed": 0}}])
    assert se.build_record(module="zap", result=sr)["status"] == se.INCONCLUSIVE


# ---------------------------------------------------------------- in-container hook (fake ZAP API)


class _Ajax:
    def __init__(self, status="stopped", status_raises=False):
        self._status, self.status_raises = status, status_raises
        self.scanned, self.options, self.stopped = [], {}, 0

    @property
    def status(self):
        if self.status_raises:
            raise ConnectionError("ZAP API gone")
        return self._status

    def set_option_max_duration(self, v):
        self.options["max"] = v

    def set_option_number_of_browsers(self, v):
        self.options["browsers"] = v

    def set_option_event_wait(self, v):
        self.options["event_wait"] = v

    def scan(self, url, contextname=None):
        self.scanned.append(url)
        return "OK"

    def stop(self):
        self.stopped += 1


class _Core:
    def __init__(self, urls):
        self._urls, self.sites, self.excluded = urls, ["https://demo.example.com"], []

    def exclude_from_proxy(self, rx):
        self.excluded.append(rx)

    def delete_site_node(self, url):
        pass

    def urls(self):
        return self._urls


class _Scan:
    def __init__(self):
        self.excluded = []

    def exclude_from_scan(self, rx):
        self.excluded.append(rx)


def _load_hook(tmp_path, cfg, monkeypatch):
    (tmp_path / zap_crawl.CONFIG_NAME).write_text(json.dumps(cfg))
    src = zap_crawl.HOOK_SOURCE.replace('_WRK = "/zap/wrk/"', f'_WRK = {str(tmp_path) + "/"!r}')
    import time as _time

    monkeypatch.setattr(_time, "sleep", lambda s: None)
    ns: dict = {}
    exec(compile(src, "attestra_zap_hooks.py", "exec"), ns)
    return ns


def _cfg(seeds=(), ajax=6, deny=()):
    return zap_crawl.crawl_config(_plan(seeds, spider=5, ajax=ajax), host_header="demo.example.com", scheme="https", deny_urls=deny)


def test_hook_safe_wrapper_keeps_zap_running_after_browser_crash(tmp_path, monkeypatch):
    """zap-baseline aborts with exit 3 when its zap_ajax_spider raises; the wrapper keeps the report."""
    fake_main = types.ModuleType("fake_zap_baseline")

    def zap_ajax_spider(zap, target, max_time):
        raise RuntimeError("ScanNotStartedException: browser failed to start")

    fake_main.zap_ajax_spider = zap_ajax_spider
    monkeypatch.setitem(sys.modules, "__main__", fake_main)
    ns = _load_hook(tmp_path, _cfg(), monkeypatch)
    zap = SimpleNamespace(spider=_Scan(), ascan=_Scan(), ajaxSpider=_Ajax(), core=_Core(["https://demo.example.com/"]))
    ns["zap_started"](zap, "https://demo.example.com/")
    assert getattr(fake_main.zap_ajax_spider, "_attestra_safe", False)
    assert fake_main.zap_ajax_spider(zap, "https://demo.example.com/", 2) is None  # no exception -> no exit 3
    status = json.loads((tmp_path / zap_crawl.BROWSER_STATUS_NAME).read_text())
    assert status["ajax_failed"] is True and status["safe_ajax_wrapper"] is True
    assert status["ajax_runs"][0]["outcome"] == "failed" and "RuntimeError" in status["ajax_runs"][0]["error"]
    assert zap.ajaxSpider.stopped == 1
    # Installing twice does not double-wrap.
    wrapped = fake_main.zap_ajax_spider
    ns["zap_started"](zap, "https://demo.example.com/")
    assert fake_main.zap_ajax_spider is wrapped


def test_hook_ajax_status_error_does_not_escape(tmp_path, monkeypatch):
    ns = _load_hook(tmp_path, _cfg(["https://demo.example.com/#/dashboard"]), monkeypatch)
    zap = SimpleNamespace(spider=_Scan(), ascan=_Scan(), ajaxSpider=_Ajax(status="running", status_raises=True),
                          core=_Core([]), urlopen=lambda u: "ok")
    ns["zap_ajax_spider"](zap, "https://demo.example.com/", 3)
    ns["zap_ajax_spider_wrap"](None)  # must not raise (a hook exception would abort ZAP)
    status = json.loads((tmp_path / zap_crawl.BROWSER_STATUS_NAME).read_text())
    assert status["ajax_runs"] and status["ajax_runs"][0]["outcome"] == "failed"


def test_hook_spa_routes_are_ajax_crawled_with_stability_options(tmp_path, monkeypatch):
    monkeypatch.setenv("ATTESTRA_ZAP_AJAX_EVENT_WAIT_MS", "2500")
    seeds = ["https://demo.example.com/#/dashboard", "https://demo.example.com/app/settings"]
    ns = _load_hook(tmp_path, _cfg(seeds), monkeypatch)
    zap = SimpleNamespace(spider=_Scan(), ascan=_Scan(), ajaxSpider=_Ajax(), core=_Core([]), urlopen=lambda u: "ok")
    ns["zap_ajax_spider"](zap, "https://demo.example.com/", 3)
    assert zap.ajaxSpider.options["browsers"] == "1" and zap.ajaxSpider.options["event_wait"] == "2500"
    ns["zap_ajax_spider_wrap"](None)
    assert zap.ajaxSpider.scanned == seeds  # JS-rendered routes go through the browser crawler
    status = json.loads((tmp_path / zap_crawl.BROWSER_STATUS_NAME).read_text())
    assert [r["outcome"] for r in status["ajax_runs"]] == ["completed", "completed"]
    assert status["ajax_failed"] is False


def test_hook_scope_exclusions_reach_spider_active_scan_and_counts(tmp_path, monkeypatch):
    ns = _load_hook(tmp_path, _cfg(deny=("/logout*", "/admin/*")), monkeypatch)
    urls = ["https://demo.example.com/", "https://demo.example.com/logout", "https://demo.example.com/admin/x",
            "https://other.example.net/a"]
    zap = SimpleNamespace(spider=_Scan(), ascan=_Scan(), ajaxSpider=_Ajax(), core=_Core(urls))
    ns["zap_started"](zap, "https://demo.example.com/")
    assert len(zap.spider.excluded) == 2 and len(zap.ascan.excluded) == 2  # active scan never attacks denied URLs
    ns["zap_pre_shutdown"](zap)
    status = json.loads((tmp_path / zap_crawl.BROWSER_STATUS_NAME).read_text())
    assert status["urls_excluded"] == 2
    # Backwards compatible crawl result (scan page) is unchanged.
    assert json.loads((tmp_path / zap_crawl.RESULT_NAME).read_text()) == {"urls_discovered": 3, "other_hosts_removed": 0}


def test_ajax_options_env_bounds(monkeypatch):
    monkeypatch.setenv("ATTESTRA_ZAP_AJAX_BROWSERS", "40")
    monkeypatch.setenv("ATTESTRA_ZAP_AJAX_BROWSER_ID", "evil;rm")
    opts = zap_crawl.ajax_options()
    assert opts["browsers"] == 8 and "browser_id" not in opts
