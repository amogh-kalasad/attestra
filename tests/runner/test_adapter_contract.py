"""L-01/L-02/F-02: every registered + new adapter passes the SDK contract (no tool run).

Covers metadata validity, never-raising probes, garbage-report rejection, argv safety for
the discovery adapters, digest pinning, run_process cancel/timeout, adapter_version
stamping, the scaffold script, and Prowler's permission disclosure.
"""
# @lat: [[attack-surface-and-platform#Adapter SDK]]

from __future__ import annotations

import sys
import threading
import time
import types
from pathlib import Path

import pytest

from attestra.runner.authorization import AuthorizationError
from attestra.runner.scanners import sdk
from attestra.runner.scanners.base import ScannerAdapter, ScannerResult, run_process
from attestra.runner.scanners.dnsx import DnsxAdapter
from attestra.runner.scanners.httpx_probe import HttpxProbeAdapter
from attestra.runner.scanners.registry import _ADAPTERS
from attestra.runner.scanners.subfinder import SubfinderAdapter

NEW_ADAPTERS = [SubfinderAdapter(), DnsxAdapter(), HttpxProbeAdapter()]
ALL = list(_ADAPTERS.values()) + NEW_ADAPTERS


@pytest.fixture(autouse=True)
def _no_tools(monkeypatch):
    """available() with no tool installed: every which() lookup misses."""
    import attestra.runner.scanners.base as base

    monkeypatch.setattr(base.shutil, "which", lambda name: None)
    for mod in list(sys.modules.values()):
        if not getattr(mod, "__name__", "").startswith("attestra.runner.scanners."):
            continue
        if hasattr(mod, "which"):
            monkeypatch.setattr(mod, "which", lambda name: None, raising=False)
        # Python-package scanners (garak, pyrit, safelabs, ...) are detected through the shared
        # scanner env or an import probe, not PATH: hide those too so the result does not depend
        # on what happens to be installed on the developer machine.
        for attr in dir(mod):
            if attr.startswith("_") and attr.endswith(("_in_shared_env", "_importable")):
                monkeypatch.setattr(mod, attr, lambda *a, **k: False)
    try:
        from attestra.aasi import pyrit_native

        monkeypatch.setattr(pyrit_native, "available", lambda *a, **k: False)
    except ImportError:
        pass


_WP4_REGISTERED = {"subfinder", "dnsx", "httpx_probe"}  # INT registers the discovery adapters


def test_eleven_existing_adapters_have_default_meta():
    # The 11 adapters that predate the SDK get their metadata from DEFAULT_META; adapters added
    # later (WP4 discovery, AASI native scanners) declare their own ``meta``. Every registered
    # adapter must have one or the other.
    assert len(sdk.DEFAULT_META) == 11
    assert set(sdk.DEFAULT_META) <= set(_ADAPTERS)
    own_meta = {n for n, a in _ADAPTERS.items() if isinstance(getattr(a, "meta", None), sdk.AdapterMeta)}
    legacy = set(_ADAPTERS) - _WP4_REGISTERED - own_meta
    assert legacy == set(sdk.DEFAULT_META)
    assert all(sdk.meta_for(a) is not None for a in _ADAPTERS.values())


@pytest.mark.parametrize("adapter", ALL, ids=lambda a: a.name)
def test_adapter_contract(adapter, tmp_path):
    assert sdk.contract_problems(adapter, tmp_dir=tmp_path) == []


@pytest.mark.parametrize("adapter", ALL, ids=lambda a: a.name)
def test_available_false_without_tool_and_health_is_value_free(adapter):
    meta = sdk.meta_for(adapter)
    if meta.licence != "internal":  # webcheck is pure Python and always available
        assert adapter.available() is False
    h = adapter.health()
    assert set(h) >= {"name", "adapter_version", "ready", "safety_tier", "meta_problems"}
    assert h["meta_problems"] == []
    assert "password" not in repr(h).lower() and "token" not in repr(h).lower()


def test_adapter_version_format():
    assert sdk.adapter_version(SubfinderAdapter()) == "subfinder/1.0+sdk1"
    assert sdk.adapter_version(_ADAPTERS["zap"]) == "zap/1.0+sdk1"


def test_stamp_result_records_versions():
    sr = ScannerResult(tool="dnsx", tool_version="dnsx 1.2")
    DnsxAdapter().stamp_result(sr)
    assert sr.extra["adapter_version"] == "dnsx/1.0+sdk1"
    assert sr.extra["tool_version"] == "dnsx 1.2"


def test_base_scan_stamps_even_when_tool_unavailable(tmp_path, monkeypatch):
    from attestra import config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    res = SubfinderAdapter().scan("example.com", out_dir=tmp_path / "out")
    assert res.error  # no tool, no docker
    assert res.extra["adapter_version"].startswith("subfinder/")


def test_meta_problems_detected():
    bad = sdk.AdapterMeta(capabilities=(), asset_kinds=("x",), safety_tier="T9", network_egress="moon", licence="")
    probs = " ".join(bad.problems())
    for word in ("capabilities", "safety_tier", "network_egress", "licence", "output_schema"):
        assert word in probs


@pytest.mark.parametrize("bad", ["example.com;rm -rf /", "a b.example.com", "$(id).example.com", "*", "10.0.0.1"])
def test_discovery_adapters_refuse_unsafe_or_invalid_targets(bad, tmp_path):
    for adapter in NEW_ADAPTERS:
        with pytest.raises((ValueError, AuthorizationError)):
            adapter.build_argv(bad, out_file=tmp_path / adapter.out_name)


def test_list_adapters_bound_host_count(tmp_path):
    hosts = ",".join(f"h{i}.example.com" for i in range(501))
    with pytest.raises(ValueError):
        DnsxAdapter().build_argv(hosts, out_file=tmp_path / "dnsx-out.jsonl")


def test_image_pinning_via_env_for_new_adapters(monkeypatch):
    # INT added the key to config._PLACEHOLDER_IMAGES, so ATTESTRA_IMAGE_SUBFINDER is read at import
    # into config.SCANNER_IMAGES (same as every other adapter); patch that mapping here.
    from attestra import config

    a = SubfinderAdapter()
    assert a.image_configured() is False  # all-zero placeholder digest
    monkeypatch.setitem(config.SCANNER_IMAGES, "subfinder", "projectdiscovery/subfinder:latest")
    assert a.image_configured() is False
    with pytest.raises(ValueError):
        a.image_ref()
    monkeypatch.setitem(config.SCANNER_IMAGES, "subfinder", "projectdiscovery/subfinder@sha256:" + "ab" * 32)
    assert a.image_configured() is True
    assert a.image_ref().endswith("ab" * 32)


def test_run_process_timeout_and_cancel(tmp_path):
    script = tmp_path / "sleeper.py"
    script.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    sleeper = [sys.executable, str(script)]
    r = run_process(sleeper, timeout=1)
    assert r.timed_out is True
    ev = threading.Event()
    threading.Timer(0.5, ev.set).start()
    r2 = run_process(sleeper, timeout=30, cancel=ev)
    assert r2.cancelled is True


def test_run_process_live_tees_before_exit(tmp_path, caplog):
    # @lat: [[runner#Scanner runs#Timeouts and output]]
    import logging

    from attestra.runner.scan_log import LIVE_LOG_NAME, scan_log_context

    script = tmp_path / "printer.py"
    script.write_text(
        "import sys, time\n"
        "for i in range(5):\n"
        "    print(f'LINE-{i}', flush=True)\n"
        "    time.sleep(0.35)\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "raw-scan"
    seen_mid = []

    class _Handler(logging.Handler):
        def emit(self, record):
            msg = record.getMessage()
            if "LINE-" in msg:
                seen_mid.append(msg)

    handler = _Handler()
    log = logging.getLogger("attestra")
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    logging.getLogger("attestra.scanner").setLevel(logging.INFO)
    try:
        with scan_log_context(scan_run_id=77, tool="demo", out_dir=out_dir), caplog.at_level(
            logging.INFO, logger="attestra.scanner"
        ):
            def _check_mid():
                time.sleep(1.0)
                live = out_dir / LIVE_LOG_NAME
                if live.is_file() and "LINE-" in live.read_text(encoding="utf-8", errors="replace"):
                    seen_mid.append("file-mid")

            probe = threading.Thread(target=_check_mid, daemon=True)
            probe.start()
            r = run_process([sys.executable, str(script)], timeout=30)
            probe.join(timeout=2)
    finally:
        log.removeHandler(handler)

    assert r.returncode == 0
    assert b"LINE-4" in r.stdout
    live_text = (out_dir / LIVE_LOG_NAME).read_text(encoding="utf-8")
    assert "LINE-0" in live_text and "LINE-4" in live_text
    assert "attestra.scanner" in live_text  # docker-style logger name in mirror
    assert any("LINE-" in m for m in seen_mid), "expected live tee before process exit"


def test_run_process_live_tee_redacts_secrets(tmp_path):
    # @lat: [[runner#Scanner runs#Timeouts and output]]
    import logging

    from attestra.runner.scan_log import LIVE_LOG_NAME, scan_log_context

    logging.getLogger("attestra").setLevel(logging.INFO)
    logging.getLogger("attestra.scanner").setLevel(logging.INFO)
    script = tmp_path / "secret.py"
    script.write_text(
        "print('token=SUPERSECRETVALUE99 and ok', flush=True)\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "raw-scan"
    with scan_log_context(
        scan_run_id=8,
        tool="zap",
        out_dir=out_dir,
        redact_values=("SUPERSECRETVALUE99",),
    ):
        r = run_process([sys.executable, str(script)], timeout=10, redact_values=("SUPERSECRETVALUE99",))
    assert r.returncode == 0
    live = (out_dir / LIVE_LOG_NAME).read_text(encoding="utf-8")
    assert "SUPERSECRETVALUE99" not in live
    assert "[REDACTED]" in live


def test_run_process_rejects_unsafe_arg():
    with pytest.raises(AuthorizationError):
        run_process(["echo", "a;b"], timeout=2)


def test_new_adapter_without_core_changes(tmp_path, monkeypatch):
    """L-01 acceptance: a scaffolded adapter passes the contract without touching core files."""
    spec = Path(__file__).resolve().parents[2] / "scripts" / "new_adapter.py"
    ns: dict = {"__name__": "new_adapter_script", "__file__": str(spec)}
    exec(compile(spec.read_text(encoding="utf-8"), str(spec), "exec"), ns)
    args = ns["parse_args"](["demo_tool", "--licence", "MIT", "--tier", "T1"])
    files = ns["render"](args)
    adapter_src = next(text for path, text in files.items() if path.name == "demo_tool.py" and "scanners" in str(path))
    for text in files.values():
        compile(text, "<scaffold>", "exec")
    mod = types.ModuleType("attestra.runner.scanners.demo_tool")
    exec(compile(adapter_src, "<demo_tool>", "exec"), mod.__dict__)
    adapter = mod.DemoToolAdapter()
    assert isinstance(adapter, ScannerAdapter)
    assert sdk.contract_problems(adapter, tmp_dir=tmp_path) == []
    with pytest.raises(ValueError):
        adapter.build_argv("https://x.invalid/", out_file=tmp_path / "o.json")


def test_scaffold_refuses_missing_licence():
    spec = Path(__file__).resolve().parents[2] / "scripts" / "new_adapter.py"
    ns: dict = {"__name__": "new_adapter_script", "__file__": str(spec)}
    exec(compile(spec.read_text(encoding="utf-8"), str(spec), "exec"), ns)
    with pytest.raises(SystemExit):
        ns["parse_args"](["demo_tool"])


# ---------------------------------------------------------------- F-02


def test_prowler_permission_disclosure_is_read_only_and_value_free():
    from attestra.runner.scanners.prowler import PROVIDERS, permission_disclosure

    for p in PROVIDERS:
        d = permission_disclosure(p)
        assert d["write_access"] is False
        assert d["grants"] and p in d["summary"]
        assert "does not store" in d["summary"]
    with pytest.raises(ValueError):
        permission_disclosure("oracle")


def test_prowler_scan_attaches_disclosure(tmp_path, monkeypatch):
    from attestra import config
    from attestra.runner.scanners.prowler import ProwlerAdapter

    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    res = ProwlerAdapter().scan("aws", out_dir=tmp_path / "out")
    assert res.extra["permission_disclosure"]["provider"] == "aws"
    assert res.extra["adapter_version"].startswith("prowler/")
