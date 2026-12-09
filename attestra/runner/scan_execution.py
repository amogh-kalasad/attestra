"""Per-scanner execution state and coverage record (gap remediation Phase 3, 4.1/4.2).

Every scanner run gets one ``scan-execution.json`` next to its raw output
(``data/raw/scan-{id}/``). It answers "did this module actually run to completion, and
what did it cover?" separately from "how many findings did it produce", so a report can
never present a crashed or partial scanner as complete coverage.

States (``STATES``):

* ``NOT_STARTED`` queued, not picked up yet
* ``RUNNING``     in progress
* ``COMPLETED``   usable report and no known coverage gap
* ``PARTIAL``     usable report, but part of the planned coverage is missing
                  (AJAX/headless-browser crawl failed, retried without the browser,
                  start URLs skipped, authenticated session lost mid-scan)
* ``SKIPPED``     not run (tool unavailable, cancelled)
* ``FAILED``      no usable report (crash, exit code 3 without a report, timeout)
* ``BLOCKED``     refused by the gate or quarantined (out-of-scope output)
* ``INCONCLUSIVE`` the run finished but reached no in-scope URLs

The legacy ``ScanRun.status`` values (queued/running/done/failed/refused/quarantined/
cancelled) are unchanged; this record sits beside them.

Nothing here contacts a target. Values are display/report data only and never contain
secrets (error text is already redacted by the adapter; it is re-redacted here).
"""
# @lat: [[runner#Scan execution record]]

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = "se1"
FILE_NAME = "scan-execution.json"

NOT_STARTED = "NOT_STARTED"
RUNNING = "RUNNING"
COMPLETED = "COMPLETED"
PARTIAL = "PARTIAL"
SKIPPED = "SKIPPED"
FAILED = "FAILED"
BLOCKED = "BLOCKED"
INCONCLUSIVE = "INCONCLUSIVE"
STATES: tuple[str, ...] = (NOT_STARTED, RUNNING, COMPLETED, PARTIAL, SKIPPED, FAILED, BLOCKED, INCONCLUSIVE)
INCOMPLETE_STATES = frozenset(STATES) - {COMPLETED}

STATE_LABELS: dict[str, str] = {
    NOT_STARTED: "Not started",
    RUNNING: "Running",
    COMPLETED: "Completed",
    PARTIAL: "Partial",
    SKIPPED: "Skipped",
    FAILED: "Failed",
    BLOCKED: "Blocked",
    INCONCLUSIVE: "Inconclusive",
}

# Legacy ScanRun.status -> execution state (used when no sidecar exists, e.g. old runs).
_LEGACY_STATUS = {
    "queued": NOT_STARTED,
    "running": RUNNING,
    "done": COMPLETED,
    "failed": FAILED,
    "refused": BLOCKED,
    "quarantined": BLOCKED,
    "cancelled": SKIPPED,
}

# ------------------------------------------------------------------ failure classification

# Failure kinds. ``recoverable`` kinds may be retried (bounded); ``browser`` kinds are retried
# with the AJAX spider (headless Firefox) switched off so the passive scan can still finish.
BROWSER_CRASH = "browser_crash"
SHM_EXHAUSTED = "shared_memory"
OUT_OF_MEMORY = "out_of_memory"
JS_FAILURE = "javascript_failure"
NAV_TIMEOUT = "navigation_timeout"
DAEMON_DIED = "zap_daemon_terminated"
API_ERROR = "scanner_api_error"
NO_URLS = "no_urls_found"
INTERNAL_EXIT_3 = "zap_internal_error_exit_3"
TIMED_OUT = "timed_out"
CANCELLED = "cancelled"
PERMISSION = "permission_denied"
UNAVAILABLE = "unavailable"
UNKNOWN = "unknown"

BROWSER_KINDS = frozenset({BROWSER_CRASH, SHM_EXHAUSTED, OUT_OF_MEMORY, JS_FAILURE, NAV_TIMEOUT})
RECOVERABLE_KINDS = BROWSER_KINDS | {DAEMON_DIED, API_ERROR, INTERNAL_EXIT_3}

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (PERMISSION, re.compile(r"Permission denied|PermissionError|EACCES", re.I)),
    (SHM_EXHAUSTED, re.compile(r"/dev/shm|No space left on device|shared memory", re.I)),
    (OUT_OF_MEMORY, re.compile(r"OutOfMemoryError|Cannot allocate memory|out of memory|OOMKilled", re.I)),
    (
        BROWSER_CRASH,
        re.compile(
            r"SessionNotCreated|Failed to start (?:the )?browser|marionette|geckodriver|"
            r"Browser (?:process )?(?:crashed|exited|terminated)|Firefox.{0,40}(?:crash|exited|not start|failed)|"
            r"Tried to run command without establishing a connection|WebDriverException|"
            r"NoSuchSessionException|Process unexpectedly closed",
            re.I,
        ),
    ),
    (NAV_TIMEOUT, re.compile(r"TimeoutException|Navigation timed? ?out|page load timeout|Timed out waiting for", re.I)),
    (JS_FAILURE, re.compile(r"JavascriptException|JavaScript error|ScriptTimeoutException", re.I)),
    (NO_URLS, re.compile(r"No URLs found", re.I)),
    (
        DAEMON_DIED,
        re.compile(
            r"ZAP is not running|Failed to start ZAP|ZAP (?:did not|failed to) start|Connection refused|"
            r"RemoteDisconnected|Connection aborted|zap\.sh.{0,20}(?:killed|terminated)",
            re.I,
        ),
    ),
    (API_ERROR, re.compile(r"ZAPv2|zapv2|ProxyError|ApiException|Internal Error|HTTPConnectionPool", re.I)),
)


@dataclass(frozen=True)
class Failure:
    kind: str
    recoverable: bool
    browser_related: bool
    reason: str


def _redact(text: str) -> str:
    try:
        from attestra.runner.scanners.base import redact_text

        return redact_text(text or "")
    except Exception:  # noqa: BLE001 - never fail on redaction import
        return text or ""


def classify_failure(
    returncode: int | None,
    output: str = "",
    *,
    timed_out: bool = False,
    cancelled: bool = False,
    unavailable: bool = False,
    ajax_enabled: bool = False,
) -> Failure:
    """Classify a scanner run that produced no usable report.

    ``output`` is the (already redacted) tail of stdout + stderr. Exit code 3 is ZAP's
    "any other failure" code (zap-baseline / zap-full-scan exit 3 whenever an exception was
    raised, or when no URL was found). With the AJAX spider on, an unexplained exit 3 is most
    often the headless browser, so it is treated as browser-related.
    """
    if cancelled:
        return Failure(CANCELLED, False, False, "cancelled by user")
    if unavailable:
        return Failure(UNAVAILABLE, False, False, "scanner not available on this worker")
    if timed_out:
        # Not retried: the run already used its whole time budget.
        return Failure(TIMED_OUT, False, False, "scanner timed out")
    text = output or ""
    rc = returncode if isinstance(returncode, int) else None
    for kind, rx in _PATTERNS:
        if rx.search(text):
            if kind == PERMISSION:
                return Failure(kind, False, False, "permission denied on the report mount")
            if kind == NO_URLS:
                return Failure(kind, False, False, "ZAP found no URLs (target not reachable from the scanner?)")
            browser = kind in BROWSER_KINDS or (kind in (DAEMON_DIED, API_ERROR) and ajax_enabled)
            return Failure(kind, kind in RECOVERABLE_KINDS, browser, _reason_for(kind, rc))
    if rc == 137:
        return Failure(OUT_OF_MEMORY, True, True, "scanner process killed (exit 137, likely out of memory)")
    if rc in (139, 134):
        return Failure(BROWSER_CRASH if ajax_enabled else UNKNOWN, ajax_enabled, ajax_enabled, f"scanner process crashed (exit {rc})")
    if rc == 3:
        return Failure(INTERNAL_EXIT_3, True, ajax_enabled, _reason_for(INTERNAL_EXIT_3, rc))
    return Failure(UNKNOWN, False, False, f"scanner failed (exit code {rc})")


def _reason_for(kind: str, rc: int | None) -> str:
    base = {
        BROWSER_CRASH: "headless browser (AJAX spider) crashed or failed to start",
        SHM_EXHAUSTED: "headless browser ran out of shared memory (/dev/shm)",
        OUT_OF_MEMORY: "scanner ran out of memory",
        JS_FAILURE: "JavaScript execution failed in the headless browser",
        NAV_TIMEOUT: "browser navigation timed out",
        DAEMON_DIED: "ZAP daemon terminated or stopped answering",
        API_ERROR: "ZAP API returned an error",
        INTERNAL_EXIT_3: "ZAP exited with code 3 (internal failure, no report written)",
    }.get(kind, kind)
    return f"{base} (exit code {rc})" if rc is not None and "exit code" not in base else base


# ------------------------------------------------------------------ retry policy

DEFAULT_MAX_RETRIES = 1
HARD_MAX_RETRIES = 2


def max_retries() -> int:
    """``ATTESTRA_ZAP_MAX_RETRIES`` (default 1, capped at 2; 0 disables retries)."""
    import os

    raw = os.environ.get("ATTESTRA_ZAP_MAX_RETRIES", "").strip()
    if raw.isdigit():
        return max(0, min(int(raw), HARD_MAX_RETRIES))
    return DEFAULT_MAX_RETRIES


def should_retry(failure: Failure, attempt: int, *, limit: int | None = None, cancelled: bool = False) -> bool:
    """``attempt`` is the 1-based number of the attempt that just failed."""
    if cancelled or not failure.recoverable:
        return False
    lim = max_retries() if limit is None else max(0, min(int(limit), HARD_MAX_RETRIES))
    return attempt <= lim


# ------------------------------------------------------------------ record


def _iso(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.isoformat()
    return str(value)


def _int_or_none(v: Any) -> int | None:
    try:
        return None if v is None or v == "" else int(v)
    except (TypeError, ValueError):
        return None


def build_record(
    *,
    module: str,
    result: Any = None,
    started_at: Any = None,
    finished_at: Any = None,
    error: str = "",
    gate_blocked: bool = False,
    out_dir: Path | None = None,
) -> dict:
    """Execution record for one scanner run from its ``ScannerResult`` (never raises)."""
    extra = dict(getattr(result, "extra", None) or {}) if result is not None else {}
    zap_exec = extra.get("execution") if isinstance(extra.get("execution"), dict) else {}
    crawl = extra.get("crawl") if isinstance(extra.get("crawl"), dict) else {}
    auth = extra.get("auth") if isinstance(extra.get("auth"), dict) else {}
    err = _redact(error or (getattr(result, "error", "") if result is not None else "") or "")
    limitations: list[str] = [str(x) for x in (zap_exec.get("coverage_limitations") or []) if x]
    cancelled = bool(extra.get("cancelled"))
    timed_out = bool(extra.get("timed_out"))
    returncode = _int_or_none(extra.get("returncode"))
    attempts = list(zap_exec.get("attempts") or [])
    if returncode is None and attempts:
        returncode = _int_or_none(attempts[-1].get("exit_code"))

    urls_discovered = _int_or_none(zap_exec.get("urls_discovered", crawl.get("urls_discovered")))
    urls_excluded = _int_or_none(zap_exec.get("urls_excluded"))
    urls_tested = _int_or_none(zap_exec.get("urls_tested"))

    auth_status = "not_configured"
    if auth:
        auth_status = str(auth.get("status") or "authenticated")
        if auth_status == "lost":
            limitations.append("authenticated session lost mid-scan; later coverage is unauthenticated")
    elif extra.get("authenticated"):
        auth_status = "authenticated"

    failure_kind = str(zap_exec.get("failure_kind") or "")
    if gate_blocked:
        status = BLOCKED
    elif cancelled:
        status, failure_kind = SKIPPED, failure_kind or CANCELLED
        limitations.append("run cancelled before completion")
    elif result is None and err:
        status = FAILED
    elif result is not None and getattr(result, "quarantine", False):
        status = BLOCKED
        err = err or _redact(getattr(result, "quarantine_reason", "") or "output quarantined (out of scope)")
    elif err:
        if result is not None and not extra.get("returncode") and not attempts and ("cannot run" in err or "not found" in err):
            status, failure_kind = SKIPPED, failure_kind or UNAVAILABLE
        else:
            status = FAILED
            if not failure_kind:
                failure_kind = classify_failure(
                    returncode, err, timed_out=timed_out, cancelled=False,
                ).kind
    elif urls_discovered == 0:
        status = INCONCLUSIVE
        limitations.append("the crawl reached no in-scope URLs; zero findings does not mean the target is clean")
    elif limitations:
        status = PARTIAL
    else:
        status = COMPLETED

    evidence: list[str] = []
    if out_dir is not None:
        try:
            for p in sorted(Path(out_dir).iterdir()):
                if p.is_file() and p.name != FILE_NAME and not p.name.startswith("attestra-"):
                    evidence.append(p.name)
        except OSError:
            pass
    rec = {
        "schema": SCHEMA,
        "module": module,
        "scanner_version": str(getattr(result, "tool_version", "") or "") if result is not None else "",
        "adapter_version": str(extra.get("adapter_version") or ""),
        "image_digest": str(getattr(result, "image_digest", "") or "") if result is not None else "",
        "started_at": _iso(started_at),
        "finished_at": _iso(finished_at),
        "exit_code": returncode,
        "status": status,
        "error_reason": err[:1000],
        "failure_kind": failure_kind,
        "urls_discovered": urls_discovered,
        "urls_tested": urls_tested,
        "urls_excluded": urls_excluded,
        "auth_status": auth_status,
        "coverage_limitations": _dedupe(limitations)[:20],
        "retry_count": int(zap_exec.get("retry_count") or 0),
        "attempts": attempts[:5],
        "evidence_refs": evidence[:50],
    }
    return rec


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def write_record(out_dir: Path, record: dict) -> None:
    try:
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        (Path(out_dir) / FILE_NAME).write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
    except OSError:
        pass


def persist_for_run(out_dir: Path, run: Any, result: Any = None, *, error: str = "") -> dict | None:
    """Write the record for a finished worker run. Never raises (diagnostics only)."""
    try:
        from attestra.models import utcnow  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        utcnow = lambda: datetime.now(UTC)  # noqa: E731
    try:
        rec = build_record(
            module=str(getattr(run, "tool", "") or getattr(result, "tool", "") or ""),
            result=result,
            started_at=getattr(run, "started_at", None),
            finished_at=utcnow(),
            error=error,
            out_dir=out_dir,
        )
        rec["scan_run_id"] = getattr(run, "id", None)
        write_record(out_dir, rec)
        return rec
    except Exception:  # noqa: BLE001
        return None


def read_record(out_dir: Path) -> dict | None:
    try:
        doc = json.loads((Path(out_dir) / FILE_NAME).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def record_for_run(run: Any) -> dict:
    """Sidecar record when present, else one derived from the legacy ``ScanRun.status``."""
    rec = None
    try:
        from attestra import config

        rec = read_record(config.DATA_DIR / "raw" / f"scan-{run.id}")
    except Exception:  # noqa: BLE001
        rec = None
    legacy = _LEGACY_STATUS.get(str(getattr(run, "status", "") or "").lower(), INCONCLUSIVE)
    if rec is None:
        rec = {
            "schema": SCHEMA,
            "module": str(getattr(run, "tool", "") or ""),
            "status": legacy,
            "error_reason": _redact(str(getattr(run, "refuse_reason", "") or ""))[:1000],
            "coverage_limitations": [],
            "derived_from": "scan_run.status",
        }
    elif legacy in (FAILED, BLOCKED, SKIPPED) and rec.get("status") in (COMPLETED, PARTIAL, INCONCLUSIVE):
        # e.g. the import failed after a good scanner report: the run is not complete.
        rec = {**rec, "status": legacy, "error_reason": _redact(str(getattr(run, "refuse_reason", "") or rec.get("error_reason") or ""))[:1000]}
    rec.setdefault("scan_run_id", getattr(run, "id", None))
    return rec


def report_rows(runs: list[Any]) -> list[dict]:
    """Rows for the report's scanner-module table: every run that is NOT ``COMPLETED``."""
    rows = []
    seen: set[tuple[str, Any]] = set()
    for run in runs or []:  # newest first: only the latest run per (tool, target) counts
        key = (str(getattr(run, "tool", "") or ""), getattr(run, "asset_id", None))
        if key in seen:
            continue
        seen.add(key)
        try:
            rec = record_for_run(run)
        except Exception:  # noqa: BLE001
            continue
        status = str(rec.get("status") or "")
        if status == COMPLETED or status in (NOT_STARTED, RUNNING):
            continue
        reasons = list(rec.get("coverage_limitations") or [])
        if rec.get("error_reason"):
            reasons.insert(0, str(rec["error_reason"]))
        rows.append(
            {
                "scan_run_id": rec.get("scan_run_id"),
                "module": rec.get("module") or getattr(run, "tool", ""),
                "status": status,
                "status_label": STATE_LABELS.get(status, status.title()),
                "exit_code": rec.get("exit_code"),
                "retry_count": int(rec.get("retry_count") or 0),
                "urls_discovered": rec.get("urls_discovered"),
                "reason": "; ".join(_dedupe([_redact(r) for r in reasons]))[:600] or "—",
            }
        )
    return rows
