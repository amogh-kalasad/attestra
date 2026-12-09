"""Durable MongoDB-backed job queue for ScanRuns."""
# @lat: [[attack-surface-and-platform#Queue metrics and stuck jobs]]

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from attestra import audit, config, services
from attestra import observability as obs
from attestra.models import Job, ScanRun, utcnow
from attestra.runner.authorization import scope_for_engagement
from attestra.runner.gate import GateError, check
from attestra.runner.scanners.registry import get_adapter

# engagement_id → Event set by kill switch so run_process exits quickly
_ENGAGEMENT_CANCEL: dict[int, threading.Event] = {}
# job_id → cancel Event for the in-flight run_one_job (single-scan cancel)
_ACTIVE_JOB_CANCEL: dict[int, threading.Event] = {}


def signal_engagement_cancel(engagement_id: int) -> None:
    ev = _ENGAGEMENT_CANCEL.setdefault(engagement_id, threading.Event())
    ev.set()


def clear_engagement_cancel(engagement_id: int) -> None:
    ev = _ENGAGEMENT_CANCEL.pop(engagement_id, None)
    if ev:
        ev.clear()


def cancel_event_for(engagement_id: int) -> threading.Event:
    return _ENGAGEMENT_CANCEL.setdefault(engagement_id, threading.Event())


def signal_job_cancel(job_id: int) -> None:
    """Stop an in-flight scanner for one job (sets its active cancel Event if any)."""
    ev = _ACTIVE_JOB_CANCEL.get(job_id)
    if ev is not None:
        ev.set()


def enqueue(s: Session, scan_run_id: int) -> Job:
    from attestra.persistence.mongo.adapters import mongo_enqueue_job
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    run = s.get(ScanRun, scan_run_id)
    doc = mongo_enqueue_job(scan_run_id, tool=(run.tool if run else ""))
    return MongoJob(doc)


def claim_job(s: Session, worker_id: str, *, exclude_tools: Iterable[str] = ()) -> Job | None:
    """Atomically claim the next queued job.

    The conditional update (``status == 'queued'``) is the lock: when two threads or
    processes pick the same document only one update matches, and the loser tries the next
    candidate. ``exclude_tools`` skips jobs for tools this worker is already running and
    must not run twice at once (shared template cache).
    """
    from attestra.persistence.mongo.adapters import mongo_claim_job
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    doc = mongo_claim_job(worker_id, exclude_tools=exclude_tools)
    if not doc:
        return None
    _safe_metric(obs.record_job_claimed, doc.get("tool") or "", queue_age_seconds(doc))
    return MongoJob(doc)


# ---------------------------------------------------------------- I-01 / I-02 helpers


def _safe_metric(fn, *args) -> None:
    """Metrics must never break the queue."""
    try:
        fn(*args)
    except Exception:  # noqa: BLE001
        pass


def _aware(dt):
    if dt is None:
        return None
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return None
    if not isinstance(dt, datetime):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def queue_age_seconds(doc: dict, *, now: datetime | None = None) -> float | None:
    """created/queued → claimed age for a job document, None when the doc has no enqueue time.

    Older job documents carry no enqueue timestamp; INT may add ``queued_at`` at enqueue
    (WIRING_WP4.md) and this starts reporting without further changes.
    """
    queued = _aware(doc.get("queued_at") or doc.get("created_at"))
    if queued is None:
        return None
    now = _aware(now) or datetime.now(UTC)
    return max(0.0, (now - queued).total_seconds())


def is_stuck(job: object, *, now: datetime | None = None, stale_s: int | None = None) -> bool:
    """I-02: a *running* job whose heartbeat is missing or older than ``JOB_STALE_HEARTBEAT_S``."""
    get = job.get if isinstance(job, dict) else (lambda k, d=None: getattr(job, k, d))
    if (get("status") or "") != "running":
        return False
    stale = int(stale_s if stale_s is not None else config.JOB_STALE_HEARTBEAT_S)
    hb = _aware(get("heartbeat_at"))
    if hb is None:
        return True
    now = _aware(now) or datetime.now(UTC)
    return (now - hb).total_seconds() > stale


def stuck_jobs(s: Session | None = None, *, now: datetime | None = None, stale_s: int | None = None) -> list[dict]:
    """Running jobs with a stale heartbeat (value-free rows for the UI badge and the gauge)."""
    from attestra.persistence.mongo.adapters import mongo_jobs_by_status

    now = _aware(now) or datetime.now(UTC)
    out: list[dict] = []
    for d in mongo_jobs_by_status("running"):
        if is_stuck(d, now=now, stale_s=stale_s):
            hb = _aware(d.get("heartbeat_at"))
            out.append(
                {
                    "job_id": int(d.get("id") or d.get("_id")),
                    "scan_run_id": int(d.get("scan_run_id") or 0),
                    "tool": d.get("tool") or "",
                    "worker_id": d.get("worker_id") or "",
                    "heartbeat_age_s": None if hb is None else round((now - hb).total_seconds(), 1),
                }
            )
    _safe_metric(obs.record_stuck_jobs, len(out))
    return out


def touch_heartbeats(s: Session, job_ids: Iterable[int], worker_id: str) -> int:
    """Refresh heartbeat_at for jobs this worker is running (long scans are not 'stale')."""
    ids = [int(j) for j in job_ids]
    if not ids:
        return 0
    from attestra.persistence.mongo.adapters import mongo_touch_heartbeats

    return mongo_touch_heartbeats(ids, worker_id)


class JobCancel(threading.Event):
    """Cancel flag for one job that also trips when its engagement is halted.

    Cancelling one scan must not stop the other scans of the same engagement that run
    in parallel, so each job gets its own flag instead of sharing the engagement Event.
    """

    def __init__(self, engagement_event: threading.Event):
        super().__init__()
        self._engagement_event = engagement_event

    def is_set(self) -> bool:  # type: ignore[override]
        return super().is_set() or self._engagement_event.is_set()


def mark_job_running(s: Session, job: Job) -> None:
    job.status = "running"
    job.heartbeat_at = utcnow()


def complete_job(s: Session, job: Job) -> None:
    from attestra.persistence.mongo.adapters import mongo_complete_job

    mongo_complete_job(job.id, worker_id=job.worker_id or "worker")
    job.status = "done"
    job.heartbeat_at = utcnow()


def fail_job(s: Session, job: Job, error: str, *, retry: bool = True) -> None:
    from attestra.persistence.mongo.adapters import mongo_fail_job

    doc = mongo_fail_job(job.id, error, retry=retry, worker_id=job.worker_id or "worker")
    if doc:
        if doc.get("status") == "queued":
            _safe_metric(obs.record_job_retry, getattr(job, "tool", "") or doc.get("tool") or "")
        job.status = doc["status"]
        job.error = doc.get("error") or ""
        job.worker_id = doc.get("worker_id") or ""


def request_cancel(s: Session, job_id: int) -> Job:
    from attestra.persistence.mongo.adapters import mongo_request_cancel
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    doc = mongo_request_cancel(job_id)  # LookupError when missing; audits job.cancel_requested
    signal_job_cancel(job_id)
    return MongoJob(doc)


def recover_interrupted_jobs(s: Session, *, exclude_worker_id: str | None = None) -> int:
    """Requeue jobs with stale heartbeats (never the ones ``exclude_worker_id`` is running)."""
    from attestra.persistence.mongo.adapters import mongo_recover_jobs

    return mongo_recover_jobs(exclude_worker_id=exclude_worker_id)


def resume_queued_jobs(s: Session, worker_id: str | None = None) -> int:
    """Re-check gate for queued jobs; refuse those outside the window."""
    n = 0
    for job in queued_jobs(s):
        run = s.get(ScanRun, job.scan_run_id)
        if not run:
            continue
        try:
            check(s, run.engagement_id, run.asset_id, tool=run.tool, profile=run.profile, actor=run.requested_by)
        except GateError as exc:
            run.status = "refused"
            run.refuse_reason = exc.reason
            job.status = "failed"
            job.error = exc.reason
            n += 1
    return n


def _refund_unstarted(s: Session, run: ScanRun, reason: str) -> None:
    """Never-started run refused for subscription reasons: pre-start refund per credit policy."""
    try:
        from attestra.credits.service import refund_unstarted_run
        from attestra.subscriptions.entitlements import tenant_for_engagement

        tid = tenant_for_engagement(run.engagement_id)
        if tid is not None:
            refund_unstarted_run(s, tid, scan_run_id=run.id, engagement_id=run.engagement_id,
                                 actor="system", note=f"Refund: run not started ({reason[:120]})")
    except Exception:  # noqa: BLE001 - refund is best effort; ledger keeps the debit for review
        logging.getLogger("attestra.jobs").warning("pre-start refund failed for run %s", run.id, exc_info=True)


def run_one_job(s: Session, job: Job, *, cancel: threading.Event | None = None) -> None:
    """Execute adapter → hash raw → import → complete (or quarantine/fail).

    I-01: wraps :func:`_run_one_job` with duration / outcome metrics (never raises from
    the metrics path; the job outcome is unchanged).
    """
    start = time.perf_counter()
    try:
        _run_one_job(s, job, cancel=cancel)
    finally:
        tool = getattr(job, "tool", "") or ""
        status = str(getattr(job, "status", "") or "unknown")
        outcome = {"done": "done", "queued": "requeued"}.get(status, status)
        _safe_metric(obs.record_job_finished, tool, outcome, time.perf_counter() - start)


def _run_one_job(s: Session, job: Job, *, cancel: threading.Event | None = None) -> None:
    run = s.get(ScanRun, job.scan_run_id)
    if not run:
        fail_job(s, job, "scan_run missing", retry=False)
        return
    if job.cancel_requested:
        run.status = "cancelled"
        job.status = "cancelled"
        return

    try:
        target = check(
            s, run.engagement_id, run.asset_id, tool=run.tool, profile=run.profile, actor=run.requested_by
        )
    except GateError as exc:
        run.status = "refused"
        run.refuse_reason = exc.reason
        fail_job(s, job, exc.reason, retry=False)
        if str(exc.reason).startswith("subscription:"):
            _refund_unstarted(s, run, exc.reason)
        return

    run.status = "running"
    run.started_at = utcnow()
    job.heartbeat_at = utcnow()
    # Commit before the scanner starts: the page shows "Running", and the database is not
    # held write-locked (SQLite) for the minutes a scan takes.
    s.commit()
    adapter = get_adapter(run.tool)
    out_dir = config.DATA_DIR / "raw" / f"scan-{run.id}"
    cancel = cancel or JobCancel(cancel_event_for(run.engagement_id))
    _ACTIVE_JOB_CANCEL[job.id] = cancel
    if job.cancel_requested:
        cancel.set()

    asset = run.asset
    kwargs = {"out_dir": out_dir, "cancel": cancel, "profile": run.profile}
    if run.tool in ("zap", "nuclei"):
        # Crawl settings: typed path + Extra Start URLs + crawl minutes (same host, in scope).
        from attestra.runner.crawl import scan_kwargs as _crawl_scan_kwargs

        kwargs.update(_crawl_scan_kwargs(s, run, target, asset))

    # Authenticated scanning (auth-web): prepare per-tool session injection when a
    # credential profile was chosen for this run. Secrets live in a per-scan temp dir
    # OUTSIDE data/raw (mounted read-only) and are deleted in the finally below.
    plan = None
    if getattr(run, "auth_profile_id", None) and run.tool in ("zap", "nuclei"):
        from attestra.runner.dns_pin import PinnedTarget

        if not config.AUTH_WEB_ENABLED:
            _fail_run(
                s,
                run,
                job,
                "this scan selected an authentication profile, but authenticated testing is off. "
                "Set ATTESTRA_AUTH_WEB_ENABLED=true in .env and restart the worker, then re-queue.",
            )
            return
        from attestra.auth_web import scan_auth

        target_url = f"{target.scheme}://{target.host_header}/" if isinstance(target, PinnedTarget) else str(target)
        try:
            plan = scan_auth.prepare_for_run(s, run, out_dir, tool=run.tool, target_url=target_url)
        except scan_auth.ScanAuthError as exc:
            _fail_run(s, run, job, f"authenticated scan setup failed: {exc}")
            return
        except Exception as exc:  # noqa: BLE001 - never leak a secret in the message
            _fail_run(s, run, job, f"authenticated scan setup failed: {type(exc).__name__}")
            return
        try:
            _apply_auth_plan(s, run, plan, kwargs)
        except BaseException:
            plan.cleanup()
            raise
    # Live tee: worker logger + raw/scan-{id}/live.log for compose logs and UI poll.
    from attestra.runner.scan_log import scan_log_context

    redact_vals = tuple(kwargs.get("redact_values") or ())
    try:
        with scan_log_context(
            scan_run_id=run.id,
            tool=run.tool,
            out_dir=out_dir,
            redact_values=redact_vals,
        ):
            if run.tool == "nuclei":
                result = adapter.scan(target, intrusive_allowed=bool(asset.intrusive_allowed), **kwargs)  # type: ignore[call-arg]
            elif run.tool in ("zap", "webcheck"):
                scope = scope_for_engagement(s, run.engagement_id)
                result = adapter.scan(target, scope=scope, **kwargs)  # type: ignore[call-arg]
            else:
                result = adapter.scan(target, **kwargs)
    except Exception as exc:  # noqa: BLE001 - a broken scanner run must not stop the worker
        _persist_execution(out_dir, run, None, error=f"{run.tool} could not run: {exc}")
        _fail_run(s, run, job, f"{run.tool} could not run: {exc}")
        return
    finally:
        _ACTIVE_JOB_CANCEL.pop(job.id, None)
        # Delete the auth secret dir whether the scan succeeded, failed, timed out, was
        # cancelled or stopped by Ctrl+C / Stop Worker (the scanner process is gone by now).
        if plan is not None:
            plan.cleanup()

    # L-02: adapter + tool version in result.extra for every adapter, including the ones
    # that override scan() (webcheck). INT persists it on the ScanRun (WIRING_WP4.md).
    stamp = getattr(adapter, "stamp_result", None)
    if callable(stamp):
        try:
            stamp(result)
        except Exception:  # noqa: BLE001 - metadata only
            pass

    # Phase 3 (4.2): per-module execution state + coverage record (scan-execution.json).
    _persist_execution(out_dir, run, result)

    # Mid-scan session guard outcome (auth-loss / re-login) → redacted ScanRun.auth_note so
    # checklist and reports never present post-loss coverage as authenticated.
    if plan is not None and isinstance(result.extra, dict) and result.extra.get("auth"):
        from attestra.auth_web import session_guard as sg

        run.auth_note = sg.auth_note_after_scan(run.auth_note, result.extra)

    if result.extra.get("cancelled") or job.cancel_requested:
        run.status = "cancelled"
        job.status = "cancelled"
        run.ended_at = utcnow()
        return

    if result.error:
        _fail_run(s, run, job, result.error)
        return

    if result.quarantine:
        run.status = "quarantined"
        run.refuse_reason = result.quarantine_reason
        run.ended_at = utcnow()
        audit.record(s, run.requested_by, "scan.quarantined", "scan_run", run.id, reason=result.quarantine_reason)
        fail_job(s, job, result.quarantine_reason, retry=False)
        return

    if not result.raw_path or not result.raw_path.exists():
        run.status = "failed"
        run.ended_at = utcnow()
        fail_job(s, job, "no raw output")
        return

    sha = _hash_file(result.raw_path)
    run.raw_artifact_uri = str(result.raw_path)
    run.raw_sha256 = sha
    run.tool_version = result.tool_version
    # L-02: adapter contract version (e.g. "zap/1+sdk1") from the adapter SDK.
    if hasattr(run, "adapter_version"):
        run.adapter_version = str((getattr(result, "extra", None) or {}).get("adapter_version") or "")[:100]
    run.image_digest = result.image_digest
    # C5: persist pass/fail check list from the scanner when present.
    check_rows = result.extra.get("checks") if isinstance(result.extra, dict) else None
    if not check_rows and result.raw_path:
        try:
            from attestra import checks as checklib

            doc = json.loads(result.raw_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                if run.tool == "webcheck" or (result.import_tool or "") == "webcheck":
                    check_rows = checklib.checks_from_webcheck_report(doc)
                elif run.tool == "zap":
                    check_rows = checklib.zap_checks_from_report(result.raw_path.read_bytes())
        except Exception:
            check_rows = None
    if check_rows:
        run.checks_json = json.dumps({"checks": check_rows})
        try:
            from attestra.checks import write_checks_sidecar

            write_checks_sidecar(result.raw_path, check_rows)
        except OSError:
            pass
    data = result.raw_path.read_bytes()
    try:
        imp = services.import_results(
            s,
            run.engagement_id,
            tool=result.import_tool or run.tool,
            filename=result.raw_path.name,
            data=data,
            actor=run.requested_by,
            default_asset_id=run.asset_id,
        )
        run.import_run_id = imp.id
        if getattr(imp, "notes_json", ""):
            run.notes_json = imp.notes_json
        run.status = "done"
        run.ended_at = utcnow()
        complete_job(s, job)
        # After import success: optional durable put of primary raw (+ known logs).
        try:
            _maybe_upload_raw_artifact(s, run, result.raw_path, sha)
        except Exception:
            logging.getLogger("attestra.jobs.durable").exception(
                "raw upload soft-fail scan_run=%s", run.id
            )
        from attestra.webhooks.service import safe_emit_scan

        safe_emit_scan(s, run, "scan.finished", actor=run.requested_by)
        # Auto-save a draft technical report so Super Admin / staff can start QA
        # without a manual Generate click after the worker finishes.
        try:
            from attestra.reports.auto_draft import ensure_draft_technical_report

            ensure_draft_technical_report(
                s,
                run.engagement_id,
                actor=run.requested_by or "system",
                user_id=None,
            )
        except Exception:
            pass
    except Exception as exc:
        run.status = "failed"
        run.ended_at = utcnow()
        run.refuse_reason = f"import failed: {exc}"[:500]
        fail_job(s, job, str(exc))


def _apply_auth_plan(s: Session, run: ScanRun, plan, kwargs: dict) -> None:
    run.authenticated = bool(plan.authenticated)
    run.auth_note = (plan.note or "")[:500]
    if plan.authenticated:
        audit.record(
            s,
            run.requested_by,
            "scan.authenticated",
            "scan_run",
            run.id,
            auth_profile_id=plan.profile_id,
            method=plan.method,
            role=plan.role_name,
            injected=plan.injected_names,
        )
        kwargs.update(plan.zap_kwargs() if run.tool == "zap" else plan.nuclei_kwargs())
    s.commit()


def active_scan_run_ids(s: Session) -> set[int]:
    """ScanRun ids whose job is running with a fresh heartbeat (another live worker)."""
    cutoff = utcnow() - timedelta(seconds=config.JOB_STALE_HEARTBEAT_S)
    from attestra.persistence.mongo.adapters import mongo_fresh_running

    return {int(d["scan_run_id"]) for d in mongo_fresh_running(cutoff)}


def sweep_auth_secrets(s: Session) -> list[str]:
    """Worker start: delete auth secret files left by earlier runs (never for live scans)."""
    from attestra.auth_web import scan_auth

    return scan_auth.sweep_leftover_secrets(config.DATA_DIR / "raw", active_run_ids=active_scan_run_ids(s))


def _persist_execution(out_dir: Path, run: ScanRun, result, *, error: str = "") -> None:
    """Write scan-execution.json (status, exit code, retries, coverage). Never raises."""
    try:
        from attestra.runner import scan_execution

        scan_execution.persist_for_run(out_dir, run, result, error=error)
    except Exception:  # noqa: BLE001 - diagnostics only
        pass


def _fail_run(s: Session, run: ScanRun, job: Job, error: str) -> None:
    """Scanner did not produce a usable report: fail the run (no retry) and show why."""
    run.status = "failed"
    run.ended_at = utcnow()
    run.refuse_reason = error[:500]
    audit.record(s, run.requested_by, "scan.failed", "scan_run", run.id, error=error[:500])
    fail_job(s, job, error, retry=False)


def _hash_file(path: Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def replace_path_with_uri_sidecar(path: Path, uri: str) -> None:
    """Replace a scanner report with a URI sidecar (all tools). See storage.resolve."""
    from attestra.storage.resolve import write_uri_sidecar

    write_uri_sidecar(path, uri)


def _raw_upload_companions(raw_path: Path) -> list[Path]:
    """Extra files next to the primary report to upload for any scanner tool.

    Covers ZAP/Nuclei/testssl/Naabu/webcheck/AASI and recon tools: known
    sidecars (checks, crawl/summary, targets) plus tool logs. The primary
    ``raw_path`` is uploaded separately; already-URI sidecars are skipped.
    """
    from attestra.storage.resolve import parse_sidecar_uri

    parent = raw_path.parent
    out: list[Path] = []
    seen: set[Path] = set()
    exact = {
        "checks.json",
        "summary.json",
        "crawl-summary.json",
        "targets.txt",
        "hosts.txt",
        "live.log",
    }

    def _add(p: Path) -> None:
        try:
            rp = p.resolve()
        except OSError:
            rp = p
        if rp in seen or not p.is_file() or p == raw_path:
            return
        # Skip files that are already URI sidecars.
        try:
            if parse_sidecar_uri(p.read_bytes()) is not None:
                return
        except OSError:
            return
        seen.add(rp)
        out.append(p)

    for name in exact:
        _add(parent / name)
    try:
        for p in parent.iterdir():
            if not p.is_file() or p == raw_path:
                continue
            name = p.name.lower()
            if name.startswith("."):
                continue
            if name in exact:
                _add(p)
                continue
            # Tool logs from any adapter (zap-output.log, nuclei-stderr.log, …).
            if name.endswith(("-stderr.log", "-stdout.log", "-tool.log", "-output.log", ".log")):
                _add(p)
    except OSError:
        pass
    return out


def _maybe_upload_raw_artifact(s: Session, run: ScanRun, raw_path: Path, sha: str) -> None:
    """When ATTESTRA_RAW_UPLOAD=1, put primary raw to storage, verify, then write sidecar.

    Applies to every durable scanner job (ZAP, Nuclei, testssl, Naabu, webcheck, …):
    ``run.raw_artifact_uri`` stays a filesystem path (KD-9). After verify, the file
    content becomes the ``s3://`` / ``mongo://`` URI text so dual-read follows it.
    Companions (checks, summaries, tool logs) upload the same way.
    """
    if not getattr(config, "RAW_UPLOAD", False):
        return
    from attestra.storage import get_storage
    from attestra.storage.local import LocalStorage
    from attestra.storage.resolve import parse_sidecar_uri, write_uri_sidecar
    from attestra.subscriptions.entitlements import tenant_for_engagement

    store = get_storage()
    if isinstance(store, LocalStorage):
        return
    tenant_id = int(tenant_for_engagement(run.engagement_id))
    log = logging.getLogger("attestra.jobs.durable")

    def _put_and_sidecar(path: Path, expected_sha: str | None) -> bool:
        if not path.is_file():
            return False
        data = path.read_bytes()
        # Already a tiny URI sidecar — nothing to upload.
        if parse_sidecar_uri(data) is not None:
            return True
        actual = hashlib.sha256(data).hexdigest()
        if expected_sha and actual != expected_sha:
            log.warning("raw upload skipped hash mismatch path=%s", path)
            return False
        if expected_sha:
            key = f"tenants/{tenant_id}/raw/{expected_sha[:16]}_{path.name}"
        else:
            key = f"tenants/{tenant_id}/raw/{actual[:16]}_{path.name}"
        uri = store.put(key, data)
        fetched = store.get(uri)
        if hashlib.sha256(fetched).hexdigest() != actual:
            log.error("raw upload verify failed uri=%s", uri)
            return False
        # Replace primary bytes with URI sidecar; path string on the run stays the same.
        write_uri_sidecar(path, uri)
        if getattr(config, "RAW_PRUNE_LOCAL", False):
            # Sidecar already replaced payload; prune flag is reserved for future
            # companion cleanup (primary must remain as the URI pointer).
            pass
        return True

    if not _put_and_sidecar(raw_path, sha):
        return
    for companion in _raw_upload_companions(raw_path):
        try:
            _put_and_sidecar(companion, None)
        except Exception:
            log.exception("raw companion upload soft-fail path=%s", companion)


def new_worker_id() -> str:
    return f"worker-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------- backend-neutral job lookups (mongofull M1)
def get_job(s: Session, job_id: int):
    """Job by id (MongoJob write-through proxy)."""
    from attestra.persistence.mongo.adapters import mongo_get_job
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    doc = mongo_get_job(job_id)
    return MongoJob(doc) if doc else None


def job_for_scan_run(s: Session, scan_run_id: int):
    from attestra.persistence.mongo.adapters import mongo_job_for_scan_run
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    doc = mongo_job_for_scan_run(scan_run_id)
    return MongoJob(doc) if doc else None


def jobs_for_engagement(s: Session, engagement_id: int) -> list:
    from attestra.persistence.mongo.adapters import mongo_jobs_for_scan_runs
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    run_ids = list(s.scalars(select(ScanRun.id).where(ScanRun.engagement_id == engagement_id)))
    return [MongoJob(d) for d in mongo_jobs_for_scan_runs(run_ids)]


def queued_jobs(s: Session) -> list:
    from attestra.persistence.mongo.adapters import mongo_jobs_by_status
    from attestra.persistence.mongo.jobs_proxy import MongoJob

    return [MongoJob(d) for d in mongo_jobs_by_status("queued")]


def count_fresh_running(s: Session, cutoff) -> int:
    from attestra.persistence.mongo.adapters import mongo_fresh_running

    return len(mongo_fresh_running(cutoff))
