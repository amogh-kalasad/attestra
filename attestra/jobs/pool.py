"""Run several scan jobs at once in one worker process (``attestra worker --concurrency N``).

One main thread does the housekeeping (stale-job recovery, gate re-checks, due schedules),
claims jobs and keeps their heartbeats fresh. Each claimed job runs in its own thread with
its own database session. Claiming is atomic (see :func:`attestra.jobs.durable.claim_job`).

Ctrl+C stops the scanners that are running, removes their containers and puts those jobs
back in the queue, so the next ``attestra worker`` picks them up again. A second Ctrl+C
exits at once (stale heartbeats are recovered on the next start).

I-01/I-03 (WP4): every pass publishes worker load gauges (active jobs, saturation) and the
housekeeping pass runs the maintenance tick (:mod:`attestra.jobs.maintenance`), which is
off unless ``ATTESTRA_MAINTENANCE_ENABLED`` is set and throttles each task by its own
interval.
"""
# @lat: [[attack-surface-and-platform#Queue metrics and stuck jobs]]

from __future__ import annotations

import os
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.exc import OperationalError

from attestra import db
from attestra import observability as obs
from attestra.jobs import durable
from attestra.models import ScanRun

MAX_CONCURRENCY = 8
# Tools that share on-disk state between runs and must not run twice at the same time:
# nuclei containers all mount the same template cache folder and update it on start.
SERIAL_TOOLS = frozenset({"nuclei"})
HEARTBEAT_EVERY_S = 30.0
SHUTDOWN_JOIN_S = 90.0
# Stuck-job scan (I-02) is a Mongo query; do it at most this often from housekeeping.
STUCK_SCAN_EVERY_S = 60.0


def resolve_concurrency(value: int | str | None = None) -> int:
    """CLI flag, else ATTESTRA_WORKER_CONCURRENCY, else 2; clamped to 1..MAX_CONCURRENCY."""
    raw = value if value not in (None, "") else os.environ.get("ATTESTRA_WORKER_CONCURRENCY", "2")
    try:
        n = int(raw)
    except (TypeError, ValueError):
        n = 2
    return max(1, min(MAX_CONCURRENCY, n))


@dataclass
class _Active:
    job_id: int
    tool: str
    thread: threading.Thread
    kind: str = "scan"  # scan | automated | ai_draft
    execution_id: int | None = None


def heartbeat_path() -> Path:
    """DOCKER-009: file the worker touches every loop pass; ``attestra healthcheck`` reads its age."""
    import tempfile

    return Path(os.environ.get("ATTESTRA_WORKER_HEARTBEAT_FILE") or Path(tempfile.gettempdir()) / "attestra-worker.heartbeat")


def touch_heartbeat() -> None:
    try:
        heartbeat_path().touch()
    except OSError:
        pass


@dataclass
class WorkerPool:
    worker_id: str
    concurrency: int = 2
    poll: float = 2.0
    log: Callable[[str], None] = print
    # Test hook: replaces durable.run_one_job(s, job).
    run_job: Callable | None = None
    housekeeping: bool = True
    # Worker instance lock file: touched with every heartbeat pass so the web page can
    # tell an idle worker is alive. Stop file: written by the Stop Worker button.
    lock_file: Path | None = None
    stop_file: Path | None = None
    stop_event: threading.Event = field(default_factory=threading.Event)
    _active: dict[int, _Active] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _shutdown_ids: set[int] = field(default_factory=set)
    _last_heartbeat: float = 0.0
    _last_stuck_scan: float = 0.0

    # ------------------------------------------------------------------ main loop
    def run_forever(self) -> None:
        try:
            while not self.stop_event.is_set():
                if self._stop_requested():
                    self.log("worker stopping: Stop Worker was clicked on the web page")
                    break
                started = self.tick()
                self.stop_event.wait(0.2 if started else self.poll)
        except KeyboardInterrupt:
            self.log("worker stopping: stopping running scans (press Ctrl+C again to force)")
            self.shutdown()
            return
        self.shutdown()

    def install_signal_handlers(self) -> bool:
        """DOCKER-007: SIGTERM (ECS/Kubernetes/Compose stop) -> graceful stop, same path as Stop Worker.

        The main loop sees ``stop_event`` and runs :meth:`shutdown`, which cancels running scans,
        waits up to ``SHUTDOWN_JOIN_S`` and puts unfinished jobs back in the queue.
        """
        import signal

        if threading.current_thread() is not threading.main_thread():
            return False

        def _on_term(signum, _frame):
            self.log(f"worker stopping: received signal {signum}")
            self.stop_event.set()

        signal.signal(signal.SIGTERM, _on_term)
        return True

    def tick(self) -> int:
        """One pass: reap, housekeeping, heartbeats, claim up to free slots. Returns jobs started."""
        touch_heartbeat()
        self._reap()
        if self.housekeeping:
            self._safe("housekeeping", self._housekeeping)
        self._heartbeat()
        started = 0
        while self.active_count() < self.concurrency and not self.stop_event.is_set():
            claimed = self._safe("claim", self._claim_one)
            if claimed:
                started += 1
                continue
            claimed_auto = self._safe("claim_auto", self._claim_automated)
            if claimed_auto:
                started += 1
                continue
            claimed_ai = self._safe("claim_ai_draft", self._claim_ai_draft)
            if not claimed_ai:
                break
            started += 1
        self._publish_load()
        return started

    def load_by_kind(self) -> dict[str, int]:
        """Live jobs per kind (scan / automated / ai_draft) for the I-01 gauges."""
        with self._lock:
            out: dict[str, int] = {"scan": 0, "automated": 0, "ai_draft": 0}
            for a in self._active.values():
                if a.thread.is_alive():
                    out[a.kind] = out.get(a.kind, 0) + 1
            return out

    def _publish_load(self) -> None:
        try:
            obs.record_worker_load(self.load_by_kind(), self.concurrency)
        except Exception:  # noqa: BLE001 - metrics never stop the worker
            pass

    def active_job_ids(self) -> list[int]:
        with self._lock:
            return [
                a.job_id
                for a in self._active.values()
                if a.thread.is_alive() and a.kind == "scan"
            ]

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for a in self._active.values() if a.thread.is_alive())

    def wait_idle(self, timeout: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self._reap()
            with self._lock:
                if not self._active:
                    return True
            time.sleep(0.05)
        return False

    # ------------------------------------------------------------------ steps
    def _housekeeping(self) -> None:
        from attestra import services
        from attestra.automated_vapt.core import orchestrator as orch

        with db.session() as s:
            durable.recover_interrupted_jobs(s, exclude_worker_id=self.worker_id)
            durable.resume_queued_jobs(s)
            try:
                orch.recover_stale_executions(s)
            except Exception:  # noqa: BLE001
                pass
            try:
                from attestra.ai_draft_runs import service as ai_runs

                ai_runs.recover_stale_runs(s)
            except Exception:  # noqa: BLE001
                pass
            services.enqueue_due_schedules(s, actor=f"worker:{self.worker_id}")
        self._safe("stuck_scan", self._scan_stuck)
        self._safe("maintenance", self._maintenance_tick)

    def _scan_stuck(self) -> None:
        """I-02: refresh the stuck-jobs gauge (throttled)."""
        now = time.monotonic()
        if now - self._last_stuck_scan < STUCK_SCAN_EVERY_S:
            return
        self._last_stuck_scan = now
        stuck = durable.stuck_jobs()
        if stuck:
            ids = ", ".join(str(r["job_id"]) for r in stuck[:10])
            self.log(f"{len(stuck)} job(s) look stuck (stale heartbeat): {ids}")

    def _maintenance_tick(self) -> None:
        """I-03: run due maintenance tasks (no-op unless maintenance is enabled)."""
        from attestra.jobs import maintenance

        maintenance.tick(log=self.log)

    def _heartbeat(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_heartbeat < HEARTBEAT_EVERY_S:
            return
        ids = self.active_job_ids()
        self._last_heartbeat = now
        self._touch_lock()
        if ids:
            self._safe("heartbeat", self._touch, ids)

    def _touch_lock(self) -> None:
        if self.lock_file is None:
            return
        try:
            os.utime(self.lock_file, None)
        except OSError:
            pass

    def _stop_requested(self) -> bool:
        if self.stop_file is None:
            return False
        try:
            if not self.stop_file.exists():
                return False
            self.stop_file.unlink(missing_ok=True)
        except OSError:
            pass
        return True

    def _touch(self, ids: list[int]) -> None:
        with db.session() as s:
            durable.touch_heartbeats(s, ids, self.worker_id)

    def _claim_one(self) -> bool:
        with self._lock:
            busy = {a.tool for a in self._active.values() if a.thread.is_alive() and a.kind == "scan"}
        exclude = sorted(busy & SERIAL_TOOLS)
        with db.session() as s:
            job = durable.claim_job(s, self.worker_id, exclude_tools=exclude)
            if job is None:
                return False
            job_id = job.id
            run = s.get(ScanRun, job.scan_run_id)
            tool = run.tool if run else ""
        # Claim committed (session closed) before the scan thread opens its own session.
        thr = threading.Thread(target=self._run, args=(job_id,), name=f"attestra-job-{job_id}", daemon=True)
        with self._lock:
            self._active[job_id] = _Active(job_id=job_id, tool=tool, thread=thr, kind="scan")
        self.log(
            f"job {job_id} started ({tool or 'unknown tool'}); "
            f"running {self.active_count() + 1}/{self.concurrency}"
        )
        thr.start()
        return True

    def _claim_automated(self) -> bool:
        """Claim one QUEUED Elite automated execution and run it off the HTTP request."""
        from attestra import config
        from attestra.automated_vapt.core import orchestrator as orch

        if not getattr(config, "AUTOMATED_VAPT_ENABLED", False):
            return False
        with self._lock:
            if any(a.kind == "automated" and a.thread.is_alive() for a in self._active.values()):
                return False
        with db.session() as s:
            ex = orch.claim_queued_execution(s, worker_id=self.worker_id)
            if ex is None:
                return False
            xid = ex.id
            actor = ex.requested_by or f"worker:{self.worker_id}"
        key = -xid
        thr = threading.Thread(
            target=self._run_automated,
            args=(xid, actor),
            name=f"attestra-auto-{xid}",
            daemon=True,
        )
        with self._lock:
            self._active[key] = _Active(
                job_id=key, tool="automated_vapt", thread=thr, kind="automated", execution_id=xid
            )
        self.log(
            f"automated execution {xid} claimed; running {self.active_count() + 1}/{self.concurrency}"
        )
        thr.start()
        return True

    def _run_automated(self, execution_id: int, actor: str) -> None:
        from attestra.automated_vapt.core import orchestrator as orch

        try:
            with db.session() as s:
                orch.run_execution(
                    s,
                    execution_id,
                    actor=actor,
                    principal=None,
                    already_running=True,
                )
        except Exception as exc:  # noqa: BLE001
            tb = traceback.format_exc()
            self.log(f"automated execution {execution_id} crashed: {exc}\n{tb}")
            self._safe("fail_auto", self._fail_automated, execution_id, str(exc))

    def _fail_automated(self, execution_id: int, error: str) -> None:
        from attestra.automated_vapt.core import execution_manager as exec_mgr
        from attestra.models import AutomatedTestExecution

        with db.session() as s:
            ex = s.get(AutomatedTestExecution, execution_id)
            if ex is not None and ex.status == "RUNNING":
                exec_mgr.transition(ex, "FAILED", error=f"worker error: {error}"[:500])

    def _claim_ai_draft(self) -> bool:
        """Claim one QUEUED AI draft run and generate narratives off the HTTP request.

        Always polls the queue: AI may be enabled per-tenant via Mongo even when the
        process-wide env flag is off.
        """
        from attestra.ai_draft_runs import service as ai_runs

        with self._lock:
            # At most one AI draft run per worker so scanners stay responsive.
            if any(a.kind == "ai_draft" and a.thread.is_alive() for a in self._active.values()):
                return False
        with db.session() as s:
            run = ai_runs.claim_queued_run(s, worker_id=self.worker_id)
            if run is None:
                return False
            rid = run.id
        # Negative keys below automated (-xid); offset further to avoid collisions.
        key = -(1_000_000 + rid)
        thr = threading.Thread(
            target=self._run_ai_draft,
            args=(rid,),
            name=f"attestra-ai-draft-{rid}",
            daemon=True,
        )
        with self._lock:
            self._active[key] = _Active(
                job_id=key, tool="ai_draft", thread=thr, kind="ai_draft", execution_id=rid
            )
        self.log(
            f"AI draft run {rid} claimed; running {self.active_count() + 1}/{self.concurrency}"
        )
        thr.start()
        return True

    def _run_ai_draft(self, run_id: int) -> None:
        from attestra.ai_draft_runs.runner import run_claimed
        from attestra.models import AiDraftRun

        try:
            with db.session() as s:
                run = s.get(AiDraftRun, run_id)
                if run is None or run.status != "RUNNING":
                    return
                run_claimed(s, run, worker_id=self.worker_id)
        except Exception as exc:  # noqa: BLE001
            tb = traceback.format_exc()
            self.log(f"AI draft run {run_id} crashed: {exc}\n{tb}")
            self._safe("fail_ai_draft", self._fail_ai_draft, run_id, str(exc))

    def _fail_ai_draft(self, run_id: int, error: str) -> None:
        from attestra.ai_draft_runs import service as ai_runs
        from attestra.models import AiDraftRun

        with db.session() as s:
            run = s.get(AiDraftRun, run_id)
            if run is not None and run.status == "RUNNING":
                ai_runs.transition(run, "FAILED", error=f"worker error: {error}"[:500])

    def _run(self, job_id: int) -> None:
        runner = self.run_job or durable.run_one_job
        try:
            with db.session() as s:
                job = durable.get_job(s, job_id)
                if job is None or job.status != "running" or job.worker_id != self.worker_id:
                    return
                runner(s, job)
        except Exception as exc:  # noqa: BLE001 - one broken job must not stop the other threads
            self.log(f"job {job_id} crashed: {exc}\n{traceback.format_exc()}")
            self._safe("fail", self._fail_crashed, job_id, str(exc))

    def _fail_crashed(self, job_id: int, error: str) -> None:
        with db.session() as s:
            job = durable.get_job(s, job_id)
            if job is not None and job.status == "running":
                durable.fail_job(s, job, f"worker error: {error}")
                run = s.get(ScanRun, job.scan_run_id)
                if run is not None and job.status == "failed":
                    run.status = "failed"
                    run.refuse_reason = f"worker error: {error}"[:500]
                elif run is not None:
                    run.status = "queued"

    def _reap(self) -> None:
        with self._lock:
            done_items = [(jid, a) for jid, a in self._active.items() if not a.thread.is_alive()]
            for jid, _a in done_items:
                self._active.pop(jid, None)
        for jid, a in done_items:
            if jid in self._shutdown_ids:
                self._safe("requeue", self._requeue_after_shutdown, jid, a)
            else:
                if a.kind == "automated":
                    label = f"automated execution {a.execution_id}"
                elif a.kind == "ai_draft":
                    label = f"AI draft run {a.execution_id}"
                else:
                    label = f"job {jid}"
                self.log(f"{label} finished")

    def _requeue_after_shutdown(self, job_id: int, active: _Active | None = None) -> None:
        """A scan/automated/AI draft run stopped by Ctrl+C goes back to the queue."""
        self._shutdown_ids.discard(job_id)
        if active is not None and active.kind == "automated" and active.execution_id:
            from attestra.models import AutomatedTestExecution

            with db.session() as s:
                ex = s.get(AutomatedTestExecution, active.execution_id)
                if ex is not None and ex.status == "RUNNING":
                    ex.status = "QUEUED"
                    ex.started_at = None
                    ex.ended_at = None
                    ex.error = "re-queued after worker stop"
                    self.log(f"automated execution {active.execution_id} put back in the queue")
            return
        if active is not None and active.kind == "ai_draft" and active.execution_id:
            from attestra.models import AiDraftRun

            with db.session() as s:
                run = s.get(AiDraftRun, active.execution_id)
                if run is not None and run.status == "RUNNING":
                    run.status = "QUEUED"
                    run.started_at = None
                    run.ended_at = None
                    run.cancel_requested = False
                    run.error = "re-queued after worker stop"
                    self.log(f"AI draft run {active.execution_id} put back in the queue")
            return
        with db.session() as s:
            job = durable.get_job(s, job_id)
            if job is None or job.cancel_requested:
                return
            if job.status in ("cancelled", "running"):
                job.status = "queued"
                job.worker_id = ""
                run = s.get(ScanRun, job.scan_run_id)
                if run is not None and run.status in ("cancelled", "running"):
                    run.status = "queued"
                    run.ended_at = None
                self.log(f"job {job_id} put back in the queue")

    def shutdown(self) -> None:
        self.stop_event.set()
        with self._lock:
            actives = list(self._active.values())
        for a in actives:
            if not a.thread.is_alive():
                continue
            self._shutdown_ids.add(a.job_id)
            if a.kind == "scan":
                durable.signal_job_cancel(a.job_id)
        try:
            deadline = time.monotonic() + SHUTDOWN_JOIN_S
            while self.active_count() and time.monotonic() < deadline:
                time.sleep(0.2)
        except KeyboardInterrupt:
            self.log("forced stop: running jobs will be recovered on the next start")
            return
        self._reap()
        left = self.active_count()
        if left:
            self.log(f"{left} job(s) still stopping; they will be recovered on the next start")

    def _safe(self, what: str, fn, *args):
        try:
            return fn(*args)
        except OperationalError as exc:  # e.g. SQLite busy: try again on the next pass
            self.log(f"{what}: database busy, retrying ({exc.__class__.__name__})")
        except Exception as exc:  # noqa: BLE001 - keep the worker alive
            self.log(f"{what} failed: {exc}")
        return None
