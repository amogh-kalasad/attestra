"""Tests for durable job queue: enqueue/claim/complete, stale heartbeat recovery, resume."""
from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

from types import SimpleNamespace

from attestra.jobs.durable import (
    claim_job,
    complete_job,
    enqueue,
    recover_interrupted_jobs,
    replace_path_with_uri_sidecar,
    resume_queued_jobs,
)


def test_replace_path_with_uri_sidecar_when_file_not_writable(tmp_path: Path):
    # @lat: [[architecture#Evidence integrity]]
    report = tmp_path / "zap-report.json"
    report.write_text('{"zap": true}', encoding="utf-8")
    os.chmod(report, 0o444)
    os.chmod(tmp_path, 0o777)
    replace_path_with_uri_sidecar(report, "s3://attestra-prod-s3/tenants/2/raw/abcd_zap-report.json")
    assert report.read_text(encoding="utf-8") == "s3://attestra-prod-s3/tenants/2/raw/abcd_zap-report.json"


def test_raw_upload_companions_all_scanner_logs(tmp_path: Path):
    # @lat: [[architecture#Evidence integrity]]
    from attestra.jobs.durable import _raw_upload_companions

    primary = tmp_path / "zap-report.json"
    primary.write_text("{}", encoding="utf-8")
    (tmp_path / "checks.json").write_text('{"checks":[]}', encoding="utf-8")
    (tmp_path / "crawl-summary.json").write_text("{}", encoding="utf-8")
    (tmp_path / "zap-output.log").write_text("ok", encoding="utf-8")
    (tmp_path / "nuclei-stderr.log").write_text("warn", encoding="utf-8")
    (tmp_path / "hosts.txt").write_text("a.example\n", encoding="utf-8")
    (tmp_path / "noise.bin").write_bytes(b"\x00\x01")
    # Already a URI sidecar — must be skipped.
    (tmp_path / "old-sidecar.log").write_text(
        "s3://attestra-prod-s3/tenants/1/raw/dead_old-sidecar.log", encoding="utf-8"
    )

    names = {p.name for p in _raw_upload_companions(primary)}
    assert names == {
        "checks.json",
        "crawl-summary.json",
        "zap-output.log",
        "nuclei-stderr.log",
        "hosts.txt",
    }


def test_maybe_upload_raw_artifact_puts_primary_and_companions(tmp_path: Path, monkeypatch):
    # @lat: [[architecture#Evidence integrity]]
    import hashlib

    from attestra.jobs import durable as durable_mod

    primary = tmp_path / "webcheck.json"
    body = b'{"findings":[]}'
    primary.write_bytes(body)
    (tmp_path / "webcheck-tool.log").write_text("done", encoding="utf-8")
    sha = hashlib.sha256(body).hexdigest()

    puts: list[tuple[str, bytes]] = []

    class _Store:
        def put(self, key, data):
            puts.append((key, data))
            return f"s3://attestra-prod-s3/{key}"

        def get(self, uri):
            key = uri.split("attestra-prod-s3/", 1)[-1]
            for k, d in puts:
                if k == key:
                    return d
            raise FileNotFoundError(uri)

    monkeypatch.setattr(durable_mod.config, "RAW_UPLOAD", True)
    monkeypatch.setattr("attestra.storage.get_storage", lambda: _Store())
    monkeypatch.setattr(
        "attestra.subscriptions.entitlements.tenant_for_engagement",
        lambda _eid: 7,
    )

    run = SimpleNamespace(engagement_id=1, id=99)
    durable_mod._maybe_upload_raw_artifact(None, run, primary, sha)

    assert primary.read_text(encoding="utf-8").startswith("s3://")
    assert (tmp_path / "webcheck-tool.log").read_text(encoding="utf-8").startswith("s3://")
    assert any(k.endswith("_webcheck.json") for k, _ in puts)
    assert any(k.endswith("_webcheck-tool.log") for k, _ in puts)


# ---------------------------------------------------------------- enqueue / claim / complete


def test_enqueue_creates_queued_job(engagement):
    from sqlalchemy import select

    from attestra import db
    from attestra.models import Asset, ScanRun

    with db.session() as s:
        asset = s.scalars(
            select(Asset).where(Asset.engagement_id == engagement, Asset.kind == "repo")
        ).first()
        asset_id = asset.id
        run = ScanRun(
            engagement_id=engagement,
            asset_id=asset_id,
            tool="trivy",
            profile="baseline",
            status="queued",
            requested_by="tester",
        )
        s.add(run)
        s.flush()
        job = enqueue(s, run.id)
        job_id = job.id
        assert job.status == "queued"

    with db.session() as s:
        from attestra.models import Job
        j = s.get(Job, job_id)
        assert j is not None
        assert j.status == "queued"


def test_claim_job_transitions_to_running(engagement):
    from sqlalchemy import select

    from attestra import db
    from attestra.models import Asset, ScanRun

    with db.session() as s:
        asset = s.scalars(
            select(Asset).where(Asset.engagement_id == engagement, Asset.kind == "repo")
        ).first()
        asset_id = asset.id
        run = ScanRun(
            engagement_id=engagement,
            asset_id=asset_id,
            tool="trivy",
            profile="baseline",
            status="queued",
            requested_by="tester",
        )
        s.add(run)
        s.flush()
        job = enqueue(s, run.id)
        job_id = job.id

    with db.session() as s:
        claimed = claim_job(s, "test-worker")
        assert claimed is not None
        assert claimed.id == job_id
        assert claimed.status == "running"
        assert claimed.worker_id == "test-worker"


def test_complete_job(engagement):
    from sqlalchemy import select

    from attestra import db
    from attestra.models import Asset, Job, ScanRun

    with db.session() as s:
        asset = s.scalars(
            select(Asset).where(Asset.engagement_id == engagement, Asset.kind == "repo")
        ).first()
        run = ScanRun(
            engagement_id=engagement,
            asset_id=asset.id,
            tool="trivy",
            profile="baseline",
            status="queued",
            requested_by="tester",
        )
        s.add(run)
        s.flush()
        job = enqueue(s, run.id)
        job_id = job.id

    with db.session() as s:
        j = claim_job(s, "worker-x")
        assert j is not None
        complete_job(s, j)
        assert j.status == "done"

    with db.session() as s:
        j = s.get(Job, job_id)
        assert j.status == "done"


# ---------------------------------------------------------------- stale heartbeat recovery


def test_recover_stale_heartbeat(engagement):
    from sqlalchemy import select

    from attestra import config, db
    from attestra.models import Asset, Job, ScanRun, utcnow

    with db.session() as s:
        asset = s.scalars(
            select(Asset).where(Asset.engagement_id == engagement, Asset.kind == "repo")
        ).first()
        run = ScanRun(
            engagement_id=engagement,
            asset_id=asset.id,
            tool="trivy",
            profile="baseline",
            status="queued",
            requested_by="tester",
        )
        s.add(run)
        s.flush()
        job = enqueue(s, run.id)
        # Simulate a running job with a stale heartbeat
        job.status = "running"
        job.worker_id = "dead-worker"
        job.heartbeat_at = utcnow() - timedelta(seconds=config.JOB_STALE_HEARTBEAT_S + 10)
        s.flush()
        job_id = job.id

    with db.session() as s:
        recovered = recover_interrupted_jobs(s)
        assert recovered >= 1

    with db.session() as s:
        j = s.get(Job, job_id)
        assert j.status == "queued"


# ---------------------------------------------------------------- resume_queued_jobs refuses out-of-window


def test_resume_outside_window_refuses(engagement):
    """A queued job whose engagement window has passed is refused on resume."""
    import datetime

    from sqlalchemy import select

    from attestra import db
    from attestra.models import Asset, Engagement, ScanRun

    with db.session() as s:
        asset = s.scalars(
            select(Asset).where(Asset.engagement_id == engagement, Asset.kind == "repo")
        ).first()
        run = ScanRun(
            engagement_id=engagement,
            asset_id=asset.id,
            tool="trivy",
            profile="baseline",
            status="queued",
            requested_by="tester",
        )
        s.add(run)
        s.flush()
        enqueue(s, run.id)
        run_id = run.id

        # Move window to the past
        eng = s.get(Engagement, engagement)
        eng.window_end = datetime.date.today() - datetime.timedelta(days=1)
        s.flush()

    with db.session() as s:
        refused = resume_queued_jobs(s)
        assert refused >= 1

    with db.session() as s:
        r = s.get(ScanRun, run_id)
        assert r.status == "refused"
