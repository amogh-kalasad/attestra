"""Stage 2 remediation: regression tests for audit findings fixed in application code."""

from __future__ import annotations

import signal

import pytest

COOKIE = "attestra_session"


def _login(c, username, password):
    return c.post("/login", data={"username": username, "password": password}, follow_redirects=False)


def _cookie_from(resp) -> str | None:
    raw = resp.headers.get("set-cookie", "")
    if f"{COOKIE}=" not in raw:
        return None
    return raw.split(f"{COOKIE}=")[1].split(";")[0].strip('"')


@pytest.fixture
def ui_client(fresh_db):
    from fastapi.testclient import TestClient

    from attestra import db
    from attestra.api import app
    from attestra.auth.keys import create_user

    with db.session() as s:
        create_user(s, username="alice", role="lead", password="correct-horse-1", display_name="Alice")
    with TestClient(app) as c:
        yield c


# @lat: [[tests#Production hardening#Login throttles failed attempts]]
def test_login_throttles_repeated_failures(ui_client):
    for _ in range(5):
        r = _login(ui_client, "alice", "wrong")
        assert r.status_code == 303 and _cookie_from(r) is None
    blocked = _login(ui_client, "alice", "correct-horse-1")  # even the right password is held back
    assert blocked.status_code == 303 and "retry-after" in blocked.headers
    assert _cookie_from(blocked) is None


def test_successful_logins_are_not_throttled(ui_client):
    for _ in range(10):
        r = _login(ui_client, "alice", "correct-horse-1")
        assert r.status_code == 303 and _cookie_from(r)


# @lat: [[tests#Production hardening#Logout revokes the session server-side]]
def test_secure_cookie_hsts_and_server_side_logout(ui_client, monkeypatch):
    from attestra.auth.session import read_session

    monkeypatch.setenv("ATTESTRA_COOKIE_SECURE", "1")
    r = _login(ui_client, "alice", "correct-horse-1")
    set_cookie = r.headers["set-cookie"].lower()
    assert "secure" in set_cookie and "httponly" in set_cookie and "max-age=" in set_cookie
    assert "max-age=31536000" in ui_client.get("/api/health").headers.get("strict-transport-security", "")
    token = _cookie_from(r)
    assert read_session(token) is not None
    ui_client.cookies.set(COOKIE, token)
    ui_client.post("/logout", data={"next": "/"}, follow_redirects=False)
    assert read_session(token) is None  # a copied cookie stops working after logout


def test_no_hsts_on_plain_http_dev(ui_client, monkeypatch):
    for var in ("ATTESTRA_COOKIE_SECURE", "ATTESTRA_PUBLIC_URL", "APP_ENV"):
        monkeypatch.delenv(var, raising=False)
    assert "strict-transport-security" not in ui_client.get("/api/health").headers


# @lat: [[tests#Production hardening#Oversized bodies are rejected early]]
def test_oversized_body_rejected_before_endpoint(client, monkeypatch):
    monkeypatch.setenv("ATTESTRA_MAX_REQUEST_BYTES", "2048")
    r = client.post("/api/catalog", content=b"x" * 5000, headers={"content-type": "application/octet-stream"})
    assert r.status_code == 413


def test_streamed_body_without_length_is_capped():
    import asyncio

    from attestra.api_security import BodySizeLimitMiddleware

    reached = {}

    async def app(scope, receive, send):
        while True:
            m = await receive()
            if not m.get("more_body"):
                break
        reached["yes"] = True

    sent = []
    chunks = [{"type": "http.request", "body": b"a" * 1500, "more_body": True} for _ in range(3)]

    async def receive():
        return chunks.pop(0) if chunks else {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        sent.append(m)

    asyncio.run(BodySizeLimitMiddleware(app, limit=2048)({"type": "http", "headers": []}, receive, send))
    assert sent[0]["status"] == 413 and "yes" not in reached


# @lat: [[tests#Production hardening#Readiness reflects MongoDB]]
def test_ready_and_request_id(client):
    r = client.get("/api/ready", headers={"X-Request-ID": "alb-trace-123"})
    assert r.status_code == 200 and r.json()["status"] == "ready"
    assert r.headers["x-request-id"] == "alb-trace-123"
    minted = client.get("/api/health", headers={"X-Request-ID": "bad id with spaces"}).headers["x-request-id"]
    assert minted != "bad id with spaces" and len(minted) == 32


def test_ready_returns_503_when_mongo_down(client, monkeypatch):
    import attestra.persistence.mongo.health as health

    def boom():
        raise RuntimeError("down")

    monkeypatch.setattr(health, "ping", boom)
    r = client.get("/api/ready")
    assert r.status_code == 503 and r.json()["status"] == "unavailable"


def test_json_logs_carry_request_id():
    import json
    import logging

    from attestra.api_security import REQUEST_ID
    from attestra.observability import JsonLogFormatter

    token = REQUEST_ID.set("rid-42")
    try:
        line = JsonLogFormatter().format(logging.LogRecord("x", logging.INFO, __file__, 1, "hello", (), None))
    finally:
        REQUEST_ID.reset(token)
    assert json.loads(line)["request_id"] == "rid-42"


def test_proxy_headers_trusted_only_from_configured_proxies(monkeypatch):
    from attestra.cli import serve_proxy_options

    monkeypatch.delenv("ATTESTRA_FORWARDED_ALLOW_IPS", raising=False)
    assert serve_proxy_options() == {"proxy_headers": True, "timeout_graceful_shutdown": 25}
    monkeypatch.setenv("ATTESTRA_FORWARDED_ALLOW_IPS", "10.0.0.0/16")
    assert serve_proxy_options()["forwarded_allow_ips"] == "10.0.0.0/16"


def test_share_ip_ignores_spoofed_forwarded_for():
    from types import SimpleNamespace

    from attestra.share.routes import _client_ip

    req = SimpleNamespace(headers={"x-forwarded-for": "6.6.6.6"}, client=SimpleNamespace(host="10.1.2.3"))
    assert _client_ip(req) == "10.1.2.3"


# @lat: [[tests#Production hardening#Worker stops gracefully on SIGTERM]]
def test_worker_sigterm_triggers_graceful_stop(tmp_path):
    from attestra.jobs.pool import WorkerPool

    pool = WorkerPool(worker_id="w-test", concurrency=1, poll=0.05, lock_file=tmp_path / "l", stop_file=tmp_path / "s")
    prev = signal.getsignal(signal.SIGTERM)
    try:
        assert pool.install_signal_handlers()
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        assert pool.stop_event.is_set()
    finally:
        signal.signal(signal.SIGTERM, prev)


# @lat: [[tests#Production hardening#Migrations run under a lease lock]]
def test_migration_lock_excludes_concurrent_runners(mongo_test_db):
    from attestra.persistence.mongo import migrations as m

    m._acquire_migration_lock(mongo_test_db, "holder-a", lease_s=60, wait_s=0)
    with pytest.raises(m.MigrationLockTimeout):
        m._acquire_migration_lock(mongo_test_db, "holder-b", lease_s=60, wait_s=0)
    m._release_migration_lock(mongo_test_db, "holder-a")
    m._acquire_migration_lock(mongo_test_db, "holder-b", lease_s=60, wait_s=0)
    m._release_migration_lock(mongo_test_db, "holder-b")
    assert m.apply_pending(mongo_test_db) == []  # already migrated: no-op


def test_expired_migration_lease_can_be_taken_over(mongo_test_db):
    from attestra.persistence.mongo import migrations as m

    m._acquire_migration_lock(mongo_test_db, "crashed", lease_s=-1, wait_s=0)
    m._acquire_migration_lock(mongo_test_db, "next", lease_s=60, wait_s=0)


def test_fernet_key_from_mounted_file(tmp_path):
    from cryptography.fernet import Fernet

    from attestra.credentials.store import SecretsError, resolve_fernet_key

    key = Fernet.generate_key()
    f = tmp_path / "fernet"
    f.write_bytes(key + b"\n")
    assert resolve_fernet_key({"ATTESTRA_CREDENTIAL_FERNET_KEY_FILE": str(f)}) == key
    with pytest.raises(SecretsError):
        resolve_fernet_key({"ATTESTRA_CREDENTIAL_FERNET_KEY_FILE": str(tmp_path / "missing")})


def test_aasi_route_uses_configured_provider(monkeypatch):
    import attestra.aasi.provider as prov
    from attestra.aasi import routes

    sentinel = object()
    monkeypatch.setattr(prov, "build_provider", lambda **kw: sentinel)
    assert routes._provider_for(1) is sentinel

    def disabled(**kw):
        raise prov.AasiProviderDisabled("off")

    monkeypatch.setattr(prov, "build_provider", disabled)
    assert routes._provider_for(1) is None


def test_docker_scanner_containers_are_confined(monkeypatch):
    from attestra.runner.scanners.base import harden_docker_run

    monkeypatch.delenv("ATTESTRA_DOCKER_SCANNER_MEMORY", raising=False)
    argv = ["docker", "run", "--rm", "--security-opt", "no-new-privileges", "img@sha256:" + "a" * 64, "-x"]
    out = harden_docker_run(argv)
    assert out[:2] == ["docker", "run"] and out[-2:] == ["img@sha256:" + "a" * 64, "-x"]
    joined = " ".join(out)
    for flag in ("--cap-drop ALL", "--pids-limit 1024", "--memory 2g", "--cpus 2"):
        assert flag in joined
    assert out.count("no-new-privileges") == 1  # adapter's own flag kept, not duplicated
    assert harden_docker_run(["docker", "run", "--memory", "4g", "i"]).count("--memory") == 1


def test_sample_authorization_link_hidden_when_pdf_missing():
    from attestra.web import ui

    assert ui.templates.env.globals["sample_authorization_available"]() is False


def test_after_commit_hook_runs_once_and_is_dropped_on_rollback(fresh_db):
    from attestra import db

    calls = []
    with db.session() as s:
        s.add_after_commit(lambda sess: calls.append("ok"))
        assert calls == []  # not before commit
    assert calls == ["ok"]
    with db.session() as s:
        s.commit()
    assert calls == ["ok"]  # one-shot

    with pytest.raises(RuntimeError):
        with db.session() as s:
            s.add_after_commit(lambda sess: calls.append("must-not-run"))
            raise RuntimeError("boom")
    assert calls == ["ok"]
