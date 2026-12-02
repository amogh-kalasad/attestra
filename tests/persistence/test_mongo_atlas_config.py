"""Atlas compatibility of the MongoDB client configuration (no live server needed)."""

from __future__ import annotations

import importlib
import importlib.util
import logging
from pathlib import Path

import pytest

ATLAS = "mongodb+srv://attestra_app:s3cr%40t%2Fpw@cluster0.abcde.mongodb.net/?retryWrites=true&w=majority"


@pytest.fixture
def mongo_config(monkeypatch):
    from attestra.persistence.mongo import config

    yield config
    importlib.reload(config)


def test_srv_uri_passed_unchanged_without_direct_connection(monkeypatch, mongo_config):
    from attestra.persistence.mongo import client as mclient

    captured = {}

    class FakeClient:
        def __init__(self, uri, **kwargs):
            captured["uri"] = uri
            captured["kwargs"] = kwargs

    monkeypatch.setattr(mclient, "MongoClient", FakeClient)
    monkeypatch.setattr(mongo_config, "MONGODB_URI", ATLAS)
    monkeypatch.setattr(mongo_config, "MONGODB_TLS", True)
    monkeypatch.setattr(mongo_config, "MONGODB_TLS_CA_FILE", "/etc/ssl/ca.pem")
    mclient._build_client()
    assert captured["uri"] == ATLAS
    kw = captured["kwargs"]
    assert "directConnection" not in kw and "directconnection" not in captured["uri"].lower()
    assert kw["tls"] is True and kw["tlsCAFile"] == "/etc/ssl/ca.pem"
    assert "tlsAllowInvalidCertificates" not in kw and "tlsInsecure" not in kw
    for key in ("serverSelectionTimeoutMS", "connectTimeoutMS", "socketTimeoutMS", "maxPoolSize"):
        assert key in kw


def test_env_settings_and_db_name(monkeypatch, mongo_config):
    monkeypatch.setenv("ATTESTRA_MONGODB_URI", ATLAS)
    monkeypatch.setenv("ATTESTRA_MONGODB_DB", "attestra_custom")
    monkeypatch.setenv("ATTESTRA_MONGODB_GRIDFS_BUCKET", "custom_bucket")
    monkeypatch.setenv("ATTESTRA_MONGODB_TLS", "true")
    monkeypatch.setenv("ATTESTRA_MONGODB_SERVER_SELECTION_TIMEOUT_MS", "10000")
    cfg = importlib.reload(mongo_config)
    assert cfg.MONGODB_URI == ATLAS
    assert cfg.MONGODB_DB == "attestra_custom"
    assert cfg.MONGODB_GRIDFS_BUCKET == "custom_bucket"
    assert cfg.MONGODB_TLS is True
    assert cfg.MONGODB_SERVER_SELECTION_TIMEOUT_MS == 10000


def test_empty_uri_uses_local_dev_default(monkeypatch, mongo_config):
    monkeypatch.setenv("ATTESTRA_MONGODB_URI", "  ")
    cfg = importlib.reload(mongo_config)
    assert cfg.MONGODB_URI.startswith("mongodb://127.0.0.1:27017/")


def test_production_refuses_missing_uri(monkeypatch):
    from attestra import config

    monkeypatch.delenv("ATTESTRA_MONGODB_URI", raising=False)
    with pytest.raises(config.ConfigurationError):
        config.validate_production_endpoints("production")


def test_redaction_and_description_hide_password(mongo_config):
    red = mongo_config.redact_uri(f"failed to connect to {ATLAS} quickly")
    assert "s3cr" not in red and "attestra_app" not in red
    assert "mongodb+srv://***@cluster0.abcde.mongodb.net" in red
    desc = mongo_config.describe_uri(ATLAS)
    assert desc == {"scheme": "mongodb+srv", "hosts": "cluster0.abcde.mongodb.net", "srv": True, "credentials": True}
    assert "s3cr" not in repr(desc)


def test_connect_failure_log_is_sanitized(monkeypatch, caplog, mongo_config):
    from pymongo.errors import ServerSelectionTimeoutError

    from attestra.persistence.mongo import client as mclient

    class FakeAdmin:
        def command(self, *_a, **_k):
            raise ServerSelectionTimeoutError("cluster0.abcde.mongodb.net:27017: timed out")

    class FakeClient:
        admin = FakeAdmin()

        def close(self):
            pass

    monkeypatch.setattr(mclient, "_build_client", lambda uri=None: FakeClient())
    monkeypatch.setattr(mclient, "_guard_test_db", lambda name: None)
    with caplog.at_level(logging.ERROR, logger="attestra.persistence.mongo"):
        with pytest.raises(ServerSelectionTimeoutError):
            mclient.init_mongo(ATLAS, db_name="attestra_test_x", apply_migrations=False)
    rec = next(r for r in caplog.records if r.getMessage() == "mongo_connect_failed")
    assert rec.hint.startswith("network")
    assert "s3cr" not in repr(rec.__dict__)
    assert mclient._client is None


def test_classify_connection_errors(mongo_config):
    from pymongo.errors import ConfigurationError, OperationFailure

    assert mongo_config.classify_connection_error(
        ConfigurationError("The DNS query name does not exist: _mongodb._tcp.x.mongodb.net.")
    ).startswith("dns")
    assert mongo_config.classify_connection_error(
        OperationFailure("bad auth : authentication failed", code=8000)
    ).startswith("authentication")


def _load_check_script():
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("check_mongo_uri", root / "scripts" / "check_mongo_uri.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(
    ("uri", "code"),
    [
        (None, 1),
        ("", 1),
        ("mongodb://127.0.0.1:27017/?replicaSet=rs0&directConnection=true", 1),
        ("mongodb://mongo:27017/?replicaSet=rs0", 1),
        ("mongodb+srv://u:p@c.mongodb.net/?directConnection=true", 1),
        ("mongodb+srv://c.mongodb.net/", 2),
        (ATLAS, 0),
    ],
)
def test_compose_preflight_classification(uri, code):
    mod = _load_check_script()
    got, message = mod.classify(uri)
    assert got == code
    assert "s3cr" not in message and "attestra_app" not in message


def test_compose_preflight_never_prints_secret(tmp_path, monkeypatch, capsys):
    mod = _load_check_script()
    env = tmp_path / ".env"
    env.write_text(f"ATTESTRA_MONGODB_URI={ATLAS}\n", encoding="utf-8")
    monkeypatch.delenv("ATTESTRA_MONGODB_URI", raising=False)
    assert mod.main(["--env-file", str(env)]) == 0
    out = capsys.readouterr()
    assert "s3cr" not in out.out + out.err and "attestra_app" not in out.out + out.err


def test_api_healthcheck_fails_when_mongo_down(monkeypatch, tmp_path):
    import io
    import json
    import types

    from attestra import cli

    class Resp(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    body = {"status": "degraded", "mongo": {"ok": False, "error": "ServerSelectionTimeoutError"}}
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Resp(json.dumps(body).encode()))
    monkeypatch.setattr("attestra.jobs.pool.heartbeat_path", lambda: tmp_path / "missing-hb")
    args = types.SimpleNamespace(role="api", port=8000, max_age=120)
    with pytest.raises(SystemExit) as exc:
        cli.cmd_healthcheck(args)
    assert exc.value.code == 1

    ok = {"status": "ok", "mongo": {"ok": True, "db": "attestra"}}
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Resp(json.dumps(ok).encode()))
    cli.cmd_healthcheck(args)  # no SystemExit
