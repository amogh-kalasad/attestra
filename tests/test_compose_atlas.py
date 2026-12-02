"""Docker Compose runtime uses external MongoDB Atlas only (no MongoDB server container)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "compose.yaml"
APP_SERVICES = ("migrate", "api", "worker", "worker-2")
URI_REF = "${ATTESTRA_MONGODB_URI:?ATTESTRA_MONGODB_URI must be configured}"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


def _deps(svc: dict) -> set[str]:
    deps = svc.get("depends_on") or {}
    return set(deps if isinstance(deps, (list, dict)) else [])


def test_no_mongo_server_services(compose):
    services = compose["services"]
    assert "mongo" not in services
    assert "mongo-init" not in services
    for name, svc in services.items():
        image = str(svc.get("image", ""))
        assert not image.startswith("mongo:"), f"{name} still runs a MongoDB image"


def test_no_mongo_data_volume(compose):
    assert "mongo-data" not in (compose.get("volumes") or {})
    for name, svc in compose["services"].items():
        for vol in svc.get("volumes") or []:
            assert "mongo-data" not in str(vol), name


@pytest.mark.parametrize("name", APP_SERVICES)
def test_app_services_use_configured_atlas_uri(compose, name):
    env = compose["services"][name]["environment"]
    assert env["ATTESTRA_MONGODB_URI"] == URI_REF
    assert env["ATTESTRA_MONGODB_DB"] == "${ATTESTRA_MONGODB_DB:-attestra}"
    assert env["ATTESTRA_PERSISTENCE"] == "mongo"
    assert env["ATTESTRA_STORAGE"] == "mongo"


@pytest.mark.parametrize("name", APP_SERVICES)
def test_app_services_do_not_depend_on_mongo(compose, name):
    deps = _deps(compose["services"][name])
    assert not deps & {"mongo", "mongo-init"}


def test_no_active_service_references_compose_mongo_host():
    active = "\n".join(
        line for line in COMPOSE.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")
    )
    assert "mongo:27017" not in active
    assert "mongodb://mongo" not in active
    assert "directConnection" not in active


def test_startup_ordering_preserved(compose):
    services = compose["services"]
    assert services["api"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    for worker in ("worker", "worker-2"):
        deps = services[worker]["depends_on"]
        assert deps["api"]["condition"] == "service_healthy"
        assert deps["scanner-pull"]["condition"] == "service_completed_successfully"
    assert services["migrate"]["command"] == ["attestra", "init"]
    assert services["worker"]["environment"]["ATTESTRA_WORKER_INSTANCE"] == "1"
    assert services["worker-2"]["environment"]["ATTESTRA_WORKER_INSTANCE"] == "2"
    assert "scanner-pull" in services


def _docker_compose_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _compose_config(uri: str | None, tmp_path: Path) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTRA_MONGODB_")}
    if uri is not None:
        env["ATTESTRA_MONGODB_URI"] = uri
    # Empty env file so the developer's real root .env is never read by this test.
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("", encoding="utf-8")
    return subprocess.run(
        ["docker", "compose", "--env-file", str(empty_env), "-f", str(COMPOSE), "config", "--quiet"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


@pytest.mark.skipif(not _docker_compose_available(), reason="docker compose not available")
def test_compose_config_fails_without_uri(tmp_path):
    res = _compose_config(None, tmp_path)
    assert res.returncode != 0
    assert "ATTESTRA_MONGODB_URI must be configured" in (res.stderr + res.stdout)


@pytest.mark.skipif(not _docker_compose_available(), reason="docker compose not available")
def test_compose_config_accepts_srv_uri(tmp_path):
    placeholder = "mongodb+srv://user:pass@cluster0.example.mongodb.net/?retryWrites=true&w=majority"
    res = _compose_config(placeholder, tmp_path)
    assert res.returncode == 0, res.stderr
    assert placeholder not in res.stdout + res.stderr  # --quiet: resolved secret never printed
