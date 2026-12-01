"""APP-001: scanners run as Kubernetes Jobs (no Docker socket) when ATTESTRA_SCANNER_RUNTIME=kubernetes.

A fake Kubernetes API (httpx.MockTransport) stands in for the cluster: it records the Job and
NetworkPolicy manifests, plays the pod lifecycle, writes the scanner's report into the shared
data volume (as the real pod would), serves pod logs, and tracks deletions.
"""
# @lat: [[tests#Kubernetes scanner runtime]]

from __future__ import annotations

import json
import threading
from pathlib import Path

import httpx
import pytest

from attestra.runner import k8s_jobs
from attestra.runner.dns_pin import PinnedTarget

FIXTURES = Path(__file__).parent / "fixtures"
TESTSSL_IMAGE = "docker.io/drwetter/testssl.sh@sha256:4a96111aaacfbc2200f4d12f7c32695c2a70392406c505bcb0cdf2a1f1ae0216"


class FakeKube:
    """Minimal namespaced API: jobs, networkpolicies, pods (by job-name label), pod logs."""

    def __init__(self, data_dir: Path, *, exit_code: int = 0, polls_until_done: int = 1, report: bytes | None = None,
                 waiting_reason: str = "", never_finish: bool = False):
        self.data_dir = data_dir
        self.exit_code = exit_code
        self.polls_until_done = polls_until_done
        self.report = report
        self.waiting_reason = waiting_reason
        self.never_finish = never_finish
        self.jobs: dict[str, dict] = {}
        self.policies: dict[str, dict] = {}
        self.created: list[tuple[str, dict]] = []
        self.deleted: list[tuple[str, str]] = []
        self.polls: dict[str, int] = {}
        self.auth_headers: set[str] = set()

    def _finish(self, name: str) -> None:
        job = self.jobs[name]
        if self.report is not None:
            # The scanner container writes its report into the mounted data subPath.
            c = job["spec"]["template"]["spec"]["containers"][0]
            mount = next(m for m in c["volumeMounts"] if m["name"] == "data")
            args = c["args"]
            out_arg = next(a for a in args if a.startswith(mount["mountPath"] + "/"))
            dest = self.data_dir / mount["subPath"] / out_arg[len(mount["mountPath"]) + 1:]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(self.report)
        job["status"] = {"succeeded": 1} if self.exit_code == 0 else {"failed": 1}

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.auth_headers.add(request.headers.get("authorization", ""))
        path = request.url.path
        parts = path.strip("/").split("/")
        kind = parts[parts.index("namespaces") + 2]
        name = parts[parts.index("namespaces") + 3] if len(parts) > parts.index("namespaces") + 3 else ""
        store = {"jobs": self.jobs, "networkpolicies": self.policies}.get(kind)
        if request.method == "POST":
            body = json.loads(request.content)
            self.created.append((kind, body))
            store[body["metadata"]["name"]] = {**body, "status": {}}
            return httpx.Response(201, json=body)
        if request.method == "DELETE":
            self.deleted.append((kind, name))
            return httpx.Response(200 if store and store.pop(name, None) else 404, json={})
        if kind == "jobs":
            job = self.jobs.get(name)
            if job is None:
                return httpx.Response(404, json={"message": "not found"})
            self.polls[name] = self.polls.get(name, 0) + 1
            if not self.never_finish and not self.waiting_reason and self.polls[name] >= self.polls_until_done \
                    and not job["status"]:
                self._finish(name)
            return httpx.Response(200, json=job)
        if kind == "pods" and path.endswith("/log"):
            return httpx.Response(200, content=b"testssl run log line\n")
        if kind == "pods":
            job_name = request.url.params["labelSelector"].split("=", 1)[1]
            job = self.jobs.get(job_name)
            if job is None:
                return httpx.Response(200, json={"items": []})
            if self.waiting_reason:
                state = {"waiting": {"reason": self.waiting_reason}}
            elif job["status"]:
                state = {"terminated": {"exitCode": self.exit_code}}
            else:
                state = {"running": {}}
            return httpx.Response(200, json={"items": [{"metadata": {"name": f"{job_name}-abcde"},
                                                        "status": {"containerStatuses": [{"state": state}]}}]})
        return httpx.Response(404, json={"message": f"unexpected {path}"})


@pytest.fixture
def kube_env(tmp_path, monkeypatch):
    import attestra.config as cfg

    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setattr(cfg, "DATA_DIR", data)
    monkeypatch.setenv("ATTESTRA_SCANNER_RUNTIME", "kubernetes")
    monkeypatch.setenv("ATTESTRA_K8S_API_URL", "https://kube.test")
    monkeypatch.setenv("ATTESTRA_K8S_TOKEN", "sa-token-test")
    monkeypatch.setenv("ATTESTRA_K8S_NAMESPACE", "attestra")
    monkeypatch.setenv("ATTESTRA_K8S_DATA_PVC", "attestra-data")
    monkeypatch.setenv("ATTESTRA_K8S_POLL_S", "0")
    monkeypatch.setitem(cfg.SCANNER_IMAGES, "testssl", TESTSSL_IMAGE)
    yield data
    k8s_jobs.set_client_override(None)


def _install(fake: FakeKube) -> FakeKube:
    k8s_jobs.set_client_override(httpx.Client(base_url="https://kube.test", transport=httpx.MockTransport(fake.handler)))
    return fake


def _pin() -> PinnedTarget:
    return PinnedTarget(host="shop.example.com", ip="93.184.216.34", port=443, scheme="https")


# @lat: [[tests#Kubernetes scanner runtime#Real adapter scan runs as a Job]]
def test_testssl_adapter_runs_as_kubernetes_job_end_to_end(kube_env):
    from attestra.runner.scanners.testssl import TlsTestsslAdapter

    fake = _install(FakeKube(kube_env, report=(FIXTURES / "testssl" / "testssl.json").read_bytes(), polls_until_done=2))
    adapter = TlsTestsslAdapter()
    assert adapter.uses_docker()  # container scanners are available without any docker CLI/daemon
    result = adapter.scan(_pin(), out_dir=kube_env / "raw" / "scan-7")
    assert result.error == "" and result.raw_path is not None and result.raw_path.exists()
    assert result.image_digest.startswith("sha256:")

    kind, job = fake.created[1]
    assert fake.created[0][0] == "networkpolicies" and kind == "jobs"
    pod = job["spec"]["template"]["spec"]
    c = pod["containers"][0]
    assert c["image"] == TESTSSL_IMAGE
    assert pod["automountServiceAccountToken"] is False and pod["restartPolicy"] == "Never"
    assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
    assert c["resources"]["limits"] == {"cpu": "2", "memory": "2Gi"}
    assert pod["hostAliases"] == [{"ip": "93.184.216.34", "hostnames": ["shop.example.com"]}]
    assert c["volumeMounts"][0] == {"name": "data", "mountPath": "/out", "subPath": "raw/scan-7", "readOnly": False}
    assert pod["volumes"][0] == {"name": "data", "persistentVolumeClaim": {"claimName": "attestra-data"}}
    assert job["spec"]["backoffLimit"] == 0 and job["spec"]["activeDeadlineSeconds"] >= 30
    labels = job["spec"]["template"]["metadata"]["labels"]
    assert labels["app.kubernetes.io/component"] == "scanner"
    # Egress only to the gate-pinned IP; no ingress.
    policy = fake.created[0][1]["spec"]
    assert policy["podSelector"]["matchLabels"]["attestra.io/scan"] == job["metadata"]["name"]
    assert policy["ingress"] == [] and policy["egress"] == [{"to": [{"ipBlock": {"cidr": "93.184.216.34/32"}}]}]
    # Job and policy are removed afterwards; the worker authenticated with its SA token.
    assert ("jobs", job["metadata"]["name"]) in fake.deleted and ("networkpolicies", job["metadata"]["name"]) in fake.deleted
    assert fake.auth_headers == {"Bearer sa-token-test"}

    # Pod logs come back as the process stdout (what adapters keep as their tool log).
    from attestra.runner.scanners.base import run_process

    _install(FakeKube(kube_env))
    res = run_process(["docker", "run", "--rm", "--name", "attestra-x-1", TESTSSL_IMAGE], timeout=60)
    assert res.returncode == 0 and b"testssl run log line" in res.stdout


def test_failed_scanner_reports_exit_code_and_no_report(kube_env):
    from attestra.runner.scanners.testssl import TlsTestsslAdapter

    _install(FakeKube(kube_env, exit_code=3, report=None))
    result = TlsTestsslAdapter().scan(_pin(), out_dir=kube_env / "raw" / "scan-8")
    assert result.raw_path is None and "exit code 3" in result.error


def test_image_pull_failure_fails_fast_and_cleans_up(kube_env):
    from attestra.runner.scanners.base import run_process

    fake = _install(FakeKube(kube_env, waiting_reason="ImagePullBackOff"))
    argv = ["docker", "run", "--rm", "--name", "attestra-zap-deadbeef", "--security-opt", "no-new-privileges",
            "-v", f"{kube_env / 'raw' / 's'}:/out:rw", TESTSSL_IMAGE, "--x"]
    res = run_process(argv, timeout=300)
    assert res.returncode == -1 and b"ImagePullBackOff" in res.stderr
    assert ("jobs", "attestra-zap-deadbeef") in fake.deleted


def test_timeout_and_cancel_delete_the_job(kube_env):
    from attestra.runner.scanners.base import run_process

    argv = ["docker", "run", "--rm", "--name", "attestra-nuclei-0000aaaa", TESTSSL_IMAGE]
    fake = _install(FakeKube(kube_env, never_finish=True))
    res = run_process(argv, timeout=0.05)
    assert res.timed_out and ("jobs", "attestra-nuclei-0000aaaa") in fake.deleted
    fake = _install(FakeKube(kube_env, never_finish=True))
    ev = threading.Event()
    ev.set()
    res = run_process(argv, timeout=60, cancel=ev)
    assert res.cancelled and ("jobs", "attestra-nuclei-0000aaaa") in fake.deleted


def test_argv_translation_rules(kube_env):
    data = kube_env
    spec = k8s_jobs.parse_docker_argv(
        ["docker", "run", "--rm", "--name", "attestra-zap-1", "--security-opt", "no-new-privileges",
         "--add-host", "a.example.com:10.0.0.5", "-v", f"{data / 'raw' / 'x'}:/zap/wrk:rw",
         "-v", f"{data / 'auth-secrets' / 'y'}:/secrets:ro", "--shm-size=1g", "-e", "K=V",
         "--entrypoint", "zap-full-scan.py", "img@sha256:" + "a" * 64, "-t", "https://a.example.com"],
        data_dir=data)
    assert spec.mounts == [("raw/x", "/zap/wrk", False), ("auth-secrets/y", "/secrets", True)]
    assert spec.host_aliases == [("a.example.com", "10.0.0.5")] and spec.env == [("K", "V")]
    assert spec.command == ["zap-full-scan.py"] and spec.args == ["-t", "https://a.example.com"]
    manifest = k8s_jobs.job_manifest(spec, k8s_jobs.cluster_config(), timeout_s=900)
    vols = {v["name"]: v for v in manifest["spec"]["template"]["spec"]["volumes"]}
    assert vols["dshm"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "1Gi"}
    with pytest.raises(k8s_jobs.K8sRuntimeError, match="outside ATTESTRA_DATA_DIR"):
        k8s_jobs.parse_docker_argv(["docker", "run", "-v", "/etc:/x:ro", "img@sha256:" + "a" * 64], data_dir=data)
    with pytest.raises(k8s_jobs.K8sRuntimeError, match="not supported"):
        k8s_jobs.parse_docker_argv(["docker", "run", "--privileged", "img@sha256:" + "a" * 64], data_dir=data)
    with pytest.raises(k8s_jobs.K8sRuntimeError, match="digest-pinned"):
        k8s_jobs.parse_docker_argv(["docker", "run", "img:latest"], data_dir=data)
    assert k8s_jobs.job_name("Attestra_ZAP.Scan") == "attestra-zap-scan"


def test_rwo_volume_pins_scanner_to_worker_node(kube_env, monkeypatch):
    monkeypatch.setenv("ATTESTRA_K8S_SCANNER_NODE", "ip-10-0-1-5.ec2.internal")
    spec = k8s_jobs.JobSpec(name="j", image="i@sha256:" + "b" * 64, args=[], mounts=[("raw", "/out", False)])
    assert k8s_jobs.job_manifest(spec, k8s_jobs.cluster_config(), timeout_s=60)["spec"]["template"]["spec"][
        "nodeName"] == "ip-10-0-1-5.ec2.internal"


def test_unconfigured_runtime_is_unavailable_not_docker(tmp_path, monkeypatch):
    from attestra.runner.scanners.base import docker_available

    monkeypatch.setenv("ATTESTRA_SCANNER_RUNTIME", "kubernetes")
    for v in ("ATTESTRA_K8S_API_URL", "KUBERNETES_SERVICE_HOST", "ATTESTRA_K8S_TOKEN", "ATTESTRA_K8S_DATA_PVC"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(k8s_jobs, "SA_DIR", tmp_path / "no-sa")
    assert docker_available() is False  # never falls back to a local docker CLI in kubernetes mode
    monkeypatch.setenv("ATTESTRA_SCANNER_RUNTIME", "docker")
    assert k8s_jobs.enabled() is False
