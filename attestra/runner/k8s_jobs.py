"""Kubernetes Job scanner runtime (``ATTESTRA_SCANNER_RUNTIME=kubernetes``).

Container platforms (EKS, other Kubernetes) have no Docker daemon, and mounting the host
Docker socket into the worker would hand it root on the node. In this runtime every scanner
invocation the adapters build as ``docker run …`` is executed as **one Kubernetes Job**
instead, so all adapters (ZAP, Nuclei, testssl, Naabu, Promptfoo, PyRIT, …) work unchanged:

* ``docker run`` argv produced by [[attestra/runner/scanners/base.py#docker_run_argv]] is parsed
  back into a Job spec. Only the flags Attestra itself emits are accepted; anything else is
  refused rather than silently dropped.
* ``-v <path under DATA_DIR>:<dst>:<mode>`` becomes a ``subPath`` mount of the shared data PVC
  (``ATTESTRA_K8S_DATA_PVC``), so the scanner writes its report where the worker reads it.
  Paths outside ``DATA_DIR`` are refused.
* ``--add-host name:ip`` becomes ``hostAliases`` (the dispatch gate's DNS pin), and a per-Job
  NetworkPolicy allows egress **only** to the pinned IPs (``ATTESTRA_K8S_SCANNER_NETWORK_POLICY``).
* Pods get no service-account token, all capabilities dropped, no privilege escalation, the
  RuntimeDefault seccomp profile, CPU/memory limits, ``activeDeadlineSeconds`` and a TTL.
* Results map onto :class:`ProcessResult` (pod logs as stdout, container exit code), and the
  Job and its NetworkPolicy are deleted afterwards, also on timeout and cancel.

The worker talks to the in-cluster API with its service-account token over HTTPS (no extra
dependency). It needs a namespaced Role for ``jobs``, ``pods``, ``pods/log`` and
``networkpolicies`` (rendered by the Helm chart).
"""
# @lat: [[runner#Kubernetes scanner runtime]]

from __future__ import annotations

import logging
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("attestra.runner.k8s")

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
# Waiting reasons that will never resolve on their own: fail fast instead of burning the timeout.
_FATAL_WAITING = frozenset({
    "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError",
    "CreateContainerError", "ErrImageNeverPull",
})


class K8sRuntimeError(RuntimeError):
    """The Kubernetes runtime is misconfigured or a scanner Job could not be run."""


def runtime() -> str:
    """``docker`` (default: local Docker engine / Compose) or ``kubernetes``."""
    value = (os.environ.get("ATTESTRA_SCANNER_RUNTIME") or "docker").strip().lower()
    return value if value in ("docker", "kubernetes") else "docker"


def enabled() -> bool:
    return runtime() == "kubernetes"


# ------------------------------------------------------------------ settings


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _int_env(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class ClusterConfig:
    api_url: str
    token: str
    namespace: str
    ca_file: str | None
    data_pvc: str
    node_name: str = ""
    network_policy: bool = True
    allow_dns: bool = False
    cpu_limit: str = "2"
    memory_limit: str = "2Gi"
    cpu_request: str = "250m"
    memory_request: str = "512Mi"
    ttl_s: int = 600
    poll_s: float = 2.0
    labels: dict[str, str] = field(default_factory=dict)


def cluster_config() -> ClusterConfig:
    """In-cluster settings (service account), overridable through env for tests and out-of-cluster use."""
    host = _env("KUBERNETES_SERVICE_HOST")
    port = _env("KUBERNETES_SERVICE_PORT", "443")
    api_url = _env("ATTESTRA_K8S_API_URL") or (f"https://{host}:{port}" if host else "")
    token = _env("ATTESTRA_K8S_TOKEN")
    token_file = Path(_env("ATTESTRA_K8S_TOKEN_FILE") or SA_DIR / "token")
    if not token and token_file.is_file():
        token = token_file.read_text(encoding="utf-8").strip()
    namespace = _env("ATTESTRA_K8S_NAMESPACE")
    ns_file = SA_DIR / "namespace"
    if not namespace and ns_file.is_file():
        namespace = ns_file.read_text(encoding="utf-8").strip()
    ca = _env("ATTESTRA_K8S_CA_FILE") or (str(SA_DIR / "ca.crt") if (SA_DIR / "ca.crt").is_file() else "")
    missing = [n for n, v in (("API URL (KUBERNETES_SERVICE_HOST)", api_url), ("service-account token", token),
                              ("namespace", namespace), ("ATTESTRA_K8S_DATA_PVC", _env("ATTESTRA_K8S_DATA_PVC")))
               if not v]
    if missing:
        raise K8sRuntimeError("kubernetes scanner runtime is not configured: missing " + ", ".join(missing))
    instance = _env("ATTESTRA_K8S_INSTANCE", "attestra")
    return ClusterConfig(
        api_url=api_url.rstrip("/"), token=token, namespace=namespace, ca_file=ca or None,
        data_pvc=_env("ATTESTRA_K8S_DATA_PVC"), node_name=_env("ATTESTRA_K8S_SCANNER_NODE"),
        network_policy=_env("ATTESTRA_K8S_SCANNER_NETWORK_POLICY", "1").lower() not in ("0", "false", "no"),
        allow_dns=_env("ATTESTRA_K8S_SCANNER_ALLOW_DNS", "0").lower() in ("1", "true", "yes"),
        cpu_limit=_env("ATTESTRA_K8S_SCANNER_CPU_LIMIT", "2"),
        memory_limit=_env("ATTESTRA_K8S_SCANNER_MEMORY_LIMIT", "2Gi"),
        cpu_request=_env("ATTESTRA_K8S_SCANNER_CPU_REQUEST", "250m"),
        memory_request=_env("ATTESTRA_K8S_SCANNER_MEMORY_REQUEST", "512Mi"),
        ttl_s=_int_env("ATTESTRA_K8S_JOB_TTL_S", 600),
        poll_s=float(_env("ATTESTRA_K8S_POLL_S", "2") or 2),
        labels={"app.kubernetes.io/instance": instance},
    )


def available() -> bool:
    """True when the worker can launch scanner Jobs (used instead of "is the docker CLI installed")."""
    try:
        cluster_config()
        return True
    except K8sRuntimeError:
        return False


# ------------------------------------------------------------------ docker argv -> job spec


@dataclass
class JobSpec:
    name: str
    image: str
    args: list[str]
    command: list[str] | None = None
    env: list[tuple[str, str]] = field(default_factory=list)
    host_aliases: list[tuple[str, str]] = field(default_factory=list)  # (hostname, ip)
    mounts: list[tuple[str, str, bool]] = field(default_factory=list)  # (subPath, mountPath, read_only)
    shm_size: str = ""


_NAME_OK = re.compile(r"[^a-z0-9-]+")


def job_name(container_name: str) -> str:
    """DNS-1123 Job name derived from the docker container name (stable, so cancel can find it)."""
    base = _NAME_OK.sub("-", (container_name or f"attestra-scan-{uuid.uuid4().hex[:8]}").lower()).strip("-")
    return base[:63].rstrip("-") or f"attestra-scan-{uuid.uuid4().hex[:8]}"


def _sub_path(host_path: str, data_dir: Path) -> str:
    resolved = Path(host_path).resolve()
    try:
        rel = resolved.relative_to(data_dir.resolve())
    except ValueError:
        raise K8sRuntimeError(
            f"scanner mount {host_path!r} is outside ATTESTRA_DATA_DIR; only the shared data volume can be "
            "mounted into scanner Jobs (set ATTESTRA_AUTH_SECRET_DIR under the data dir)"
        ) from None
    return rel.as_posix() if rel.as_posix() != "." else ""


def parse_docker_argv(argv: list[str], *, data_dir: Path) -> JobSpec:
    """Translate the ``docker run`` argv Attestra builds into a :class:`JobSpec`."""
    if argv[:2] != ["docker", "run"]:
        raise K8sRuntimeError("not a docker run command")
    i, n = 2, len(argv)
    name = ""
    command: list[str] | None = None
    env: list[tuple[str, str]] = []
    hosts: list[tuple[str, str]] = []
    mounts: list[tuple[str, str, bool]] = []
    shm = ""

    def value(flag: str) -> str:
        nonlocal i
        if i + 1 >= n:
            raise K8sRuntimeError(f"docker flag {flag} has no value")
        i += 1
        return argv[i]

    while i < n:
        a = argv[i]
        if not a.startswith("-"):
            break
        if a == "--rm":
            pass
        elif a == "--name":
            name = value(a)
        elif a == "--security-opt":
            opt = value(a)
            if opt != "no-new-privileges":
                raise K8sRuntimeError(f"unsupported --security-opt {opt!r}")
        elif a == "--add-host":
            host, _, ip = value(a).rpartition(":")
            if not host or not ip:
                raise K8sRuntimeError("malformed --add-host")
            hosts.append((host, ip))
        elif a == "-v":
            spec = value(a)
            parts = spec.rsplit(":", 2)
            if len(parts) != 3 or parts[2] not in ("ro", "rw"):
                raise K8sRuntimeError("volume mounts must be <path>:<container path>:ro|rw")
            src, dst, mode = parts
            mounts.append((_sub_path(src, data_dir), dst, mode == "ro"))
        elif a == "-e":
            k, sep, v = value(a).partition("=")
            if not sep or not k:
                raise K8sRuntimeError("environment flags must be -e KEY=VALUE")
            env.append((k, v))
        elif a == "--entrypoint":
            command = [value(a)]
        elif a.startswith("--shm-size="):
            shm = a.split("=", 1)[1]
        else:
            raise K8sRuntimeError(f"docker flag {a!r} is not supported by the kubernetes scanner runtime")
        i += 1
    if i >= n:
        raise K8sRuntimeError("docker run argv has no image")
    image = argv[i]
    if "@sha256:" not in image:
        raise K8sRuntimeError("scanner images must be digest-pinned (name@sha256:...)")
    return JobSpec(name=job_name(name), image=image, args=list(argv[i + 1:]), command=command, env=env,
                   host_aliases=hosts, mounts=mounts, shm_size=shm)


def _memory_quantity(docker_size: str) -> str:
    m = re.fullmatch(r"(\d+)([bkmg]?)", docker_size.strip().lower())
    if not m:
        return "1Gi"
    unit = {"": "", "b": "", "k": "Ki", "m": "Mi", "g": "Gi"}[m.group(2)]
    return f"{m.group(1)}{unit}"


def job_manifest(spec: JobSpec, cfg: ClusterConfig, *, timeout_s: float) -> dict[str, Any]:
    labels = {
        **cfg.labels,
        "app.kubernetes.io/name": "attestra",
        "app.kubernetes.io/component": "scanner",
        "attestra.io/scan": spec.name,
    }
    container: dict[str, Any] = {
        "name": "scanner",
        "image": spec.image,
        "args": spec.args,
        "env": [{"name": k, "value": v} for k, v in spec.env],
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": cfg.cpu_request, "memory": cfg.memory_request},
            "limits": {"cpu": cfg.cpu_limit, "memory": cfg.memory_limit},
        },
        "volumeMounts": [
            {"name": "data", "mountPath": dst, "subPath": sub, "readOnly": ro} for sub, dst, ro in spec.mounts
        ],
    }
    if spec.command:
        container["command"] = spec.command
    volumes: list[dict[str, Any]] = []
    if spec.mounts:
        volumes.append({"name": "data", "persistentVolumeClaim": {"claimName": cfg.data_pvc}})
    if spec.shm_size:
        container["volumeMounts"].append({"name": "dshm", "mountPath": "/dev/shm"})
        volumes.append({"name": "dshm", "emptyDir": {"medium": "Memory", "sizeLimit": _memory_quantity(spec.shm_size)}})
    pod_spec: dict[str, Any] = {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [container],
        "volumes": volumes,
    }
    if spec.host_aliases:
        by_ip: dict[str, list[str]] = {}
        for host, ip in spec.host_aliases:
            by_ip.setdefault(ip, []).append(host)
        pod_spec["hostAliases"] = [{"ip": ip, "hostnames": names} for ip, names in by_ip.items()]
    if cfg.node_name:
        # ReadWriteOnce data volume: the scanner must land on the worker's node to share it.
        pod_spec["nodeName"] = cfg.node_name
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": spec.name, "labels": labels},
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": max(30, int(timeout_s)),
            "ttlSecondsAfterFinished": cfg.ttl_s,
            "template": {"metadata": {"labels": labels}, "spec": pod_spec},
        },
    }


def network_policy_manifest(spec: JobSpec, cfg: ClusterConfig) -> dict[str, Any] | None:
    """Egress only to the gate-pinned target IPs (plus DNS when explicitly allowed)."""
    ips = sorted({ip for _host, ip in spec.host_aliases})
    if not cfg.network_policy or not ips:
        return None
    egress: list[dict[str, Any]] = [{"to": [{"ipBlock": {"cidr": f"{ip}/{128 if ':' in ip else 32}"}} for ip in ips]}]
    if cfg.allow_dns:
        egress.append({
            "to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        })
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": spec.name, "labels": {**cfg.labels, "app.kubernetes.io/component": "scanner"}},
        "spec": {
            "podSelector": {"matchLabels": {"attestra.io/scan": spec.name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": egress,
        },
    }


# ------------------------------------------------------------------ API client


class _Api:
    def __init__(self, cfg: ClusterConfig, client=None):
        import httpx

        self.cfg = cfg
        self._own = client is None
        self.http = client or httpx.Client(
            base_url=cfg.api_url, verify=cfg.ca_file or True, timeout=httpx.Timeout(30.0, connect=10.0),
        )
        self.headers = {"Authorization": f"Bearer {cfg.token}", "Accept": "application/json"}

    def close(self) -> None:
        if self._own:
            self.http.close()

    def _url(self, group: str, kind: str, name: str = "") -> str:
        ns = self.cfg.namespace
        prefix = "/api/v1" if group == "core" else f"/apis/{group}"
        return f"{prefix}/namespaces/{ns}/{kind}" + (f"/{name}" if name else "")

    def request(self, method: str, url: str, **kw):
        resp = self.http.request(method, url, headers=self.headers, **kw)
        if resp.status_code >= 400 and not (method == "DELETE" and resp.status_code == 404):
            reason = ""
            try:
                reason = (resp.json() or {}).get("message", "")
            except Exception:  # noqa: BLE001
                reason = resp.text[:200]
            raise K8sRuntimeError(f"kubernetes API {method} {url.rsplit('/', 1)[-1]} failed ({resp.status_code}): {reason[:300]}")
        return resp

    def create(self, group: str, kind: str, body: dict) -> None:
        self.request("POST", self._url(group, kind), json=body)

    def get(self, group: str, kind: str, name: str) -> dict:
        return self.request("GET", self._url(group, kind, name)).json()

    def delete(self, group: str, kind: str, name: str) -> None:
        self.request("DELETE", self._url(group, kind, name), params={"propagationPolicy": "Background"})

    def job_pod(self, job: str) -> dict | None:
        items = self.request("GET", self._url("core", "pods"), params={"labelSelector": f"job-name={job}"}).json()
        pods = items.get("items") or []
        return pods[-1] if pods else None

    def pod_log(self, pod: str) -> bytes:
        try:
            return self.request("GET", self._url("core", "pods", pod) + "/log", params={"container": "scanner"}).content
        except K8sRuntimeError:
            return b""


_client_override = None  # tests inject an httpx.Client bound to a fake API server
_active: dict[str, str] = {}  # container name -> job name (for stop_container)
_active_lock = threading.Lock()


def set_client_override(client) -> None:
    global _client_override
    _client_override = client


def _container_state(pod: dict | None) -> tuple[int | None, str]:
    """``(exit_code or None, fatal waiting reason or "")``."""
    if not pod:
        return None, ""
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        state = cs.get("state") or {}
        if "terminated" in state:
            return int(state["terminated"].get("exitCode", -1)), ""
        reason = (state.get("waiting") or {}).get("reason", "")
        if reason in _FATAL_WAITING:
            return None, reason
    return None, ""


def run_docker_argv(argv: list[str], *, timeout: float, cancel: threading.Event | None = None):
    """Run one scanner ``docker run`` argv as a Kubernetes Job and return a ProcessResult."""
    from attestra import config
    from attestra.runner.scanners.base import ProcessResult

    cfg = cluster_config()
    spec = parse_docker_argv(argv, data_dir=config.DATA_DIR)
    api = _Api(cfg, _client_override)
    container_name = argv[argv.index("--name") + 1] if "--name" in argv else spec.name
    with _active_lock:
        _active[container_name] = spec.name
    policy = network_policy_manifest(spec, cfg)
    created_policy = created_job = False
    try:
        if policy is not None:
            api.create("networking.k8s.io/v1", "networkpolicies", policy)
            created_policy = True
        api.create("batch/v1", "jobs", job_manifest(spec, cfg, timeout_s=timeout))
        created_job = True
        log.info("scanner job started", extra={"job": spec.name, "image": spec.image.split("@")[0]})
        deadline = time.monotonic() + timeout
        timed_out = cancelled = False
        exit_code: int | None = None
        fatal = ""
        while True:
            if cancel is not None and cancel.is_set():
                cancelled = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            job = api.get("batch/v1", "jobs", spec.name)
            status = job.get("status") or {}
            pod = api.job_pod(spec.name)
            exit_code, fatal = _container_state(pod)
            if fatal:
                break
            if status.get("succeeded") or status.get("failed") or exit_code is not None:
                if exit_code is None and status.get("failed"):
                    reasons = [c.get("reason", "") for c in status.get("conditions") or []]
                    timed_out = "DeadlineExceeded" in reasons
                break
            time.sleep(cfg.poll_s)
        pod = api.job_pod(spec.name)
        stdout = api.pod_log(pod["metadata"]["name"]) if pod else b""
        if exit_code is None:
            exit_code, fatal2 = _container_state(pod)
            fatal = fatal or fatal2
        stderr = f"scanner pod could not start: {fatal}".encode() if fatal else b""
        return ProcessResult(
            returncode=exit_code if exit_code is not None else -1,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            cancelled=cancelled,
        )
    finally:
        for group, kind, made in (("batch/v1", "jobs", created_job), ("networking.k8s.io/v1", "networkpolicies", created_policy)):
            if made:
                try:
                    api.delete(group, kind, spec.name)
                except Exception:  # noqa: BLE001 - ttlSecondsAfterFinished is the backstop
                    log.warning("could not delete scanner %s %s", kind, spec.name, exc_info=True)
        with _active_lock:
            _active.pop(container_name, None)
        api.close()


def stop(container_name: str) -> None:
    """Delete the Job behind a running scanner (cancel / timeout path)."""
    with _active_lock:
        name = _active.get(container_name) or job_name(container_name)
    try:
        api = _Api(cluster_config(), _client_override)
    except K8sRuntimeError:
        return
    try:
        api.delete("batch/v1", "jobs", name)
        api.delete("networking.k8s.io/v1", "networkpolicies", name)
    except Exception:  # noqa: BLE001
        log.warning("could not stop scanner job %s", name, exc_info=True)
    finally:
        api.close()
