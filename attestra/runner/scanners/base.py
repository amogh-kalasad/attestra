"""Process runner and scanner adapter base.

L-01/L-02 (WP4): adapters may declare ``meta`` (an :class:`attestra.runner.scanners.sdk.AdapterMeta`)
and get a default :meth:`ScannerAdapter.health`; every :class:`ScannerResult` produced by
:meth:`ScannerAdapter.scan` carries ``extra["adapter_version"]``. Existing adapters keep
working unchanged (their metadata defaults live in ``sdk.DEFAULT_META``).
"""
# @lat: [[attack-surface-and-platform#Adapter SDK]]

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from attestra import config
from attestra.runner.authorization import assert_safe_cli_arg
from attestra.runner.dns_pin import PinnedTarget


@dataclass
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    cancelled: bool = False


@dataclass
class ScannerResult:
    tool: str
    tool_version: str = ""
    image_digest: str = ""
    raw_path: Path | None = None
    raw_sha256: str = ""
    quarantine: bool = False
    quarantine_reason: str = ""
    import_tool: str = ""  # tool name for services.import_results (e.g. sarif for semgrep)
    extra: dict = field(default_factory=dict)
    error: str = ""  # set when the scanner did not produce a usable report


def which(name: str) -> str | None:
    return shutil.which(name)


def docker_available() -> bool:
    """Can container-image scanners run here? Local Docker CLI, or the Kubernetes Job runtime."""
    from attestra.runner import k8s_jobs

    if k8s_jobs.enabled():
        return k8s_jobs.available()
    return which("docker") is not None


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Best-effort kill of the process and its children (Windows + POSIX)."""
    if proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                check=False,
            )
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def harden_docker_run(argv: list[str]) -> list[str]:
    """SEC-006: confine scanner containers started through the local Docker engine.

    Drops every Linux capability, blocks privilege escalation, and bounds memory, CPU and
    process count (``ATTESTRA_DOCKER_SCANNER_MEMORY`` / ``_CPUS`` / ``_PIDS``). Flags the adapter
    already set are kept. The Kubernetes runtime applies the equivalent pod securityContext.
    """
    import os

    head, rest = argv[:2], argv[2:]
    present = set(rest)
    extra: list[str] = []
    if "--cap-drop" not in present:
        extra += ["--cap-drop", "ALL"]
    if "--pids-limit" not in present:
        extra += ["--pids-limit", os.environ.get("ATTESTRA_DOCKER_SCANNER_PIDS", "1024")]
    if "--memory" not in present:
        extra += ["--memory", os.environ.get("ATTESTRA_DOCKER_SCANNER_MEMORY", "2g")]
    if "--cpus" not in present:
        extra += ["--cpus", os.environ.get("ATTESTRA_DOCKER_SCANNER_CPUS", "2")]
    if "no-new-privileges" not in present:
        extra += ["--security-opt", "no-new-privileges"]
    return head + extra + rest


def run_process(
    argv: list[str],
    *,
    timeout: float | None = None,
    cancel: threading.Event | None = None,
    cwd: str | Path | None = None,
    env: dict | None = None,
    redact_values: tuple[str, ...] | list[str] | None = None,
) -> ProcessResult:
    """Run argv without a shell; kill the process tree on timeout or cancel.

    Stdout/stderr land on temporary files (avoids pipe-buffer deadlock). While the
    process runs, new bytes are teed line-by-line into ``attestra.scanner`` and
    ``raw/scan-*/live.log`` when [[attestra.runner.scan_log.scan_log_context]] is bound
    (or when ``redact_values`` / context supply redaction).
    """
    for a in argv:
        assert_safe_cli_arg(a)
    timeout = timeout if timeout is not None else config.SCANNER_TIMEOUT_S
    from attestra.runner import k8s_jobs
    from attestra.runner.scan_log import current_scan_log_context, make_stream_tees

    if argv[:2] == ["docker", "run"] and k8s_jobs.enabled():
        # Container platforms: the same scanner invocation runs as a Kubernetes Job (no Docker socket).
        return k8s_jobs.run_docker_argv(argv, timeout=timeout, cancel=cancel)
    if argv[:2] == ["docker", "run"]:
        argv = harden_docker_run(argv)
    # Output goes to temporary files, not pipes: a scanner that prints more than the pipe
    # buffer (about 4 KB on Windows) would otherwise block forever while we only poll.
    # Separate write (child) and read (tee) handles so seeking the tee does not move the
    # child's shared file offset (which would corrupt or stall live stdout).
    out_path = err_path = None
    out_write = err_write = out_read = err_read = None
    stdout = stderr = b""
    timed_out = cancelled = False
    proc = None
    try:
        out_write = tempfile.NamedTemporaryFile(delete=False)
        err_write = tempfile.NamedTemporaryFile(delete=False)
        out_path, err_path = out_write.name, err_write.name
        out_read = open(out_path, "rb")
        err_read = open(err_path, "rb")
        kwargs: dict = {
            "args": argv,
            "stdin": subprocess.DEVNULL,
            "stdout": out_write,
            "stderr": err_write,
            "cwd": str(cwd) if cwd else None,
            "env": env,
        }
        if sys.platform != "win32":
            kwargs["start_new_session"] = True
        else:
            # New process group (tree kill) and no console window for the hidden worker.
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                subprocess, "CREATE_NO_WINDOW", 0
            )

        ctx = current_scan_log_context()
        redact = tuple(redact_values) if redact_values is not None else (ctx.redact_values if ctx else ())
        tees = make_stream_tees(
            out_read,
            err_read,
            redact_values=redact,
            scan_run_id=ctx.scan_run_id if ctx else 0,
            tool=ctx.tool if ctx else "",
            out_dir=ctx.out_dir if ctx else None,
            kind=ctx.kind if ctx else "scan",
        )

        proc = subprocess.Popen(**kwargs)
        # Parent no longer needs the write ends; child keeps its dups.
        out_write.close()
        err_write.close()
        out_write = err_write = None
        deadline = time.monotonic() + timeout
        while proc.poll() is None:
            for tee in tees:
                tee.poll()
            if cancel is not None and cancel.is_set():
                cancelled = True
                _kill_process_tree(proc)
                break
            if time.monotonic() >= deadline:
                timed_out = True
                _kill_process_tree(proc)
                break
            time.sleep(0.5)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            proc.wait(timeout=10)
        for tee in tees:
            tee.poll()
            tee.flush()
        out_read.seek(0)
        err_read.seek(0)
        stdout, stderr = out_read.read(), err_read.read()
    finally:
        for fh in (out_write, err_write, out_read, err_read):
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        for path in (out_path, err_path):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass
    return ProcessResult(
        returncode=proc.returncode if proc is not None and proc.returncode is not None else -1,
        stdout=stdout or b"",
        stderr=stderr or b"",
        timed_out=timed_out,
        cancelled=cancelled,
    )


# ------------------------------------------------------------------ docker helpers

CONTAINER_OUT = "/out"
CONTAINER_SRC = "/src"


def is_ip_literal(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


_WIN_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def join_docker_host_path(host_data: str, *rel_parts: str) -> str:
    """Join a host data dir with relative parts using the host path style.

    The worker runs on Linux, so ``pathlib.Path`` would treat a Windows
    ``C:\\...`` value as one filename and insert a forward slash. Docker Desktop
    needs a real Windows path (backslashes) for nested ``docker run -v``.
    """
    host_data = host_data.strip().strip('"').strip("'")
    parts = [p for p in rel_parts if p and p not in (".",)]
    windows = bool(_WIN_DRIVE.match(host_data) or "\\" in host_data)
    if windows:
        base = host_data.replace("/", "\\").rstrip("\\")
        if not parts:
            return base
        return base + "\\" + "\\".join(p.replace("/", "\\") for p in parts)
    base = host_data.rstrip("/")
    if not parts:
        return base
    return base + "/" + "/".join(parts)


def docker_host_path(path: Path | str) -> str:
    """Absolute host path for ``docker run -v`` (Docker Desktop accepts ``E:\\dir`` on Windows).

    When the worker itself runs in Compose, container paths under ``ATTESTRA_DATA_DIR``
    are not visible to the host Docker engine. Set ``ATTESTRA_DOCKER_HOST_DATA_DIR`` to the
    host bind-mount of that data dir so nested scanner ``-v`` mounts resolve on the host.
    """
    # @lat: [[architecture#Local Docker Compose]]
    resolved = Path(path).resolve()
    host_data = os.environ.get("ATTESTRA_DOCKER_HOST_DATA_DIR", "").strip()
    if host_data:
        data_dir = Path(config.DATA_DIR).resolve()
        try:
            rel = resolved.relative_to(data_dir)
        except ValueError:
            return str(resolved)
        return join_docker_host_path(host_data, *rel.parts)
    return str(resolved)


def new_container_name(tool: str) -> str:
    return f"attestra-{tool.replace('_', '-')}-{uuid.uuid4().hex[:12]}"


def prepare_docker_bind_mount(path: Path | str, *, writable: bool) -> None:
    """Relax bind-mount modes so a non-root scanner image can use worker-created paths.

    Compose workers often run as uid ``attestra`` (10001) while images like ZAP/testssl run as
    uid 1000. Bind mounts keep the worker's 0755/0700/0600 modes, so the scanner then hits
    ``Permission denied`` writing reports or reading auth secrets. Call this immediately
    before ``docker run``: writable dirs become ``0777`` (and files ``0666``); read-only
    secret dirs become ``0755`` with files ``0644``. Modes are best-effort (ignored when
    the filesystem cannot represent them, e.g. some Windows host paths).
    """
    # @lat: [[runner#Scanner runs#Docker bind mounts]]
    root = Path(path)
    if not root.exists():
        return
    dir_mode = 0o0777 if writable else 0o0755
    file_mode = 0o0666 if writable else 0o0644
    try:
        if root.is_dir():
            root.chmod(dir_mode)
            for child in root.iterdir():
                try:
                    if child.is_dir():
                        child.chmod(dir_mode)
                    elif child.is_file():
                        child.chmod(file_mode)
                except OSError:
                    pass
        elif root.is_file():
            root.chmod(file_mode)
    except OSError:
        pass


def prepare_docker_bind_mounts(mounts: list[tuple[Path | str, str, str]]) -> None:
    """Apply [[prepare_docker_bind_mount]] to each docker ``-v`` source from ``docker_mounts``."""
    for src, _dst, mode in mounts:
        prepare_docker_bind_mount(src, writable=str(mode).startswith("rw"))


def docker_run_argv(
    image: str,
    *,
    name: str,
    mounts: list[tuple[Path | str, str, str]] = (),
    add_hosts: list[tuple[str, str]] = (),
    entrypoint: str | None = None,
    args: list[str] = (),
    extra_flags: list[str] = (),
) -> list[str]:
    """``docker run`` for one scanner container: removed afterwards, named so it can be stopped.

    ``mounts`` is (host path, container path, "ro"|"rw"). ``add_hosts`` pins a host name to the
    gate's resolved IP inside the container; IP literals need no pin.
    """
    argv = ["docker", "run", "--rm", "--name", name, "--security-opt", "no-new-privileges"]
    for host, ip in add_hosts:
        if host and not is_ip_literal(host):
            argv += ["--add-host", f"{host}:{ip}"]
    for src, dst, mode in mounts:
        argv += ["-v", f"{docker_host_path(src)}:{dst}:{mode}"]
    argv += list(extra_flags)  # e.g. --shm-size for a headless browser
    if entrypoint:
        argv += ["--entrypoint", entrypoint]
    argv.append(require_digest_image(image))
    argv += list(args)
    return argv


def stop_container(name: str) -> None:
    """Stop and remove one named scanner container (only ever the one this run started)."""
    if not name or not name.startswith("attestra-"):
        return
    from attestra.runner import k8s_jobs

    if k8s_jobs.enabled():
        k8s_jobs.stop(name)
        return
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False, timeout=60)
    except Exception:
        pass


def _tail(data: bytes, n: int = 1500, redact_values=()) -> str:
    return redact_text(data.decode("utf-8", errors="replace"), redact_values).strip()[-n:]


def _report_failure_detail(result: ProcessResult, redact) -> str:
    """Prefer a clear host/IO error from stdout over a long Java stderr stack."""
    stdout_tail = _tail(result.stdout, redact_values=redact)
    stderr_tail = _tail(result.stderr, redact_values=redact)
    combined = f"{stdout_tail}\n{stderr_tail}"
    if "Permission denied" in combined or "PermissionError" in combined:
        # Surface the real DooD mount failure; ZAP often still logs CoreAPI.generateReport noise.
        return stdout_tail or stderr_tail
    return stderr_tail or stdout_tail


_REDACT_PATTERNS = (
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)(\s*[:=]\s*)[^\r\n]+"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED-JWT]"),
)
TOOL_LOG_MAX_BYTES = 2_000_000


def redact_text(text: str, redact_values=()) -> str:
    """Mask known secret values plus anything that looks like a session header/token."""
    for v in sorted({str(x) for x in redact_values or () if x and len(str(x)) >= 4}, key=len, reverse=True):
        text = text.replace(v, "[REDACTED]")
    for rx, repl in _REDACT_PATTERNS:
        text = rx.sub(repl, text)
    return text


class ScannerAdapter(ABC):
    name: str
    import_tool: str  # zap|nuclei|trivy|sarif
    out_name: str = ""  # report file name inside out_dir (default <name>-out.json)
    image_key: str = ""  # key in config.SCANNER_IMAGES when the tool can run in Docker
    # AASI V5.1: AI scanners set False so Docker is never used even if an image env is set.
    allows_docker: bool = True
    default_timeout_s: int | None = None  # per-tool default; None uses ATTESTRA_SCANNER_TIMEOUT_S
    report_on_stdout: bool = False  # the tool prints its report instead of writing a file
    # When set, the tool's (redacted) output is kept next to the report for troubleshooting,
    # e.g. "nuclei-stderr.log". tool_log_streams picks stdout and/or stderr.
    tool_log_name: str = ""
    tool_log_streams: tuple[str, ...] = ("stderr",)
    empty_report_ok: bool = False  # an empty report with exit code 0 means "no findings"
    # L-01: optional adapter metadata (capabilities, safety tier, resource profile, licence…).
    # None means "use sdk.DEFAULT_META[name]" so the 11 existing adapters need no edit.
    meta = None
    # L-02: bump when the adapter's argv/parsing contract changes; recorded per run.
    adapter_version: str = ""

    @abstractmethod
    def available(self) -> bool: ...

    def effective_meta(self):
        """``self.meta`` or the SDK default for this adapter name (None when unknown)."""
        from attestra.runner.scanners import sdk

        return sdk.meta_for(self)

    def health(self) -> dict:
        """Value-free readiness report (never runs the tool against a target)."""
        from attestra.runner.scanners import sdk

        return sdk.default_health(self)

    def stamp_result(self, result: ScannerResult) -> ScannerResult:
        """L-02: record adapter and tool version in ``result.extra`` (idempotent)."""
        from attestra.runner.scanners import sdk

        if not isinstance(result.extra, dict):
            result.extra = {}
        result.extra.setdefault("adapter_version", sdk.adapter_version(self))
        if result.tool_version:
            result.extra.setdefault("tool_version", result.tool_version)
        return result

    @abstractmethod
    def version(self) -> str: ...

    @abstractmethod
    def build_argv(self, target: PinnedTarget | str, *, out_file: Path, profile: str = "baseline") -> list[str]: ...

    def resolve_output(self, out_file: Path) -> Path:
        """Where the tool actually wrote its report (some tools add their own suffix)."""
        return out_file

    def timeout_s(self) -> int:
        """ATTESTRA_SCANNER_TIMEOUT_<TOOL>, else the tool default, else ATTESTRA_SCANNER_TIMEOUT_S."""
        own = os.environ.get(f"ATTESTRA_SCANNER_TIMEOUT_{self.name.upper()}", "").strip()
        if own.isdigit():
            return int(own)
        return max(self.default_timeout_s or 0, config.SCANNER_TIMEOUT_S)

    # -------------------------------------------------------------- docker mode

    def configured_image(self) -> str:
        """``config.SCANNER_IMAGES[image_key]``, else ``ATTESTRA_IMAGE_<KEY>`` (new adapters
        whose key INT has not added to config yet). Empty string when unset."""
        if not self.image_key:
            return ""
        image = config.SCANNER_IMAGES.get(self.image_key)
        if image is None:
            image = os.environ.get(f"ATTESTRA_IMAGE_{self.image_key.upper()}", "")
        return (image or "").strip()

    def image_ref(self) -> str:
        return require_digest_image(self.configured_image())

    def image_configured(self) -> bool:
        image = self.configured_image()
        if not image:
            return False
        return "@sha256:" in image and not config.image_is_placeholder(image)

    def uses_docker(self) -> bool:
        if not self.allows_docker:
            return False
        return self.image_configured() and docker_available()

    def docker_args(self, target: PinnedTarget | str, *, out_file: Path, profile: str = "baseline", **opts) -> list[str]:
        """Arguments after the image name (report written under /out)."""
        raise NotImplementedError

    def docker_mounts(self, target: PinnedTarget | str, *, out_file: Path) -> list[tuple[Path | str, str, str]]:
        return [(out_file.parent, CONTAINER_OUT, "rw")]

    docker_entrypoint: str | None = None

    def build_docker_argv(
        self, target: PinnedTarget | str, *, out_file: Path, profile: str = "baseline", name: str = "", **opts
    ) -> list[str]:
        hosts = [(target.host, target.ip)] if isinstance(target, PinnedTarget) else []
        mounts = list(self.docker_mounts(target, out_file=out_file))
        # Covers uid-mismatched images (e.g. testssl uid 1000 vs worker 10001).
        prepare_docker_bind_mounts(mounts)
        return docker_run_argv(
            self.image_ref(),
            name=name or new_container_name(self.name),
            mounts=mounts,
            add_hosts=hosts,
            entrypoint=self.docker_entrypoint,
            args=self.docker_args(target, out_file=out_file, profile=profile, **opts),
        )

    def unavailable_reason(self) -> str:
        if not self.allows_docker:
            root = config.shared_env_root()
            return (
                f"{self.name} cannot run: install the tool into the shared env at {root} "
                f"(set ATTESTRA_SHARED_ENV_ROOT); Docker is not used for this adapter"
            )
        if self.image_key and docker_available() and not self.image_configured():
            return (
                f"{self.name} cannot run: set ATTESTRA_IMAGE_{self.image_key.upper()} to a digest-pinned image "
                "(name@sha256:...) and restart the worker"
            )
        hint = "start Docker Desktop" if self.image_key else f"install {self.name}"
        return f"{self.name} cannot run on this machine: docker was not found and the {self.name} tool is not installed ({hint})"

    def _write_tool_log(self, out_dir: Path, result: ProcessResult, redact=()) -> None:
        """Keep the tool's redacted output as ``tool_log_name`` in out_dir (never raises)."""
        _write_tool_log_impl(self, out_dir, result, redact)

    def validate_report(self, raw: bytes) -> str | None:
        """Return an error when the report cannot be read by the importer."""
        from attestra import importers

        try:
            importers.parse(self.import_tool, raw)
        except Exception as exc:  # noqa: BLE001 - any parse error means an unusable report
            return f"{self.name} output could not be read as {self.import_tool}: {exc}"[:500]
        return None

    def scan(
        self,
        pin: PinnedTarget | str,
        *,
        out_dir: Path,
        cancel: threading.Event | None = None,
        profile: str = "baseline",
        **opts,
    ) -> ScannerResult:
        return self.stamp_result(self._scan(pin, out_dir=out_dir, cancel=cancel, profile=profile, **opts))

    def _scan(
        self,
        pin: PinnedTarget | str,
        *,
        out_dir: Path,
        cancel: threading.Event | None = None,
        profile: str = "baseline",
        **opts,
    ) -> ScannerResult:
        # Secret values to mask in any kept log / error text (never passed to the tool).
        redact = tuple(opts.pop("redact_values", ()) or ())
        config.ensure_dirs()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / (self.out_name or f"{self.name}-out.json")
        if out_file.exists():
            out_file.unlink()  # never import a report left over from an earlier attempt
        container = ""
        digest = ""
        if self.uses_docker():
            container = new_container_name(self.name)
            argv = self.build_docker_argv(pin, out_file=out_file, profile=profile, name=container, **opts)
            digest = self.image_ref().split("@", 1)[-1]
        elif self.available():
            argv = self.build_argv(pin, out_file=out_file, profile=profile, **opts)
        else:
            return ScannerResult(tool=self.name, tool_version=self.version(), error=self.unavailable_reason())
        version = self.version() if not container else f"{self.name} (docker)"
        timeout = self.timeout_s()
        # Prefer durable scan_log_context redact; kwargs fill gaps for direct callers.
        result = run_process(argv, cancel=cancel, timeout=timeout, redact_values=redact)
        self._write_tool_log(out_dir, result, redact)
        if result.cancelled or result.timed_out:
            stop_container(container)
            return ScannerResult(
                tool=self.name,
                tool_version=version,
                image_digest=digest,
                error="" if result.cancelled else f"{self.name} timed out after {timeout}s",
                extra={"cancelled": result.cancelled, "timed_out": result.timed_out, "stderr": _tail(result.stderr, redact_values=redact)},
            )
        out_file = self.resolve_output(out_file)
        if not out_file.exists():
            if self.report_on_stdout and result.stdout.strip():
                out_file.write_bytes(result.stdout)
            elif self.empty_report_ok and result.returncode == 0:
                out_file.write_bytes(b"")
        extra = {"returncode": result.returncode, "argv": argv, "stderr": _tail(result.stderr, redact_values=redact)}
        sr = ScannerResult(
            tool=self.name, tool_version=version, image_digest=digest, import_tool=self.import_tool, extra=extra
        )
        if not out_file.exists():
            detail = _report_failure_detail(result, redact)
            sr.error = f"{self.name} wrote no report (exit code {result.returncode}): {detail}"[:1500]
            return sr
        problem = self.validate_report(out_file.read_bytes())
        if problem:
            detail = _report_failure_detail(result, redact)
            sr.error = f"{problem} (exit code {result.returncode}). {detail}"[:1500]
            return sr
        # A valid report is success even with a non-zero exit code (ZAP 1/2 on WARN/FAIL, semgrep 1 on findings).
        sr.raw_path = out_file
        return sr


def _write_tool_log_impl(adapter, out_dir: Path, result: ProcessResult, redact) -> None:
    if not adapter.tool_log_name:
        return
    try:
        parts = []
        for stream in adapter.tool_log_streams:
            data = result.stdout if stream == "stdout" else result.stderr
            if len(adapter.tool_log_streams) > 1:
                parts.append(f"===== {stream} =====\n")
            parts.append(data[-TOOL_LOG_MAX_BYTES:].decode("utf-8", errors="replace"))
        status = "cancelled" if result.cancelled else ("timed out" if result.timed_out else "finished")
        parts.append(f"\n===== exit code {result.returncode} ({status}) =====\n")
        (out_dir / adapter.tool_log_name).write_text(redact_text("".join(parts), redact), encoding="utf-8")
    except Exception:  # noqa: BLE001 - diagnostics only
        pass


def require_digest_image(image: str) -> str:
    return config.require_image_digest(image)
