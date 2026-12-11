"""Live worker log mirror: same lines as ``docker compose logs -f worker`` for one scan.

While [[scan_log_context]] is bound, a logging handler mirrors ``attestra.*`` records
into ``DATA_DIR/raw/scan-{id}/live.log`` (redacted). [[attestra/runner/scanners/base.py#run_process]]
also tees tool stdout/stderr into logger ``attestra.scanner``, so those lines appear in
both Docker logs and ``live.log``. The UI tails the file via poll or SSE.
"""
# @lat: [[runner#Scanner runs#Timeouts and output]]

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

LIVE_LOG_NAME = "live.log"
LINE_MAX = 4096
LIVE_LOG_MAX_BYTES = 2_000_000
_MAX_LINES_PER_SEC = 80

_log = logging.getLogger("attestra.scanner")
_FMT = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S")


@dataclass(frozen=True)
class ScanLogContext:
    """Bound by the durable worker around ``adapter.scan`` or Elite ``run_execution``."""

    scan_run_id: int = 0
    tool: str = ""
    out_dir: Path | None = None
    redact_values: tuple[str, ...] = ()
    # ``scan`` → auto-scanners; ``automated`` → Elite automated security testing.
    kind: str = "scan"

    @property
    def label(self) -> str:
        return "automated" if self.kind == "automated" else "scan"


_CTX: ContextVar[ScanLogContext | None] = ContextVar("attestra_scan_log_ctx", default=None)


def current_scan_log_context() -> ScanLogContext | None:
    return _CTX.get()


class _LiveLogHandler(logging.Handler):
    """Append formatted log records to live.log (mirrors worker Docker stdout)."""

    def __init__(self, path: Path, *, redact_values: tuple[str, ...] = (), max_bytes: int = LIVE_LOG_MAX_BYTES):
        super().__init__(level=logging.INFO)
        self.path = path
        self.redact_values = redact_values
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._bytes = 0
        self._truncated = False
        self.setFormatter(_FMT)
        try:
            if path.is_file():
                self._bytes = path.stat().st_size
        except OSError:
            self._bytes = 0

    def emit(self, record: logging.LogRecord) -> None:
        try:
            from attestra.runner.scanners.base import redact_text

            line = self.format(record)
            if len(line) > LINE_MAX:
                line = line[: LINE_MAX - 12] + "…[truncated]"
            line = redact_text(line, self.redact_values)
            data = (line + "\n").encode("utf-8", errors="replace")
            with self._lock:
                if self._bytes >= self.max_bytes:
                    if not self._truncated:
                        note = f"…[live.log truncated at {self.max_bytes} bytes]\n".encode()
                        with self.path.open("ab") as out:
                            out.write(note)
                        self._bytes += len(note)
                        self._truncated = True
                    return
                with self.path.open("ab") as out:
                    out.write(data)
                self._bytes += len(data)
        except Exception:
            # Never raise from logging into the worker.
            pass


@contextmanager
def scan_log_context(
    *,
    scan_run_id: int,
    tool: str,
    out_dir: Path | None,
    redact_values: tuple[str, ...] | list[str] = (),
    kind: str = "scan",
) -> Iterator[ScanLogContext]:
    """Bind live-log context and mirror ``attestra.*`` logs into live.log."""
    kind_norm = "automated" if str(kind or "").lower() in ("automated", "automated_vapt", "elite") else "scan"
    ctx = ScanLogContext(
        scan_run_id=int(scan_run_id or 0),
        tool=str(tool or ""),
        out_dir=Path(out_dir) if out_dir else None,
        redact_values=tuple(str(v) for v in (redact_values or ()) if v),
        kind=kind_norm,
    )
    handler: _LiveLogHandler | None = None
    root = logging.getLogger("attestra")
    live: Path | None = None
    if ctx.out_dir is not None:
        try:
            ctx.out_dir.mkdir(parents=True, exist_ok=True)
            live = ctx.out_dir / LIVE_LOG_NAME
            live.write_text("", encoding="utf-8")
            try:
                live.chmod(0o666)
            except OSError:
                pass
            handler = _LiveLogHandler(live, redact_values=ctx.redact_values)
            root.addHandler(handler)
        except OSError:
            _log.debug("live.log init soft-fail %s=%s", ctx.label, ctx.scan_run_id, exc_info=True)
    token = _CTX.set(ctx)
    try:
        _log.info(
            "%s %s (%s) live log stream started",
            ctx.label,
            ctx.scan_run_id,
            ctx.tool or "-",
        )
        yield ctx
        _log.info("%s %s (%s) live log stream ended", ctx.label, ctx.scan_run_id, ctx.tool or "-")
    finally:
        _CTX.reset(token)
        if handler is not None:
            try:
                root.removeHandler(handler)
                handler.close()
            except Exception:
                pass


@dataclass
class _StreamTee:
    """Drain a growing temp file into the worker logger (Docker logs + live.log via handler)."""

    name: str  # stdout | stderr
    fh: object
    redact_values: tuple[str, ...] = ()
    scan_run_id: int = 0
    tool: str = ""
    kind: str = "scan"
    offset: int = 0
    partial: bytes = b""
    _line_times: list[float] = field(default_factory=list)

    @property
    def label(self) -> str:
        return "automated" if self.kind == "automated" else "scan"

    def poll(self) -> None:
        try:
            self.fh.seek(self.offset)
            chunk = self.fh.read() or b""
        except OSError:
            return
        if not chunk:
            return
        self.offset += len(chunk)
        data = self.partial + chunk
        while True:
            nl = data.find(b"\n")
            if nl < 0:
                self.partial = data
                break
            raw_line, data = data[:nl], data[nl + 1 :]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            self._emit(raw_line)
        self.partial = data

    def flush(self) -> None:
        if self.partial:
            self._emit(self.partial)
            self.partial = b""

    def _emit(self, raw: bytes) -> None:
        from attestra.runner.scanners.base import redact_text

        now = time.monotonic()
        self._line_times = [t for t in self._line_times if now - t < 1.0]
        if len(self._line_times) >= _MAX_LINES_PER_SEC:
            return
        self._line_times.append(now)

        text = raw.decode("utf-8", errors="replace")
        if len(text) > LINE_MAX:
            text = text[: LINE_MAX - 12] + "…[truncated]"
        text = redact_text(text, self.redact_values).rstrip("\r")
        if not text.strip():
            return
        # Same channel as docker compose logs -f worker; live.log mirrors via _LiveLogHandler.
        # Compact form matches WorkerPool job lines: ``scan 42 (zap) stdout: …``
        try:
            _log.info(
                "%s %s (%s) %s: %s",
                self.label,
                self.scan_run_id,
                self.tool or "-",
                self.name,
                text,
            )
        except Exception:
            pass


def make_stream_tees(
    out_fh,
    err_fh,
    *,
    redact_values: tuple[str, ...] = (),
    scan_run_id: int = 0,
    tool: str = "",
    out_dir: Path | None = None,
    kind: str = "scan",
) -> tuple[_StreamTee, _StreamTee]:
    del out_dir  # live.log is fed by the logging handler, not a second write path
    kind_norm = "automated" if str(kind or "").lower() in ("automated", "automated_vapt", "elite") else "scan"
    common = dict(
        redact_values=redact_values,
        scan_run_id=scan_run_id,
        tool=tool,
        kind=kind_norm,
    )
    return (
        _StreamTee(name="stdout", fh=out_fh, **common),
        _StreamTee(name="stderr", fh=err_fh, **common),
    )


def live_log_path_for_scan(scan_run_id: int) -> Path:
    """Canonical live.log path for a scan run under DATA_DIR."""
    from attestra import config

    return config.DATA_DIR / "raw" / f"scan-{int(scan_run_id)}" / LIVE_LOG_NAME


def live_log_path_for_execution(execution_id: int) -> Path:
    """Canonical live.log path for an Elite automated execution under DATA_DIR."""
    from attestra.automated_vapt.evidence.run_evidence import run_dir

    return run_dir(int(execution_id)) / LIVE_LOG_NAME


_CHUNK_MAX = 64 * 1024
_FALLBACK_TOOL_LOGS = (
    LIVE_LOG_NAME,
    "zap-output.log",
    "nuclei-stderr.log",
    "webcheck-tool.log",
)


def _read_raw_dir_log_chunk(out_dir: Path, *, offset: int = 0, names: list[str] | None = None) -> dict:
    """Shared byte-offset reader for ``DATA_DIR/raw/...`` live / tool logs."""
    from attestra import config
    from attestra.storage.resolve import parse_sidecar_uri, read_path_bytes

    root = (config.DATA_DIR / "raw").resolve()
    out_dir = out_dir.resolve()
    if not str(out_dir).startswith(str(root)):
        raise LookupError("log not found")

    offset = max(0, int(offset or 0))
    path: Path | None = None
    for name in names or [LIVE_LOG_NAME]:
        candidate = out_dir / name
        if candidate.is_file():
            path = candidate
            break
    if path is None:
        return {"offset": 0, "text": "", "bytes_total": 0, "path": ""}

    try:
        raw = path.read_bytes()
    except OSError:
        return {"offset": offset, "text": "", "bytes_total": 0, "path": path.name}

    uri = parse_sidecar_uri(raw)
    if uri is not None:
        try:
            raw = read_path_bytes(path)
        except Exception:
            return {"offset": offset, "text": "", "bytes_total": 0, "path": path.name}

    total = len(raw)
    if offset > total:
        offset = total
    chunk = raw[offset : offset + _CHUNK_MAX]
    text = chunk.decode("utf-8", errors="replace")
    return {
        "offset": offset + len(chunk),
        "text": text,
        "bytes_total": total,
        "path": path.name,
    }


def read_scan_log_chunk(scan_run_id: int, *, offset: int = 0, tool: str = "") -> dict:
    """Return a byte-offset chunk of the scan live log for poll / SSE.

    Prefers ``live.log`` (worker logger mirror). Falls back to tool log files when
    live.log is missing. Follows storage URI sidecars via
    [[attestra/storage/resolve.py#read_path_bytes]].
    """
    from attestra import config

    out_dir = config.DATA_DIR / "raw" / f"scan-{int(scan_run_id)}"
    names = [LIVE_LOG_NAME]
    if tool == "zap":
        names.append("zap-output.log")
    elif tool == "nuclei":
        names.append("nuclei-stderr.log")
    names.extend(n for n in _FALLBACK_TOOL_LOGS if n not in names)
    return _read_raw_dir_log_chunk(out_dir, offset=offset, names=names)


def read_execution_log_chunk(execution_id: int, *, offset: int = 0) -> dict:
    """Return a byte-offset chunk of an Elite execution ``live.log`` for poll / SSE."""
    from attestra.automated_vapt.evidence.run_evidence import run_dir

    return _read_raw_dir_log_chunk(run_dir(int(execution_id)), offset=offset, names=[LIVE_LOG_NAME])
