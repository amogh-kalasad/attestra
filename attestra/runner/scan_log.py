"""Live scanner log tee: worker logger + growing ``live.log`` under the scan out dir.

[[attestra/runner/scanners/base.py#run_process]] keeps stdout/stderr on temp files (no
pipe deadlock) and periodically drains new bytes into redacted log lines. Durable jobs
bind [[scan_log_context]] so every nested ``run_process`` call is tagged with scan id
and tool without changing adapter signatures.
"""
# @lat: [[runner#Scanner runs#Timeouts and output]]

from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

LIVE_LOG_NAME = "live.log"
LINE_MAX = 4096
LIVE_LOG_MAX_BYTES = 2_000_000
_MAX_LINES_PER_SEC = 40

_log = logging.getLogger("attestra.scanner")


@dataclass(frozen=True)
class ScanLogContext:
    """Bound by the durable worker around ``adapter.scan``."""

    scan_run_id: int = 0
    tool: str = ""
    out_dir: Path | None = None
    redact_values: tuple[str, ...] = ()


_CTX: ContextVar[ScanLogContext | None] = ContextVar("attestra_scan_log_ctx", default=None)


def current_scan_log_context() -> ScanLogContext | None:
    return _CTX.get()


@contextmanager
def scan_log_context(
    *,
    scan_run_id: int,
    tool: str,
    out_dir: Path | None,
    redact_values: tuple[str, ...] | list[str] = (),
) -> Iterator[ScanLogContext]:
    """Bind live-log context for the duration of one scanner invocation."""
    ctx = ScanLogContext(
        scan_run_id=int(scan_run_id or 0),
        tool=str(tool or ""),
        out_dir=Path(out_dir) if out_dir else None,
        redact_values=tuple(str(v) for v in (redact_values or ()) if v),
    )
    if ctx.out_dir is not None:
        try:
            ctx.out_dir.mkdir(parents=True, exist_ok=True)
            live = ctx.out_dir / LIVE_LOG_NAME
            # Truncate at scan start so a re-queue does not append to a prior run.
            live.write_text("", encoding="utf-8")
            try:
                live.chmod(0o666)
            except OSError:
                pass
        except OSError:
            _log.debug("live.log init soft-fail scan=%s", ctx.scan_run_id, exc_info=True)
    token = _CTX.set(ctx)
    try:
        yield ctx
    finally:
        _CTX.reset(token)


@dataclass
class _StreamTee:
    """Drain a growing temp file into logger + live.log, line by line."""

    name: str  # stdout | stderr
    fh: object
    redact_values: tuple[str, ...] = ()
    scan_run_id: int = 0
    tool: str = ""
    live_path: Path | None = None
    offset: int = 0
    partial: bytes = b""
    _line_times: list[float] = field(default_factory=list)
    _live_bytes: int = 0
    _truncated_note: bool = False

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
        prefix = f"scan={self.scan_run_id} tool={self.tool or '-'} {self.name}"
        try:
            _log.info("%s %s", prefix, text)
        except Exception:
            pass
        if self.live_path is None:
            return
        if self._live_bytes >= LIVE_LOG_MAX_BYTES:
            if not self._truncated_note:
                self._append_live(f"…[live.log truncated at {LIVE_LOG_MAX_BYTES} bytes]\n")
                self._truncated_note = True
            return
        line = f"[{self.name}] {text}\n"
        self._append_live(line)

    def _append_live(self, line: str) -> None:
        if self.live_path is None:
            return
        try:
            data = line.encode("utf-8", errors="replace")
            with self.live_path.open("ab") as out:
                out.write(data)
            self._live_bytes += len(data)
        except OSError:
            pass


def make_stream_tees(
    out_fh,
    err_fh,
    *,
    redact_values: tuple[str, ...] = (),
    scan_run_id: int = 0,
    tool: str = "",
    out_dir: Path | None = None,
) -> tuple[_StreamTee, _StreamTee]:
    live = (Path(out_dir) / LIVE_LOG_NAME) if out_dir else None
    common = dict(
        redact_values=redact_values,
        scan_run_id=scan_run_id,
        tool=tool,
        live_path=live,
    )
    return (
        _StreamTee(name="stdout", fh=out_fh, **common),
        _StreamTee(name="stderr", fh=err_fh, **common),
    )


def live_log_path_for_scan(scan_run_id: int) -> Path:
    """Canonical live.log path for a scan run under DATA_DIR."""
    from attestra import config

    return config.DATA_DIR / "raw" / f"scan-{int(scan_run_id)}" / LIVE_LOG_NAME


_CHUNK_MAX = 64 * 1024
_FALLBACK_TOOL_LOGS = (
    LIVE_LOG_NAME,
    "zap-output.log",
    "nuclei-stderr.log",
    "webcheck-tool.log",
)


def read_scan_log_chunk(scan_run_id: int, *, offset: int = 0, tool: str = "") -> dict:
    """Return a byte-offset chunk of the scan live log for the poll API.

    Prefers ``live.log``; when the run is finished and live.log is missing, falls
    back to known tool log filenames under the same out dir. Follows storage
    URI sidecars via [[attestra/storage/resolve.py#read_path_bytes]].
    """
    from attestra import config
    from attestra.storage.resolve import parse_sidecar_uri, read_path_bytes

    out_dir = (config.DATA_DIR / "raw" / f"scan-{int(scan_run_id)}").resolve()
    root = (config.DATA_DIR / "raw").resolve()
    if not str(out_dir).startswith(str(root)):
        raise LookupError("scan log not found")

    offset = max(0, int(offset or 0))
    names = [LIVE_LOG_NAME]
    # Tool-specific fallbacks after the run (live.log may be empty on older builds).
    if tool == "zap":
        names.append("zap-output.log")
    elif tool == "nuclei":
        names.append("nuclei-stderr.log")
    names.extend(n for n in _FALLBACK_TOOL_LOGS if n not in names)

    path: Path | None = None
    for name in names:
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
    # Decode lossily so mid-chunk UTF-8 splits do not break the UI.
    text = chunk.decode("utf-8", errors="replace")
    return {
        "offset": offset + len(chunk),
        "text": text,
        "bytes_total": total,
        "path": path.name,
    }
