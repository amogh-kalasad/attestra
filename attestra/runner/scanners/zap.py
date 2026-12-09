"""ZAP adapter: runs the ZAP Docker image against the pinned target and quarantines out-of-scope reports.

The report folder is mounted at /zap/wrk, the only place zap-baseline.py / zap-full-scan.py
write their -J report. Exit codes 1 (WARN) and 2 (FAIL) still come with a valid report.

Message inclusion (request/response headers on alert instances) depends on the ZAP image and
report template: packaged ``-J`` uses traditional-json without HTTP messages; traditional-json-plus
(or uploads that already embed headers) may include them. Missing messages remain a known
limitation surfaced in validation — there is no safe verified ``-z`` config that adds them to ``-J``.

Optional authenticated scans (Phase 7 / auth-web): when ``ATTESTRA_AUTH_WEB_ENABLED`` is on and
``auth_opts`` point at a per-scan secret dir (outside ``data/raw``), the adapter mounts it
read-only at ``/zap/attestra-secrets``; the single crawl hook injects the session headers
from there (host-scoped Replacer rules), and a form context is passed as ``-n`` (plus optional
``-U <user>``). Never pass secrets via ``-z`` or other argv that ScanRun/extra would log.
Without auth opts (or with the feature flag off), behavior matches the unauthenticated baseline.
"""
# @lat: [[runner#ZAP authentication]]

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from attestra import config
from attestra.runner.authorization import AuthorizedScope, authorize_target
from attestra.runner.dns_pin import PinnedTarget
from attestra.runner.scanners import zap_crawl
from attestra.runner.scanners.base import (
    ScannerAdapter,
    ScannerResult,
    docker_available,
    docker_run_argv,
    new_container_name,
    prepare_docker_bind_mounts,
)
from attestra.runner.scanners.nuclei_policy import is_active_profile

ZAP_WRK = "/zap/wrk"
# Authenticated scans: the per-scan secret dir (outside data/raw) is mounted read-only here.
# The single Attestra hook (zap_crawl.HOOK_SOURCE) reads the auth header file from it.
ZAP_SECRETS = zap_crawl.ZAP_SECRETS
REPORT_NAME = "zap-report.json"
OUTPUT_LOG_NAME = "zap-output.log"
# Baseline spiders for ATTESTRA_ZAP_SPIDER_MINUTES (+ AJAX spider for ATTESTRA_ZAP_AJAX_MINUTES)
# and only runs passive rules; full adds the active scan. See attestra/runner/crawl.py.
SCRIPTS = {"baseline": "zap-baseline.py", "active": "zap-full-scan.py"}



_FALSE = ("0", "false", "no", "off")


def zap_silent_enabled() -> bool:
    """``ATTESTRA_ZAP_SILENT``; unset or any truthy value enables ``-z -silent`` (default on)."""
    raw = os.environ.get("ATTESTRA_ZAP_SILENT", "").strip().lower()
    return raw not in _FALSE


def merge_zap_daemon_opts(args: list[str]) -> list[str]:
    """Append or merge ``-z -silent`` so packaged zap-*.py does not pass ``-addonupdate``.

    In the official zaproxy image, ``zap-baseline.py`` / ``zap-full-scan.py`` / ``zap-api-scan.py``
    skip ``-addonupdate`` and extra ``-addoninstall`` only when ``-silent`` appears in the ``-z``
    options string. ``-silent`` also stops unsolicited "call home" / update checks. The Attestra
    hook is a Python ``--hook`` (not a ZAP add-on install) and is unaffected. Set
    ``ATTESTRA_ZAP_SILENT=0`` to restore the image default (add-on updates on startup).
    """
    if not zap_silent_enabled():
        return list(args)
    out = list(args)
    if "-z" in out:
        idx = len(out) - 1 - out[::-1].index("-z")
        if idx + 1 < len(out):
            val = str(out[idx + 1] or "")
            if "-silent" not in val.split():
                out[idx + 1] = f"{val} -silent".strip()
            return out
        out.append("-silent")
        return out
    out += ["-z", "-silent"]
    return out


def zap_script(profile: str) -> str:
    return SCRIPTS["active"] if is_active_profile(profile) else SCRIPTS["baseline"]


def _resolve_auth_wiring(
    *,
    out_file: Path,
    auth_context_path: Path | str | None = None,
    auth_opts: dict[str, Any] | None = None,
) -> tuple[str | None, str]:
    """Return ``(container_context_path, zap_user)`` when auth wiring is active.

    Auth is a no-op unless ``AUTH_WEB_ENABLED`` and a context file path is provided.
    Only ``.context`` files get ``-n``; JSON/YAML auth payloads stay on the mount for
    hooks/automation without putting secrets on argv.
    """
    if not config.AUTH_WEB_ENABLED:
        return None, ""
    opts = dict(auth_opts or {})
    raw_path = auth_context_path if auth_context_path is not None else opts.get("context_path") or opts.get(
        "auth_context_path"
    )
    zap_user = str(opts.get("user") or opts.get("zap_user") or "").strip()
    if not raw_path:
        return None, zap_user
    path = Path(raw_path)
    if not path.is_file():
        # Allow a bare filename that already lives next to the report.
        alt = out_file.parent / path.name
        path = alt if alt.is_file() else path
    if not path.is_file():
        return None, zap_user
    # Only wire -n for classic context files; never embed secrets via -z.
    if path.suffix.lower() != ".context":
        return None, zap_user
    # Context must sit on the secrets mount (preferred) or the /zap/wrk mount (report parent).
    secret_dir = opts.get("secret_dir")
    if secret_dir:
        try:
            path.resolve().relative_to(Path(secret_dir).resolve())
            return f"{ZAP_SECRETS}/{path.name}", zap_user
        except ValueError:
            pass
    try:
        path.resolve().relative_to(out_file.parent.resolve())
    except ValueError:
        return None, zap_user
    return f"{ZAP_WRK}/{path.name}", zap_user


def _resolve_secret_mount(*, out_file: Path, auth_opts: dict[str, Any] | None) -> Path | None:
    """Return the host secret dir to mount read-only at ZAP_SECRETS, or None.

    No-op unless the auth-web flag is on and ``auth_opts['headers_file']`` (written by
    auth_web.scan_auth into a per-scan secret dir) exists. The secret dir must NOT be
    the raw report dir: secrets never land in data/raw.
    """
    if not config.AUTH_WEB_ENABLED:
        return None
    opts = dict(auth_opts or {})
    raw = opts.get("headers_file") or opts.get("secret_dir")
    if not raw:
        return None
    path = Path(raw)
    secret_dir = path if path.is_dir() else path.parent
    if path.is_file() and path.name != zap_crawl.AUTH_DATA_NAME:
        return None
    if not (secret_dir / zap_crawl.AUTH_DATA_NAME).is_file() and not opts.get("context_path"):
        return None
    if secret_dir.resolve() == out_file.parent.resolve():
        raise ValueError("ZAP auth secrets must not live in the raw report dir")
    return secret_dir


class ZapAdapter(ScannerAdapter):
    name = "zap"
    import_tool = "zap"
    image_key = "zap"
    out_name = REPORT_NAME
    tool_log_name = OUTPUT_LOG_NAME  # zap-baseline prints its progress + errors on stdout
    tool_log_streams = ("stdout", "stderr")
    default_timeout_s = 1800  # the active (full) scan takes much longer than the baseline

    def available(self) -> bool:
        # ZAP only runs in Docker, from a configured digest-pinned image.
        return docker_available() and self.image_configured()

    def version(self) -> str:
        return "zap"

    def build_argv(
        self,
        target: PinnedTarget | str,
        *,
        out_file: Path,
        profile: str = "baseline",
        name: str = "",
        auth_context_path: Path | str | None = None,
        auth_opts: dict[str, Any] | None = None,
        crawl=None,
        deny_urls=(),
        **_opts,
    ) -> list[str]:
        if not isinstance(target, PinnedTarget):
            raise ValueError("ZAP requires a PinnedTarget")
        image = self.image_ref()
        target_url = f"{target.scheme}://{target.host_header}/"
        # Crawl: traditional spider (-m) + AJAX spider (-j) and extra start URLs via the hook file.
        spider_min, ajax_min, _fit_note = _crawl_minutes(self, crawl, profile)
        zap_crawl.write_crawl_files(
            out_file.parent,
            zap_crawl.crawl_config(
                _crawl_plan(target, crawl, spider_min, ajax_min),
                host_header=target.host_header, scheme=target.scheme, deny_urls=deny_urls,
            ),
        )
        crawl_opts = zap_crawl.crawl_args(spider_min, ajax_min, hook_path=f"{ZAP_WRK}/{zap_crawl.HOOK_NAME}")
        args = [zap_script(profile), "-t", target_url, "-J", out_file.name, *crawl_opts, "-T", "10"]
        args = merge_zap_daemon_opts(args)
        ctx_path, zap_user = _resolve_auth_wiring(
            out_file=out_file,
            auth_context_path=auth_context_path,
            auth_opts=auth_opts,
        )
        if ctx_path:
            args += ["-n", ctx_path]
            if zap_user:
                args += ["-U", zap_user]
        # ZAP's scripts accept only ONE --hook (the last one wins). Auth header injection
        # therefore lives in the crawl hook above; it reads the headers from this mount.
        mounts: list[tuple[Path | str, str, str]] = [(out_file.parent, ZAP_WRK, "rw")]
        secret_dir = _resolve_secret_mount(out_file=out_file, auth_opts=auth_opts)
        if secret_dir is not None:
            mounts.append((secret_dir, ZAP_SECRETS, "ro"))
        # Worker uid (e.g. attestra 10001) often differs from the ZAP image uid (1000).
        prepare_docker_bind_mounts(mounts)
        # The host name is always pinned to the gate's IP (--add-host) so ZAP cannot resolve elsewhere.
        return docker_run_argv(
            image,
            name=name or new_container_name(self.name),
            mounts=mounts,
            add_hosts=[(target.host, target.ip)],
            args=args,
            extra_flags=[zap_crawl.SHM_SIZE] if ajax_min else [],
        )

    def build_docker_argv(self, target, *, out_file: Path, profile: str = "baseline", name: str = "", **opts):
        return self.build_argv(target, out_file=out_file, profile=profile, name=name, **opts)

    def quarantine_if_out_of_scope(self, report: bytes, scope: AuthorizedScope) -> str | None:
        """Return reason string if any site URL is out of scope."""
        try:
            doc = json.loads(report)
        except json.JSONDecodeError:
            return "invalid ZAP JSON"
        sites = doc.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]
        for site in sites:
            name = site.get("@name") or site.get("name") or ""
            if not name:
                continue
            try:
                authorize_target(scope, name, "url")
                # Also check instance URIs
                for alert in site.get("alerts") or []:
                    for inst in alert.get("instances") or []:
                        uri = inst.get("uri") or ""
                        if uri:
                            authorize_target(scope, uri, "url")
            except Exception as exc:
                return str(exc)
        return None

    def scan(  # type: ignore[override]
        self,
        pin: PinnedTarget | str,
        *,
        out_dir: Path,
        cancel=None,
        profile: str = "baseline",
        scope: AuthorizedScope | None = None,
        auth_context_path: Path | str | None = None,
        auth_opts: dict[str, Any] | None = None,
        **opts,
    ) -> ScannerResult:
        if scope is not None and "deny_urls" not in opts:
            opts["deny_urls"] = tuple(scope.deny_urls)
        # Mid-scan session guard: a host-side watcher re-verifies the login every heartbeat;
        # on loss it re-logs in and rewrites the hook data file (the in-container hook reloads
        # it). When recovery fails the result carries a blocked auth note — never "passed".
        guard = opts.pop("session_guard", None)
        watcher = None
        if guard is not None and getattr(guard, "enabled", False):
            from attestra.auth_web import session_guard as sg

            watcher = sg.ScanWatcher(guard, cancel=cancel)
            watcher.start()
        try:
            # Phase 3 (4.1): bounded retry of recoverable ZAP failures (exit code 3, headless
            # browser crash, daemon death). Each attempt keeps its own log; see _scan_with_retries.
            sr = _scan_with_retries(
                self,
                pin,
                out_dir=out_dir,
                cancel=cancel,
                profile=profile,
                auth_context_path=auth_context_path,
                auth_opts=auth_opts,
                **opts,
            )
        finally:
            if watcher is not None:
                watcher.stop()
        if guard is not None and getattr(guard, "enabled", False):
            sr.extra["auth"] = guard.public()
            _reredact_tool_log(self, out_dir, getattr(guard, "redact_values", ()) or ())
        if scope is not None and sr.raw_path is not None and sr.raw_path.exists():
            reason = self.quarantine_if_out_of_scope(sr.raw_path.read_bytes(), scope)
            if reason:
                sr.quarantine = True
                sr.quarantine_reason = reason
        _record_crawl_summary(self, pin, out_dir, sr.extra.pop("_effective_crawl", opts.get("crawl")), profile, sr)
        _finish_execution(out_dir, sr)
        return sr


# ------------------------------------------------------------------ reliability (Phase 3, 4.1)

# Files that belong to one attempt; renamed to "attempt<N>-<name>" before a retry so the
# failed attempt's log and partial crawl evidence are preserved, never overwritten.
_ATTEMPT_FILES = (
    OUTPUT_LOG_NAME,
    zap_crawl.RESULT_NAME,
    zap_crawl.URLS_NAME,
    zap_crawl.AUTH_STATUS_NAME,
    zap_crawl.BROWSER_STATUS_NAME,
)


def _log_tail(out_dir: Path, limit: int = 20000) -> str:
    """Tail of the kept (already redacted) ZAP output log, for failure classification."""
    try:
        data = (out_dir / OUTPUT_LOG_NAME).read_bytes()[-limit:]
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _preserve_attempt(out_dir: Path, attempt: int) -> list[str]:
    kept: list[str] = []
    for name in _ATTEMPT_FILES:
        src = out_dir / name
        if not src.is_file():
            continue
        dst = out_dir / f"attempt{attempt}-{name}"
        try:
            if dst.exists():
                dst.unlink()
            src.rename(dst)
            kept.append(dst.name)
        except OSError:
            pass
    return kept


def _without_ajax(adapter, pin, crawl, profile: str):
    """Same crawl plan with the AJAX spider (headless browser) switched off."""
    spider, _ajax, _note = _crawl_minutes(adapter, crawl, profile)
    plan = _crawl_plan(pin, crawl, spider, 0)
    if crawl is not None:
        for attr in ("discovered_urls", "url_source", "scope"):
            if hasattr(crawl, attr):
                setattr(plan, attr, getattr(crawl, attr))
    return plan


def _scan_with_retries(adapter, pin, *, out_dir: Path, cancel=None, profile: str = "baseline", **opts) -> ScannerResult:
    """Run ZAP; retry recoverable failures at most ``ATTESTRA_ZAP_MAX_RETRIES`` times (default 1, cap 2).

    Browser-related failures (headless Firefox crash, /dev/shm, OOM, or an unexplained exit
    code 3 while the AJAX spider was on) are retried WITHOUT the AJAX spider, so the passive
    scan can still produce a report; the run is then PARTIAL with a coverage limitation, never
    COMPLETED. Timeouts, cancellation, permission errors and "no URLs found" are not retried.
    """
    from attestra.runner import scan_execution as se

    crawl = opts.pop("crawl", None)
    planned_crawl = crawl
    attempts: list[dict] = []
    limitations: list[str] = []
    kept: list[str] = []
    attempt = 1
    while True:
        ajax_on = 0
        try:
            ajax_on = int(_crawl_minutes(adapter, crawl, profile)[1])
        except Exception:  # noqa: BLE001
            ajax_on = 0
        sr = ScannerAdapter.scan(adapter, pin, out_dir=out_dir, cancel=cancel, profile=profile, crawl=crawl, **opts)
        extra = sr.extra if isinstance(sr.extra, dict) else {}
        browser = zap_crawl.read_browser_status(out_dir)
        info: dict = {"attempt": attempt, "exit_code": extra.get("returncode"), "ajax_spider": bool(ajax_on)}
        if not sr.error:
            if browser.get("ajax_failed"):
                info["ajax_outcome"] = "failed"
            attempts.append(info)
            break
        is_cancelled = bool(extra.get("cancelled")) or bool(cancel is not None and cancel.is_set())
        failure = se.classify_failure(
            extra.get("returncode"),
            f"{sr.error}\n{_log_tail(out_dir)}",
            timed_out=bool(extra.get("timed_out")),
            cancelled=is_cancelled,
            ajax_enabled=bool(ajax_on),
        )
        info.update(failure_kind=failure.kind, error=failure.reason)
        attempts.append(info)
        if not se.should_retry(failure, attempt, cancelled=is_cancelled) or not isinstance(pin, PinnedTarget):
            break
        kept += _preserve_attempt(out_dir, attempt)
        if failure.browser_related and ajax_on:
            crawl = _without_ajax(adapter, pin, crawl, profile)
            limitations.append(
                f"attempt {attempt} failed ({failure.reason}); retried without the AJAX spider, so "
                "JavaScript-rendered / SPA routes were not crawled by a browser"
            )
        else:
            limitations.append(f"attempt {attempt} failed ({failure.reason}); retried")
        attempt += 1
    if browser.get("ajax_failed") and not sr.error:
        failed = [r for r in browser.get("ajax_runs") or [] if r.get("outcome") in ("failed", "not_started")]
        what = ", ".join(sorted({str(r.get("error") or r.get("outcome"))[:120] for r in failed})) or "unknown error"
        limitations.append(
            f"AJAX spider (headless browser) failed on {len(failed)} of {len(browser.get('ajax_runs') or [])} "
            f"run(s) ({what}); JavaScript-rendered / SPA routes may be missing"
        )
    if int(browser.get("seeds_skipped") or 0) > 0:
        limitations.append(f"spider time ran out: {browser['seeds_skipped']} start URL(s) were not spidered")
    sr.extra = dict(sr.extra or {})
    sr.extra["execution"] = {
        "attempts": attempts,
        "retry_count": len(attempts) - 1,
        "failure_kind": attempts[-1].get("failure_kind", "") if sr.error else "",
        "coverage_limitations": limitations,
        "urls_excluded": browser.get("urls_excluded"),
        "browser": {k: browser.get(k) for k in ("ajax_runs", "ajax_failed", "seeds_skipped", "safe_ajax_wrapper")},
        "preserved_attempt_files": kept,
    }
    if crawl is not planned_crawl:
        sr.extra["_effective_crawl"] = crawl
    return sr


def _finish_execution(out_dir: Path, sr) -> None:
    """URL counts from the crawl summary into the execution block (never raises)."""
    try:
        ex = sr.extra.get("execution")
        crawl = sr.extra.get("crawl") or {}
        if not isinstance(ex, dict):
            return
        found = crawl.get("urls_discovered")
        if found is None:
            found = zap_crawl.read_result(out_dir).get("urls_discovered")
        ex["urls_discovered"] = found
        if isinstance(found, int):
            # Passive rules see every recorded in-scope message; denied URLs are not attacked.
            ex["urls_tested"] = max(0, found - int(ex.get("urls_excluded") or 0))
    except Exception:  # noqa: BLE001 - display data only
        pass


# ------------------------------------------------------------------ crawl helpers


def _crawl_minutes(adapter, crawl, profile: str) -> tuple[int, int, str]:
    from attestra.runner import crawl as crawl_settings

    if crawl is not None:
        spider, ajax = int(crawl.spider_minutes), int(crawl.ajax_minutes)
    else:
        spider, ajax = crawl_settings.default_spider_minutes(), crawl_settings.default_ajax_minutes()
    return crawl_settings.fit_to_timeout(spider, ajax, timeout_s=adapter.timeout_s(), active=is_active_profile(profile))


def _crawl_plan(target, crawl, spider: int, ajax: int):
    from attestra.runner import crawl as crawl_settings

    return crawl_settings.CrawlPlan(
        root_url=f"{target.scheme}://{target.host_header}/",
        start_urls=list(crawl.start_urls) if crawl is not None else [],
        spider_minutes=spider,
        ajax_minutes=ajax,
        notes=list(crawl.notes) if crawl is not None else [],
    )


def _record_crawl_summary(adapter, pin, out_dir: Path, crawl, profile: str, sr) -> None:
    """Write crawl-summary.json (scan page) and copy it into ``sr.extra``. Never raises."""
    try:
        from attestra.runner import crawl as crawl_settings

        if not isinstance(pin, PinnedTarget):
            return
        spider, ajax, fit_note = _crawl_minutes(adapter, crawl, profile)
        plan = _crawl_plan(pin, crawl, spider, ajax)
        summary = {"tool": "zap", **plan.as_dict()}
        if fit_note:
            summary["notes"] = [*summary["notes"], fit_note]
        summary.update(zap_crawl.read_result(out_dir))
        auth = sr.extra.get("auth") if isinstance(sr.extra, dict) else None
        if isinstance(auth, dict):
            summary["auth"] = auth
            summary.update(zap_crawl.read_auth_status(out_dir))
            notes = list(summary.get("notes") or [])
            if auth.get("status") == "lost":
                notes.append(
                    "authenticated session lost mid-scan and re-login failed; coverage after the loss "
                    f"is unauthenticated (blocked): {auth.get('lost_reason') or ''}"
                )
            elif int(auth.get("relogins") or 0) > 0:
                notes.append(f"authenticated session re-established {auth.get('relogins')}x mid-scan")
            summary["notes"] = notes
        (out_dir / crawl_settings.SUMMARY_NAME).write_text(json.dumps(summary, indent=2), encoding="utf-8")
        sr.extra["crawl"] = summary
    except Exception:  # noqa: BLE001 - display data only
        pass


def _reredact_tool_log(adapter, out_dir: Path, redact_values) -> None:
    """Re-apply redaction to the kept ZAP log with values rotated by a mid-scan re-login."""
    if not redact_values or not adapter.tool_log_name:
        return
    try:
        from attestra.runner.scanners.base import redact_text

        path = out_dir / adapter.tool_log_name
        if path.exists():
            path.write_text(redact_text(path.read_text(encoding="utf-8", errors="replace"), redact_values), encoding="utf-8")
    except OSError:
        pass
