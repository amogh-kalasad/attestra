"""ZAP crawl wiring: spider minutes, AJAX spider, extra start URLs and a URL count.

``zap-baseline.py`` / ``zap-full-scan.py`` only spider from one URL. Attestra loads a small
hook file (``--hook``) from the ``/zap/wrk`` mount that:

* gives the AJAX spider (``-j --ajax-spider``, headless Firefox in the zaproxy image) its own
  time limit instead of reusing ``-m``,
* spiders each extra start URL (traditional spider, then AJAX for the first few) within the
  same crawl budget, as the scan user when an auth context is loaded,
* stops ZAP from recording other hosts the browser loads (CDNs, analytics) and removes any
  that slipped into the site tree, so third-party URLs do not quarantine the report,
* writes ``zap-crawl.json`` (URL count) and ``zap-urls.txt`` (in-scope URLs) for the scan page,
* for authenticated scans, installs Replacer rules from the read-only secrets mount so every
  request TO THE TARGET HOST carries the session header/cookie. ZAP accepts only one
  ``--hook``, so this is the single Attestra hook (crawl + auth).

Only file names are put on argv; URLs live in ``attestra-crawl.json`` on the mount.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path

HOOK_NAME = "attestra_zap_hooks.py"
# Authenticated scans: read-only mount of the per-scan secret dir (outside data/raw) and the
# header file in it (written by attestra.auth_web.scan_auth.write_zap_hook).
ZAP_SECRETS = "/zap/attestra-secrets"
AUTH_DATA_NAME = "attestra-zap-hook-data.json"
CONFIG_NAME = "attestra-crawl.json"
RESULT_NAME = "zap-crawl.json"
URLS_NAME = "zap-urls.txt"
AUTH_STATUS_NAME = "zap-auth-status.json"
# Hook-written AJAX/headless-browser outcome (Phase 3 gap 4.1): per-run outcome, whether the
# AJAX spider failed inside ZAP, start URLs skipped, and in-scope URLs matching the deny list.
BROWSER_STATUS_NAME = "zap-browser-status.json"
AUTH_RELOAD_POLL_S = 15  # hook thread: how often to look for rotated session headers
AJAX_SEED_LIMIT = 2  # AJAX-crawl at most this many extra start URLs (each one is slow)
SHM_SIZE = "--shm-size=1g"  # headless Firefox crashes with Docker's default 64 MB /dev/shm


def _deny_regexes(deny_urls) -> list[str]:
    """fnmatch deny patterns (full URL or path) -> Java-compatible regexes for ZAP excludes."""
    out: list[str] = []
    for pat in deny_urls or ():
        pat = str(pat).strip()
        if not pat:
            continue
        rx = fnmatch.translate(pat)  # '(?s:...)\\Z' — Java supports both constructs
        if pat.startswith("/"):
            rx = r"^https?://[^/]+" + rx
        out.append(rx)
    return out


def crawl_config(plan, *, host_header: str, scheme: str, deny_urls=()) -> dict:
    return {
        "root_url": plan.root_url,
        "scheme": scheme,
        "host": host_header.lower(),
        "start_urls": list(plan.start_urls),
        "spider_minutes": int(plan.spider_minutes),
        "ajax_minutes": int(plan.ajax_minutes),
        "ajax_seed_limit": AJAX_SEED_LIMIT,
        "deny_regexes": _deny_regexes(deny_urls),
        "ajax_options": ajax_options(),
    }


def ajax_options() -> dict:
    """Headless-browser (AJAX spider) stability options from the environment.

    ``ATTESTRA_ZAP_AJAX_BROWSERS`` (default 1: one Firefox keeps memory and /dev/shm use low and
    avoids the multi-browser crashes behind ZAP exit code 3), ``ATTESTRA_ZAP_AJAX_BROWSER_ID``
    (unset = ZAP default, firefox-headless), ``ATTESTRA_ZAP_AJAX_EVENT_WAIT_MS`` and
    ``ATTESTRA_ZAP_AJAX_RELOAD_WAIT_MS`` (unset = ZAP defaults; raise for slow SPAs).
    """
    import os

    def _num(name: str, default: int | None, lo: int, hi: int) -> int | None:
        raw = os.environ.get(name, "").strip()
        if raw.isdigit():
            return max(lo, min(int(raw), hi))
        return default

    out: dict = {"browsers": _num("ATTESTRA_ZAP_AJAX_BROWSERS", 1, 1, 8)}
    ev = _num("ATTESTRA_ZAP_AJAX_EVENT_WAIT_MS", None, 100, 60000)
    rl = _num("ATTESTRA_ZAP_AJAX_RELOAD_WAIT_MS", None, 100, 60000)
    if ev is not None:
        out["event_wait_ms"] = ev
    if rl is not None:
        out["reload_wait_ms"] = rl
    bid = os.environ.get("ATTESTRA_ZAP_AJAX_BROWSER_ID", "").strip().lower()
    if bid in ("firefox-headless", "chrome-headless", "htmlunit"):
        out["browser_id"] = bid
    return out


def write_crawl_files(out_dir: Path, cfg: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / HOOK_NAME).write_text(HOOK_SOURCE, encoding="utf-8")
    (out_dir / CONFIG_NAME).write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    for stale in (RESULT_NAME, URLS_NAME, AUTH_STATUS_NAME, BROWSER_STATUS_NAME):
        try:
            (out_dir / stale).unlink()
        except FileNotFoundError:
            pass


def crawl_args(spider_minutes: int, ajax_minutes: int, *, hook_path: str | None) -> list[str]:
    args = ["-m", str(max(1, int(spider_minutes)))]
    if ajax_minutes and int(ajax_minutes) > 0:
        args += ["-j", "--ajax-spider"]
    if hook_path:
        args += ["--hook", hook_path]
    return args


def read_result(out_dir: Path) -> dict:
    try:
        doc = json.loads((out_dir / RESULT_NAME).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def read_auth_status(out_dir: Path) -> dict:
    """``zap-auth-status.json`` written by the hook: header reload count + 401/403 tallies."""
    try:
        doc = json.loads((out_dir / AUTH_STATUS_NAME).read_text(encoding="utf-8"))
        return {"hook_auth": doc} if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def read_browser_status(out_dir: Path) -> dict:
    """``zap-browser-status.json`` written by the hook ({} when absent or unreadable)."""
    try:
        doc = json.loads((out_dir / BROWSER_STATUS_NAME).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def parse_total_urls(stdout: bytes | str) -> int | None:
    """``Total of N URLs`` line printed by zap-baseline / zap-full-scan."""
    import re

    text = stdout.decode("utf-8", "replace") if isinstance(stdout, bytes) else str(stdout or "")
    m = re.findall(r"Total of (\d+) URLs", text)
    return int(m[-1]) if m else None


# Runs inside the zaproxy container (python3 + zapv2), loaded by zap_common.load_custom_hooks.
HOOK_SOURCE = r'''"""Attestra crawl hooks (generated; safe to delete)."""
import json
import logging
import os
import threading
import time
from urllib.parse import urlsplit

_WRK = "/zap/wrk/"
_AUTH_FILE = "/zap/attestra-secrets/attestra-zap-hook-data.json"
_AUTH_STATUS = _WRK + "zap-auth-status.json"
_AUTH_POLL_S = 15
try:
    with open(_WRK + "attestra-crawl.json") as _f:
        CFG = json.load(_f)
except Exception:  # noqa: BLE001
    CFG = {}

_state = {"zap": None, "spider_t0": None, "cleaned": False, "ctx_excluded": False}
_browser = {"ajax_runs": [], "ajax_failed": False, "seeds_skipped": 0, "urls_excluded": 0,
            "safe_ajax_wrapper": False}
_auth = {"mtime": None, "rules": [], "reloads": 0, "installed": 0, "lock": threading.Lock(), "thread": None}


def _common():
    try:
        import zap_common
        return zap_common
    except Exception:  # noqa: BLE001
        return None


def _netloc(url):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    default = 443 if p.scheme == "https" else 80
    port = p.port or default
    return host if port == default else "%s:%d" % (host, port)


def _in_scope(url):
    return _netloc(url) == CFG.get("host", "")


def _other_host_regex():
    host = CFG.get("host", "")
    if not host:
        return None
    esc = "".join("\\" + c if not c.isalnum() else c for c in host)
    return "^https?://(?!" + esc + "(?:[:/?#]|$)).*"


def _write_browser_status():
    try:
        with open(_WRK + "zap-browser-status.json", "w") as f:
            json.dump(dict(_browser, ts=int(time.time())), f)
    except Exception:  # noqa: BLE001
        pass


def _record_ajax(url, outcome, exc=None):
    """One AJAX spider run: completed | timed_out | failed | not_started (no secrets logged)."""
    entry = {"url": url, "outcome": outcome}
    if exc is not None:
        entry["error"] = (type(exc).__name__ + ": " + str(exc))[:300]
    if outcome in ("failed", "not_started"):
        _browser["ajax_failed"] = True
    _browser["ajax_runs"].append(entry)
    _write_browser_status()


def _install_safe_ajax():
    """Keep a headless-browser crash from failing the whole ZAP run (exit code 3, no report).

    zap-baseline / zap-full-scan call ``zap_ajax_spider`` from their own module; any exception
    there (browser did not start, ScanNotStarted, API error while polling) aborts the scan
    before the report is written. The wrapper records the failure and lets the passive scan
    and the report go ahead with traditional-spider coverage; the host marks the run PARTIAL.
    """
    import sys

    main = sys.modules.get("__main__")
    orig = getattr(main, "zap_ajax_spider", None)
    if main is None or not callable(orig) or getattr(orig, "_attestra_safe", False):
        return

    def safe_ajax_spider(zap, target, max_time):
        try:
            ret = orig(zap, target, max_time)
            _record_ajax(target, "completed")
            return ret
        except Exception as exc:  # noqa: BLE001 - browser failure must not abort the scan
            logging.warning("attestra: AJAX spider failed (%s); continuing with traditional-spider coverage only",
                            type(exc).__name__)
            _record_ajax(target, "failed", exc)
            try:
                zap.ajaxSpider.stop()
            except Exception:  # noqa: BLE001
                pass
            return None

    safe_ajax_spider._attestra_safe = True
    try:
        setattr(main, "zap_ajax_spider", safe_ajax_spider)
        _browser["safe_ajax_wrapper"] = True
    except Exception:  # noqa: BLE001
        pass


def _tune_ajax(zap):
    """Apply ajax_options (browser count / waits / browser id); never raises."""
    opts = CFG.get("ajax_options") or {}
    for setter, key in (
        ("set_option_number_of_browsers", "browsers"),
        ("set_option_browser_id", "browser_id"),
        ("set_option_event_wait", "event_wait_ms"),
        ("set_option_reload_wait", "reload_wait_ms"),
    ):
        val = opts.get(key)
        if val in (None, ""):
            continue
        try:
            getattr(zap.ajaxSpider, setter)(str(val))
        except Exception as exc:  # noqa: BLE001
            logging.warning("attestra: AJAX option %s not applied (%s)", key, type(exc).__name__)


def _apply_context_excludes(zap):
    """Deny-list regexes -> the loaded auth context (AJAX spider + active scan honour it)."""
    if _state["ctx_excluded"]:
        return
    _state["ctx_excluded"] = True
    zc = _common()
    name = getattr(zc, "context_name", None) if zc is not None else None
    if not name:
        return
    for r in CFG.get("deny_regexes") or []:
        try:
            zap.context.exclude_from_context(name, r)
        except Exception as exc:  # noqa: BLE001
            logging.warning("attestra: context exclude failed: %s", type(exc).__name__)


def _write_auth_status(extra=None):
    doc = {"reloads": _auth["reloads"], "headers_installed": _auth["installed"], "ts": int(time.time())}
    if extra:
        doc.update(extra)
    try:
        with open(_AUTH_STATUS, "w") as f:
            json.dump(doc, f)
    except Exception:  # noqa: BLE001
        pass


def _install_auth(zap, reload=False):
    """Session headers from the secrets mount -> Replacer rules (target host only).

    On ``reload`` (the host rotated the file after a mid-scan re-login) the previous
    attestra-auth-* rules are removed first so the new session replaces the dead one.
    """
    try:
        st = os.stat(_AUTH_FILE)
        with open(_AUTH_FILE) as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as exc:  # noqa: BLE001 - never print the file content
        logging.warning("attestra: auth header file unreadable (%s)", type(exc).__name__)
        return
    with _auth["lock"]:
        _auth["mtime"] = st.st_mtime
        for desc in _auth["rules"]:
            try:
                zap.replacer.remove_rule(desc)
            except Exception:  # noqa: BLE001
                pass
        _auth["rules"] = []
        url_rx = data.get("url_regex") or ""
        n = 0
        for name, value in (data.get("headers") or {}).items():
            desc = "attestra-auth-" + name
            try:
                zap.replacer.add_rule(
                    description=desc,
                    enabled="true",
                    matchtype="REQ_HEADER",
                    matchregex="false",
                    matchstring=name,
                    replacement=value,
                    initiators="",
                    url=url_rx,
                )
                _auth["rules"].append(desc)
                n += 1
            except Exception as exc:  # noqa: BLE001
                logging.warning("attestra: could not add auth header %s (%s)", name, type(exc).__name__)
        _auth["installed"] = n
        if reload:
            _auth["reloads"] += 1
            logging.info("attestra: session headers reloaded after re-login (%d header(s))", n)
        else:
            logging.info("attestra: authenticated scan, %d session header(s) injected", n)
    _write_auth_status()


def _auth_watch(zap):
    """Daemon thread: re-install Replacer rules when the host rewrites the hook data file."""
    while True:
        time.sleep(_AUTH_POLL_S)
        try:
            mtime = os.stat(_AUTH_FILE).st_mtime
        except Exception:  # noqa: BLE001
            continue
        if _auth["mtime"] is not None and mtime != _auth["mtime"]:
            _install_auth(zap, reload=True)


def _start_auth_watch(zap):
    if _auth["thread"] is not None or _auth["mtime"] is None:
        return
    t = threading.Thread(target=_auth_watch, args=(zap,), name="attestra-auth-watch", daemon=True)
    t.start()
    _auth["thread"] = t


def _tally_auth_responses(zap):
    """Count 401/403 responses to the target host (diagnostic for suspected session loss)."""
    try:
        total = unauth = 0
        for msg in zap.core.messages(start=0, count=2000) or []:
            url = ""
            try:
                url = (msg.get("requestHeader") or "").split(" ", 2)[1]
            except Exception:  # noqa: BLE001
                pass
            if url and not _in_scope(url):
                continue
            total += 1
            head = (msg.get("responseHeader") or "")[:40]
            if " 401 " in head or " 403 " in head:
                unauth += 1
        _write_auth_status({"in_scope_messages_sampled": total, "unauthorized_responses": unauth})
    except Exception:  # noqa: BLE001
        pass


def zap_started(zap, target):
    _state["zap"] = zap
    _install_auth(zap)
    _start_auth_watch(zap)
    rx = _other_host_regex()
    excludes = ([rx] if rx else []) + list(CFG.get("deny_regexes") or [])
    for r in excludes:
        try:
            zap.core.exclude_from_proxy(r)
        except Exception as exc:  # noqa: BLE001
            logging.warning("attestra: proxy exclude failed: %s", exc)
    for r in CFG.get("deny_regexes") or []:
        try:
            zap.spider.exclude_from_scan(r)
        except Exception as exc:  # noqa: BLE001
            logging.warning("attestra: spider exclude failed: %s", exc)
        try:
            zap.ascan.exclude_from_scan(r)  # full scan: never actively attack denied URLs
        except Exception as exc:  # noqa: BLE001
            logging.warning("attestra: active-scan exclude failed: %s", type(exc).__name__)
    if CFG.get("ajax_minutes"):
        _install_safe_ajax()
    _write_browser_status()


def zap_spider(zap, target):
    _state["zap"] = zap
    _state["spider_t0"] = time.time()
    _apply_context_excludes(zap)  # the -n context is imported before the spider starts


def _spider_one(zap, url, deadline):
    zc = _common()
    try:
        zap.urlopen(url)
    except Exception:  # noqa: BLE001
        pass
    remaining = deadline - time.time()
    try:
        zap.spider.set_option_max_duration(str(max(1, int(remaining // 60))))
    except Exception:  # noqa: BLE001
        pass
    try:
        if zc is not None and getattr(zc, "scan_user", None):
            sid = zap.spider.scan_as_user(zc.context_id, zc.scan_user["id"], url)
        else:
            sid = zap.spider.scan(url, contextname=getattr(zc, "context_name", None) if zc else None)
    except Exception as exc:  # noqa: BLE001
        logging.warning("attestra: spider of %s failed: %s", url, exc)
        return
    if not str(sid).isdigit():
        return
    while True:
        try:
            if int(zap.spider.status(sid)) >= 100:
                break
        except Exception:  # noqa: BLE001
            break
        if time.time() > deadline:
            try:
                zap.spider.stop(sid)
            except Exception:  # noqa: BLE001
                pass
            break
        time.sleep(5)


def zap_spider_wrap(_ret=None):
    zap = _state["zap"]
    seeds = [u for u in CFG.get("start_urls") or [] if _in_scope(u)]
    if zap is None or not seeds:
        return None
    t0 = _state["spider_t0"] or time.time()
    deadline = t0 + int(CFG.get("spider_minutes") or 1) * 60 + 30
    for i, url in enumerate(seeds):
        if deadline - time.time() < 20:
            logging.warning("attestra: spider time used up; %s and later start URLs skipped", url)
            _browser["seeds_skipped"] = len(seeds) - i
            _write_browser_status()
            break
        logging.info("attestra: spidering start URL %s", url)
        _spider_one(zap, url, deadline)
    return None


def _ajax_runs():
    seeds = [u for u in CFG.get("start_urls") or [] if _in_scope(u)]
    return 1 + min(len(seeds), int(CFG.get("ajax_seed_limit") or 0))


def _ajax_minutes_each():
    total = int(CFG.get("ajax_minutes") or 0)
    return max(1, total // _ajax_runs())


def zap_ajax_spider(zap, target, max_time):
    _state["zap"] = zap
    _tune_ajax(zap)
    if CFG.get("ajax_minutes"):
        return zap, target, _ajax_minutes_each()
    return None


def _ajax_one(zap, url, minutes):
    zc = _common()
    try:
        zap.ajaxSpider.set_option_max_duration(str(minutes))
        if zc is not None and getattr(zc, "scan_user", None):
            res = zap.ajaxSpider.scan_as_user(zc.context_name, zc.scan_user["name"], url)
        else:
            res = zap.ajaxSpider.scan(url, contextname=getattr(zc, "context_name", None) if zc else None)
    except Exception as exc:  # noqa: BLE001
        logging.warning("attestra: AJAX spider of %s failed: %s", url, exc)
        _record_ajax(url, "failed", exc)
        return
    if res != "OK":
        _record_ajax(url, "not_started")
        return
    deadline = time.time() + minutes * 60 + 60
    time.sleep(5)
    outcome = "completed"
    while True:
        try:
            running = zap.ajaxSpider.status == "running"
        except Exception as exc:  # noqa: BLE001 - ZAP/browser died: keep what was crawled
            logging.warning("attestra: AJAX spider status failed for %s (%s)", url, type(exc).__name__)
            _record_ajax(url, "failed", exc)
            return
        if not running:
            break
        if time.time() > deadline:
            outcome = "timed_out"
            try:
                zap.ajaxSpider.stop()
            except Exception:  # noqa: BLE001
                pass
            break
        time.sleep(5)
    _record_ajax(url, outcome)


def zap_ajax_spider_wrap(_ret=None):
    zap = _state["zap"]
    if zap is None or not CFG.get("ajax_minutes"):
        return None
    seeds = [u for u in CFG.get("start_urls") or [] if _in_scope(u)]
    for url in seeds[: int(CFG.get("ajax_seed_limit") or 0)]:
        logging.info("attestra: AJAX spidering start URL %s", url)
        try:
            _ajax_one(zap, url, _ajax_minutes_each())
        except Exception as exc:  # noqa: BLE001 - a hook exception would abort ZAP (exit 3)
            _record_ajax(url, "failed", exc)
    return None


def _cleanup_and_record(zap):
    if zap is None or _state["cleaned"]:
        return
    _state["cleaned"] = True
    if _auth["mtime"] is not None:
        _tally_auth_responses(zap)
    removed = []
    try:
        for site in zap.core.sites:
            if not _in_scope(site):
                try:
                    zap.core.delete_site_node(site)
                    removed.append(site)
                except Exception as exc:  # noqa: BLE001
                    logging.warning("attestra: could not drop %s: %s", site, exc)
    except Exception as exc:  # noqa: BLE001
        logging.warning("attestra: site cleanup failed: %s", exc)
    urls = []
    try:
        urls = [u for u in zap.core.urls() if _in_scope(u)]
    except Exception as exc:  # noqa: BLE001
        logging.warning("attestra: URL list failed: %s", exc)
    try:
        import re as _re

        rxs = [_re.compile(r) for r in CFG.get("deny_regexes") or []]
        _browser["urls_excluded"] = len({u for u in urls if any(rx.match(u) for rx in rxs)})
    except Exception:  # noqa: BLE001
        pass
    _write_browser_status()
    try:
        with open(_WRK + "zap-urls.txt", "w") as f:
            f.write("\n".join(sorted(set(urls))[:5000]))
        with open(_WRK + "zap-crawl.json", "w") as f:
            json.dump({"urls_discovered": len(set(urls)), "other_hosts_removed": len(removed)}, f)
    except Exception as exc:  # noqa: BLE001
        logging.warning("attestra: could not write crawl result: %s", exc)


def zap_active_scan(zap, target, policy):
    _cleanup_and_record(zap)


def zap_get_alerts(zap, baseurl, ignore_scan_rules, out_of_scope_dict):
    _cleanup_and_record(zap)


def zap_pre_shutdown(zap):
    _cleanup_and_record(zap)
'''
