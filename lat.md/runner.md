# Runner plane

Attestra can dispatch scanners under engagement scope. Imports remain the evidence path; runners write raw files then call [[attestra/services.py#import_results]].

## Scope authorization

Targets must match engagement assets and deny ScopeRules before allow-list checks.

[[attestra/runner/authorization.py#scope_for_engagement]] builds [[attestra/runner/authorization.py#AuthorizedScope]] from valid authorizations and assets when [[attestra/config.py#signed_authorization_required]] is true; when signed-auth bypass is active it includes all engagement assets and skips the empty-authorization refusal while SSRF/allow-list checks still run. [[attestra/runner/authorization.py#authorize_target]] validates URL/path/image/host. Exact image match via [[attestra/runner/authorization.py#_image_allowed]]. SSRF policy: [[attestra/runner/authorization.py#validate_resolved_ips]], [[attestra/runner/authorization.py#BLOCKED_CIDRS]]. Policy input includes `authorization_required` and `ownership_required` from [[attestra/config.py#signed_authorization_required]] / [[attestra/config.py#ownership_verification_required]].

A private IP target is reachable only after the owner confirmed it ([[authorization#Target ownership#Owner confirm for private IPs]]). [[attestra/runner/authorization.py#scope_for_engagement]] then adds its host to `private_ok_hosts`. Blocked ranges stay refused at pin time.

## DNS pin and safe HTTP

Resolve once, pin IP, re-authorize every redirect.

[[attestra/runner/dns_pin.py#pin_url]] returns [[attestra/runner/dns_pin.py#PinnedTarget]]. [[attestra/runner/http_safe.py#safe_get]] / [[attestra/runner/http_safe.py#safe_request]] connect only to the pinned IP, use SNI for `pin.host` on HTTPS, and refuse out-of-scope redirects with an audit entry. `follow_redirects=False` returns the redirect response without following.

[[attestra/runner/http_safe.py#passive_get]] is for third-party HTTPS lookups about an in-scope domain (for example crt.sh), not for engagement targets. It uses the same timeout and body limit as safe_request and refuses private destinations. Callers must gate on signed scope first.

## Dispatch gate

Every scan is checked at enqueue and again when a job resumes.

[[attestra/runner/gate.py#check]] enforces authorization, engagement window, intrusive/active profile, per-asset rate limit, ownership verification ([[attestra/runner/ownership.py#is_verified]]), tool fits the target kind, and target pin. Failures raise [[attestra/runner/gate.py#GateError]] and audit `scan.refused`.

[[attestra/runner/gate.py#tool_kind_problem]] refuses a tool that cannot scan the target kind and names the tools that can. Web tools (zap, nuclei, testssl, naabu) take web app, API or host targets. Code tools (semgrep, gitleaks, checkov) take repos. Trivy takes repos or images. testssl is also refused for an `http://` target, because there is no TLS to test.

## Scanners and jobs

Adapters build argv without a shell; durable jobs run them and import raw output.

Adapters live under `attestra/runner/scanners/` and are looked up by [[attestra/runner/scanners/registry.py#get_adapter]]. [[attestra/jobs/durable.py#run_one_job]] claims work, re-checks the gate, hashes full raw output, and imports. Kill switch: [[attestra/services.py#halt_engagement]] sets `cancel_requested` and [[attestra/jobs/durable.py#signal_engagement_cancel]]. Single-scan cancel: [[attestra/services.py#cancel_scan]] via [[attestra/jobs/durable.py#request_cancel]] and [[attestra/jobs/durable.py#signal_job_cancel]] (per-job Event while the adapter runs). A successful `done` run emits `scan.finished`; cancel does not. CLI: `attestra worker`.

The job commits before the scanner starts, so the page shows Running and SQLite is not write-locked during the scan. If the adapter raises, or returns an error (no report, unreadable report, timeout, tool missing), [[attestra/jobs/durable.py#_fail_run]] marks the run failed with the reason, audits `scan.failed` and does not retry. Import errors are also saved as the run's reason. Findings with no matching target (for example a repo file path) are linked to the scanned target through `default_asset_id` in [[attestra/services.py#import_results]].

## Scanner runs

How an adapter runs one scanner: in Docker when an image is set, else the local tool, with a timeout and a check that the report can be read.

[[attestra/runner/scanners/base.py#ScannerAdapter#scan]] deletes any old report first, so a report from an earlier attempt is never imported. It uses Docker when [[attestra/runner/scanners/base.py#ScannerAdapter#uses_docker]] is true: [[attestra/runner/scanners/base.py#ScannerAdapter]] `allows_docker` is true (default), Docker is found, and a real digest-pinned image is set (not a placeholder; see [[attestra/config.py#image_is_placeholder]]). When `allows_docker` is false (AASI V5.1 AI adapters), Docker is never selected even if an image env is set. Otherwise it runs the local tool. If neither works, the run returns a clear error from [[attestra/runner/scanners/base.py#ScannerAdapter#unavailable_reason]] (native-only adapters point at [[attestra/config.py#shared_env_root]] / `ATTESTRA_SHARED_ENV_ROOT`, never Docker).

Each image can be set with `ATTESTRA_IMAGE_<TOOL>`. Local Compose pins ZAP/Nuclei/testssl/Naabu/Trivy in `docker/scanner-digests.env` and `compose.yaml` (worker + `scanner-pull`); `compose.prod.yaml` passes the same pins into worker and worker-2. Override via root `.env` (or host `.env` on EC2). Trivy needs `ATTESTRA_IMAGE_TRIVY` for container-image and filesystem scans when the worker runs Docker-out-of-Docker. Containers are built by [[attestra/runner/scanners/base.py#docker_run_argv]]: removed after the run, given a name so they can be stopped, and with the target host pinned to the gate's IP.

### Timeouts and output

Each tool has its own time limit, and scanner output goes to temporary files so a large output cannot hang the run.

[[attestra/runner/scanners/base.py#ScannerAdapter#timeout_s]] uses `ATTESTRA_SCANNER_TIMEOUT_<TOOL>`, else the larger of the tool default and [[attestra/config.py#SCANNER_TIMEOUT_S]]. ZAP has a 30 minute default because the active scan is long. On timeout or cancel, [[attestra/runner/scanners/base.py#run_process]] kills the process tree and [[attestra/runner/scanners/base.py#stop_container]] removes the container.

[[attestra/runner/scanners/base.py#run_process]] writes stdout and stderr to temporary files, not pipes, so a tool that prints a lot does not block. It opens separate write (child) and read (tee) handles so seeking the tee never moves the child's file offset. While the process runs it tees new lines (redacted via [[attestra/runner/scanners/base.py#redact_text]], capped at about 80 lines/s) into logger ``attestra.scanner`` as compact ``scan {id} ({tool}) stdout: …`` messages (Elite uses ``automated {id} (automated_vapt) …`` when [[attestra/runner/scan_log.py#ScanLogContext]] ``kind=automated``). [[attestra/observability.py#configure_logging]] (called from [[attestra/cli.py#cmd_worker]] and the API) sets ``attestra`` to INFO with a message-only StreamHandler so those tees appear in ``docker compose logs -f worker`` next to WorkerPool job lines. [[attestra/jobs/durable.py]] binds [[attestra/runner/scan_log.py#scan_log_context]] for auto-scanners (``kind=scan`` → ``DATA_DIR/raw/scan-{id}/live.log``). Elite [[attestra/automated_vapt/core/orchestrator.py#run_execution]] binds the same helper with ``kind=automated`` and [[attestra/automated_vapt/evidence/run_evidence.py#run_dir]] so progress lines mirror into ``DATA_DIR/raw/automated-{id}/live.log``. The handler mirrors **all** ``attestra.*`` records for that run (job + tool tees). Full tool capture is still written at the end as ``zap-output.log`` / ``nuclei-stderr.log``. Scan page live-tails via SSE ``GET /api/engagements/{eid}/scans/{sid}/logs/stream`` ([[attestra/api.py#stream_scan_logs]]) with JSON poll fallback ([[attestra/api.py#get_scan_logs]] / [[attestra/runner/scan_log.py#read_scan_log_chunk]]). Elite engagement history uses ``GET /api/automated-vapt/engagements/{eid}/executions/{xid}/logs`` and ``…/logs/stream`` ([[attestra/automated_vapt/routes.py#get_execution_logs]] / [[attestra/automated_vapt/routes.py#stream_execution_logs]] / [[attestra/runner/scan_log.py#read_execution_log_chunk]]). On Windows the worker opens no console window.

### Report check

A run succeeds only when the report file exists and the importer can read it. A non-zero exit code alone is not a failure.

[[attestra/runner/scanners/base.py#ScannerAdapter#validate_report]] parses the report with the matching importer. If the file is missing or cannot be parsed, the result carries an error with the exit code and a failure detail that prefers a stdout ``Permission denied`` / ``PermissionError`` over a long Java stderr stack ([[attestra/runner/scanners/base.py#_report_failure_detail]]). A valid report counts as success even when the tool exits 1 or 2 (ZAP on WARN or FAIL, semgrep on findings). Naabu may write an empty report when no ports are open.

### Docker bind mounts

Compose DooD workers create report and secret dirs as uid ``attestra`` (10001); some scanner images run as uid 1000 and hit ``Permission denied`` on those mounts.

[[attestra/runner/scanners/base.py#prepare_docker_bind_mount]] / [[attestra/runner/scanners/base.py#prepare_docker_bind_mounts]] run immediately before ``docker run``: rw mounts become ``0777``/``0666``, ro secret mounts ``0755``/``0644`` (best-effort on Windows). [[attestra/runner/scanners/base.py#ScannerAdapter#build_docker_argv]] and Nuclei's override call the helper for every ``-v`` source; ZAP calls it from [[attestra/runner/scanners/zap.py#ZapAdapter#build_argv]]. Image uids: ZAP and testssl are 1000 (need the prep); Nuclei and Naabu are root (prep is still applied for auth-secret readability if the image uid changes). Past ``Permission denied`` failures appear only in ZAP ``*-output.log`` under ``data/raw``.

### ZAP

ZAP runs only in Docker. The report folder is mounted at `/zap/wrk`, the only place the ZAP scripts write their JSON report.

[[attestra/runner/scanners/zap.py#ZapAdapter]] runs `zap-baseline.py` for the baseline profile and `zap-full-scan.py` for the active profile ([[attestra/runner/scanners/zap.py#zap_script]]). The target host is pinned to the gate's IP. Mount prep for the ZAP uid-1000 image is documented under [[runner#Scanner runs#Docker bind mounts]]. After the run, [[attestra/runner/scanners/zap.py#ZapAdapter#quarantine_if_out_of_scope]] checks every site and alert URL against scope and quarantines the report if any is outside. Authenticated ZAP contexts from credential profiles are built by [[attestra/auth_web/zap_auth.py]] without putting secrets on argv. Packaged `-J` traditional-json often omits HTTP messages; when instances do include headers (e.g. traditional-json-plus uploads), [[attestra/importers/zap.py#parse]] and [[attestra/proof/capture.py#_zap]] surface them for validation.

### webcheck (passive headers and DNS)

Pure-Python adapter for security headers, HSTS, security.txt, and DNS posture.

[[attestra/runner/scanners/webcheck.py#WebcheckAdapter]] is registered as `webcheck` in [[attestra/runner/scanners/registry.py#_ADAPTERS]] and listed in [[attestra/runner/gate.py#URL_TOOLS]]. It requires `scope`, uses only [[attestra/runner/http_safe.py#safe_get]], writes `webcheck.json`, and merges [[attestra/runner/scanners/webcheck_dns.py#dns_posture]] into the same report. [[attestra/jobs/durable.py#run_one_job]] passes `scope=` for webcheck like zap.

R10 Referrer-Policy ([[attestra/runner/scanners/webcheck.py#check_referrer_policy]]): no finding for `no-referrer` / `same-origin`; Info for `strict-origin` / `strict-origin-when-cross-origin`; Low for weaker values or a missing header.

R13 HSTS preload ([[attestra/runner/scanners/webcheck.py#check_hsts_not_preloaded]]): off unless `ATTESTRA_HSTS_PRELOAD_LOOKUP=1`; finding only for hstspreload.org statuses `unknown` / `pending` / `rejected` / `removed`; lookup failures become a report note (`preload lookup failed`) with no finding.

#### Email DNS and DNSSEC

Passive DMARC, DKIM, MTA-STS, TLS-RPT, and DNSSEC checks on the in-scope apex.

[[attestra/runner/scanners/webcheck_dns.py#dns_posture]] extends CAA/AAAA/SPF/TLSA with email and DNSSEC posture. Email lookups use the apex only when that apex is in scope; otherwise the checks are skipped with a note. No MX → DMARC/DKIM/MTA-STS/TLS-RPT are passed as not applicable (DMARC `p=reject` still yields a good-practice note). DKIM queries only [[attestra/runner/scanners/webcheck_dns.py#DKIM_SELECTORS]]. MTA-STS policy HTTP fetch runs at most once via [[attestra/runner/http_safe.py#safe_get]] and only when `mta-sts.<apex>` is in scope. Findings carry stable ids/variants and recommendation text; starter library writeups live in [[attestra/library/seed.py#SEED]].

#### CSP analysis (C10)

Parse Content-Security-Policy and emit one finding per issue with directive evidence.

[[attestra/runner/scanners/webcheck.py#check_csp_policy]] flags `'unsafe-inline'`, `'unsafe-eval'`, bare `*` wildcards, `http:` sources, and missing `default-src` / `object-src` / `base-uri` / `frame-ancestors`. Check ids stay semantic (`csp:{directive}:{issue}`); fingerprint `variant` uses the matching ZAP Baseline `alertRef` when known (`10055-5` / `10055-6` / `10055-10`) and `param=Content-Security-Policy` so webcheck and ZAP merge. [[attestra/runner/scanners/webcheck.py#check_csp_base_uri]] remains a thin wrapper over the missing base-uri finding.

#### Cookie flags (C9)

One finding per cookie per missing Secure, HttpOnly, or SameSite on the primary response.

[[attestra/runner/scanners/webcheck.py#check_cookies]] uses headers already fetched (no extra requests). Variant / finding id is `cookie:{name}:{flag}`. [[attestra/runner/http_safe.py#safe_request]] keeps every Set-Cookie line (joined with newlines).

Session vs non-session severity: a cookie is a **session cookie** when it has neither `Max-Age` nor `Expires`, or its name matches session-like names (`session`, `sid`, `jsessionid`, `token`, `jwt`, `csrf`, …). Session cookies → Low for missing flags. Clearly non-session cookies (Max-Age/Expires set and a non-session name) → Info. Fully flagged cookies become C5 passed rows; no Set-Cookie → one skipped "not tested" row.

#### HTTP to HTTPS redirect

One plain-HTTP probe with redirects off; classify the first answer only.

[[attestra/runner/scanners/webcheck.py#check_http_no_redirect]] reads status and `Location` from the existing http:// probe (same `safe_get` call as HSTS-on-HTTP; `follow_redirects=False`). Results: 301/308 to `https://` on the same host → pass; 302/307 same host → Low temporary redirect; https on another host → Low; redirect to `http://` or a non-redirect (e.g. 200) → Medium; no answer → pass with note `HTTP not served`. Out-of-scope http is skipped (no request). Redirect `Location` is stored on the request log for offline reuse. Grade key `http_no_https_redirect` (−20) in [[attestra/grade.py#MODIFIERS]] fires for Medium no-upgrade and other-host cases, not for temporary same-host HTTPS.

#### SRI and mixed content

Parse the already-fetched primary HTML only; never fetch discovered URLs.

[[attestra/runner/scanners/webcheck.py#check_sri]] flags cross-origin `<script src>` / `<link rel="stylesheet">` tags with no `integrity` attribute (same-origin resources are ignored). One finding `sri` lists up to 20 URLs in evidence; severity Medium when any listed URL is a script, otherwise Low. [[attestra/runner/scanners/webcheck.py#check_mixed_content]] runs on https pages only: `http://` script/style/iframe/object/form → `mixed-content-active` (Medium); `http://` img/audio/video/source → `mixed-content-passive` (Low). Relative and protocol-relative (`//`) URLs are not mixed content on https. [[attestra/runner/scanners/webcheck.py#evaluate_primary]] takes optional `body=` and [[attestra/runner/scanners/webcheck.py#WebcheckAdapter]] passes `primary.body`. Clean pages get C5 passed rows; empty body → skipped.

#### Safe Browsing

Passive Google Safe Browsing v4 reputation lookup for in-scope target URLs.

[[attestra/runner/scanners/safe_browsing.py#check_safe_browsing]] is off unless `ATTESTRA_GSB_ENABLED=1` **and** `ATTESTRA_GSB_API_KEY` is set. One batched `threatMatches:find` POST per scan (lookup to Google, not the target). Missing key with the flag on → scan note `Safe Browsing check skipped: no API key` (not a finding). Listed `MALWARE` / `SOCIAL_ENGINEERING` / `UNWANTED_SOFTWARE` → one High finding; clean → passed check `Not on Google Safe Browsing list`. API errors become notes. The API key is never logged, saved, or written into the report. [[attestra/runner/scanners/webcheck.py#WebcheckAdapter]] calls it for the in-scope primary URL only. Starter writeup: [[attestra/library/seed.py#SEED]].

### testssl baseline flags

[[attestra/runner/scanners/testssl.py#_flags]] for `profile=baseline` runs config checks only (`-p -S -P -f -H`) and never passes `-U` / `--vulnerable`. Non-baseline keeps the default full run (includes vulnerability checks).


## Kubernetes scanner runtime

On container platforms the worker runs each scanner as a Kubernetes Job instead of `docker run` (no Docker socket).

`ATTESTRA_SCANNER_RUNTIME=kubernetes` ([[attestra/runner/k8s_jobs.py#enabled]]) makes [[attestra/runner/scanners/base.py#docker_available]] check in-cluster configuration, [[attestra/runner/scanners/base.py#run_process]] hand `docker run` argv to [[attestra/runner/k8s_jobs.py#run_docker_argv]], and [[attestra/runner/scanners/base.py#stop_container]] delete the Job, so every adapter works unchanged. [[attestra/runner/k8s_jobs.py#parse_docker_argv]] accepts only the flags Attestra emits (`--name`, `--add-host`, `-v`, `-e`, `--entrypoint`, `--shm-size`, `no-new-privileges`) and refuses others, non-digest images, and mounts outside `DATA_DIR`. [[attestra/runner/k8s_jobs.py#job_manifest]] maps mounts to `subPath`s of the shared data PVC, `--add-host` to `hostAliases`, and sets no service-account token, dropped capabilities, RuntimeDefault seccomp, CPU/memory limits, `activeDeadlineSeconds`, a TTL, and `nodeName` for RWO volumes. [[attestra/runner/k8s_jobs.py#network_policy_manifest]] limits egress to the gate-pinned IPs. Pod logs become stdout and the container exit code the return code; fatal image-pull states fail fast; Job and policy are deleted on completion, timeout, and cancel. The Helm chart defaults to this runtime with a worker-only ServiceAccount and a namespaced Role (`templates/worker-rbac.yaml`).

## ZAP authentication

OWASP ZAP scanner adapter and authenticated context wiring for Docker-based baseline/full scans.

See [[runner#Scanner runs#ZAP]] for the adapter report mount and scope quarantine. When [[attestra/config.py#AUTH_WEB_ENABLED]] is on, [[attestra/auth_web/zap_auth.py#build_zap_auth_context]] / [[attestra/auth_web/zap_auth.py#write_zap_auth_files]] prepare JSON/YAML plus a ``.context`` file under the scanner ``out_dir`` (mounted at ``/zap/wrk``). [[attestra/auth_web/zap_auth.py#load_profile_secret]] reads secrets only via [[attestra/credentials/store.py#get_secret]] with engagement tenant checks. Supported methods: form (``formBasedAuthentication``), header (session headers), cookie (httpSessions); ``sso_bootstrap`` is blocked and never bypasses MFA. [[attestra/runner/scanners/zap.py#ZapAdapter#build_argv]] accepts optional ``auth_context_path`` / ``auth_opts`` and wires ``-n`` / ``-U`` only for mounted ``.context`` files — never passwords via ``-z`` or argv logged into ScanRun.extra.

## Authenticated scan wiring

Link a scan run to an auth credential profile and pass session material into ZAP/Nuclei without putting secrets on argv.

Migrations `0031_scan_run_auth`, `0032_auth_profile_extra_headers`, and `0033_auth_profile_extra_cookies` add `auth_profile_id` / auth result fields on [[attestra/models.py#ScanRun]] plus optional non-secret headers and encrypted extra cookies on [[attestra/models.py#AuthCredentialProfile]]. [[attestra/auth_web/scan_auth.py]] loads the profile, resolves [[attestra/credentials/store.py#get_secret]], and builds scanner auth options. Worker paths pass those options into adapters; plaintext never enters SQL columns or ScanRun logs. Per-scan secret dirs come from [[attestra/auth_web/scan_auth.py#new_secret_dir]] under `ATTESTRA_AUTH_SECRET_DIR` (default OS temp). Compose workers must set that under the `/data` bind mount (e.g. `/data/auth-secrets`) so nested `docker run -v` can mount Nuclei's `attestra-nuclei-auth.yaml` via [[attestra/runner/scanners/base.py#docker_host_path]]; see [[architecture#Local Docker Compose]].

For ``header`` / ``cookie`` profiles with ``config_json.refresh_url``, [[attestra/auth_web/scan_auth.py#prepare_for_run]] runs the pre-scan ``verify_url`` check first; on failure it tries one [[attestra/auth_web/session_guard.py#attempt_relogin]] (JSON/cookie refresh) and re-verifies before refusing the scan. That covers short-lived access tokens whose refresh cookie is still valid (e.g. HarmonyPM ``Unauthorized`` / ``SESSION_EXPIRED`` on the pasted Bearer while ``refreshToken`` renews). Refresh failure keeps the original login-check note and appends the refresh reason. Profiles without ``refresh_url`` still fail closed on the first failed login check.

### Mid-scan session guard

Detect session loss during ZAP, Nuclei, and automated VAPT; bounded re-login from the auth profile; unrecovered work is blocked, never passed.

[[attestra/auth_web/session_guard.py]] wraps verify/relogin with `ATTESTRA_AUTH_MIDSCAN_ENABLED` (default on), `ATTESTRA_AUTH_RELOGIN_MAX`, and heartbeat/chunk spacing. [[attestra/auth_web/scan_auth.py#prepare_for_run]] attaches a guard that can rewrite Nuclei `-sf` / ZAP hook data on renew. Nuclei chunks re-verify between batches; automated cases T19–T22/SESSION call [[attestra/automated_vapt/core/orchestrator.py#_ensure_session_for_case]]. Public notes use `auth-loss:` / `auth-recovered:` markers without secrets. Set `ATTESTRA_AUTH_MIDSCAN_ENABLED=0` for pre-flight-only behaviour.

[[attestra/automated_vapt/core/session_auth.py#midscan_required]] reads opt-in `ATTESTRA_AUTH_MIDSCAN_REQUIRED` (default off). When set and no enabled guard is attached, [[attestra/automated_vapt/core/session_auth.py#SessionAuth#ensure_alive]] returns lost with `mid-scan guard required but unavailable` instead of assuming alive; the orchestrator maps that to `NOT_TESTED` / `midscan_guard_required`. Ready sessions without a guard report `auth_assurance: unguarded` in [[attestra/automated_vapt/core/session_auth.py#SessionAuth#public]].

## Scan execution record

Value-free per-scan coverage/limitations JSON written beside ScanRun status for reports and UI.

[[attestra/runner/scan_execution.py]] builds schema ``se1`` ``scan-execution.json`` from adapter notes (timeouts, auth loss, skipped start URLs) without secrets; redacts error text again before persist.

## Email OTP login

Best-effort form login that fetches an emailed one-time code so authenticated scanners can reuse the resulting session.

[[attestra/auth_web/otp.py]] drives injectable HTTP and IMAP callables (unit-testable without live mail). Profile `config_json` names login/OTP URLs and field names; the credential store holds the password and optional IMAP app password. Secrets are never logged. JavaScript-only SPA logins may still require a pasted cookie/header method instead.
