# Tests

Pytest suite covering importers, scope/authorization logic, business services, the REST API, and compliance+reports. Lives in `tests/`.

## Fixtures

Synthetic data used by both `attestra/cli.py cmd_demo` and the test suite lives in `tests/fixtures/`.

| File | Contents |
| --- | --- |
| `authorization.txt` | Plain-text signed RoE sample |
| `zap.json` | OWASP ZAP traditional-json: 3 alerts (XSS high, CSRF medium, header low) on `https://shop.example.com`; one confidence-0 false-positive that must be skipped |
| `nuclei.jsonl` | Three JSONL findings on `shop.example.com`: CVE-2024-9999 (critical, CVSS 9.8), CVE-2023-1234 (high), TLS cipher (medium) |
| `trivy.json` | Container image `registry.example.com/shop/api`: CVE-2024-9999 and CVE-2023-5678 in packages; DS002 misconfiguration |
| `semgrep.sarif` | SARIF 2.1 with CWE-89 SQL injection on `services/payments/views.py:42` and CWE-78 on `services/payments/tasks.py:87` |
| `kev.json` | CISA KEV catalog with CVE-2024-9999 (matches nuclei and trivy) |
| `epss.csv` | EPSS scores for CVE-2024-9999 (0.97) and CVE-2023-1234 (0.45) |
| `testssl/gaps_r17_r18.json` | SHA224 `cert_signatureAlgorithm` (INFO) plus OCSP stapling not offered with empty `cert_ocspURL` |
| `testssl/gaps_r18_ocsp.json` | OCSP stapling not offered with non-empty `cert_ocspURL` |
| `testssl/gaps_r17_handshake.json` | Strong cert ECDSA SHA384 plus `FS_TLS12_sig_algs` offering SHA1 (C8 handshake R17) |
| `testssl/gaps_strong.json` | All-strong TLS protocols/ciphers/certs for empty finding + summary coverage |
| `testssl/gaps_expired.json` | CRITICAL `cert_expirationStatus` expired certificate |
| `testssl/engine_problem.json` | WARN `engine_problem` GOST/engine note plus one real TLS1 finding |
| `burp/burp_issues.xml` | Hand-made Burp Issues XML: SQLi + XSS on `shop.example.com`, one out-of-scope host |
| `burp/xxe_billion_laughs.xml` | Hostile entity-expansion XML that must be refused |
| `nessus/sample.nessus` | Hand-made Nessus v2: TRACE + SSL + service info + 19506 note; one out-of-scope host |
| `nessus/xxe_billion_laughs.nessus` | Hostile entity-expansion Nessus XML that must be refused |
| `ai/promptfoo/results_failed.json` | Promptfoo v3 export: failed red-team assertions (+ ERROR row skipped) |
| `ai/promptfoo/results_passed.json` | Promptfoo v3 export: all assertions passed |
| `ai/promptfoo/results_malformed.json` | Unsupported promptfoo shape (no results array) |
| `ai/safelabs/report.json` | safelabs-eval CLI JSON: vulnerable + fail (+ uncertain/pass/missing/error skipped) |
| `ai/safelabs/eval_records.json` | safelabs-eval EvalResult `records[]` with nested `scoring_result` |
| `ai/pyrit/attack_results.json` | PyRIT attack-result export: one success + failure/error/undetermined |
| `ai/pyrit/attack_results.jsonl` | PyRIT JSONL: one success + one failure |

## conftest.py

Shared fixtures that isolate each test from real data and from other tests.

- `fresh_db`: patches [[attestra/config.py#DATA_DIR]], points at a throwaway `attestra_test_*` Mongo DB via `mongo_test_db`, and resets `db._engine`/`db._SessionLocal` to `None`.
- `engagement`: creates an engagement with a valid authorization covering `production`+`staging`, and four assets (web app, container image, two repos).
- `loaded`: extends `engagement` by importing all four fixture tool files and applying KEV+EPSS enrichment.
- `api_credentials` / `auth_headers`: lead + reviewer users with Bearer API keys.
- `client`: wraps `fresh_db` in a `TestClient(app)` with a lead Bearer token; the lifespan's `db.init()` call is a no-op because the engine is already set.

## test_importers.py

Pure parser tests ÔÇö no database required.

Covers [[attestra/importers/zap.py#parse]], [[attestra/importers/nuclei.py#parse]], [[attestra/importers/trivy.py#parse]], [[attestra/importers/sarif.py#parse]], and the dispatch layer [[attestra/importers/__init__.py#parse]].

Key assertions: ZAP confidence-0 items skipped; multi-instance XSS expands to separate findings; nuclei CVEs and CVSS populated; trivy DS002 misconfiguration gets CWE-16; SARIF CWE-89 present; unsupported tool raises `ValueError`.

## test_testssl_gaps.py

R17/R18 detection-gap coverage for [[attestra/importers/testssl.py#parse]] and [[attestra/runner/scanners/testssl.py#_flags]].

SHA224 INFO yields the fixed weak-signature title (Low, CWE-327); OCSP stapling not offered is emitted only when `cert_ocspURL` is set; baseline argv omits `-U` / `--vulnerable`.

## test_site_grade.py

Phase 1 Observatory-style site grade helpers in [[attestra/grade.py#score_from_findings]], [[attestra/grade.py#grade_from_score]], and [[attestra/grade.py#MODIFIERS]].

### All good scores A

No findings keeps score 100 and grade A+.

### Missing CSP HSTS TLS legacy

Missing CSP, missing HSTS and TLS 1.0 together score 35 (D).

### Expired cert caps F

An expired certificate sets cap_f so the letter is F.

### False positive ignored

False-positive findings do not take points off.

### Bonus only above 90

Bonuses are skipped when the running score is below 90.

### Grade band edges

Band edges match A+, A, A-, B+, B, B-, D-, F including cap_f.

### Modifiers table present

The MODIFIERS table includes csp_missing at -25 and the grade band list starts at A+.

## test_sites_dashboard.py

Phase 12 sites dashboard: tenant list, open counts, trend, sort, and live HarmonyPM check for [[attestra/services.py#list_tenant_sites]].

### Tenant isolation

API and `/sites` show only the signed-in tenant’s targets.

### Counts and trend

Open severity counts match findings; trend is up then down across finished scans; cancelled scans do not drive trend.

### Not graded and single scan

No finished scan → not graded and trend dash; one finished scan → graded with trend dash; failed-only stays not graded.

### Sort worst grade first

Default sort puts F before A.

### Live data HarmonyPM

Temp copy of the live DB: HarmonyPM rows render on `/sites` with grade, last scan, counts, and trend.

## test_asset_history.py

C11 per-target history helpers in [[attestra/history.py#diff_fingerprints]], [[attestra/history.py#scan_letter_grade]], and [[attestra/history.py#trend_svg]].

### Diff new fixed still-open

Two fingerprint sets where one finding is fixed and one is new give fixed=1, new=1, still-open=the rest.

### Letter grades A through F

AÔÇôF grade follows critical/high/medium thresholds.

### Trend svg renders

`trend_svg` returns an SVG comparing current and previous severity bars using the enterprise report palette (critical `#a1161b`, high `#d0461b`, medium `#b7791f`, low `#1d5f8a`, info `#6b7280`; previous bars at 45% opacity).

## test_webcheck_dns.py

Mocked DNS posture tests for [[attestra/runner/scanners/webcheck_dns.py#dns_checks]] and [[attestra/runner/scanners/webcheck_dns.py#dns_posture]] (CAA/AAAA/SPF/TLSA plus email and DNSSEC). Never uses live DNS.

### Email DNS severities and N/A

DMARC/DKIM/MTA-STS/TLS-RPT/DNSSEC findings use the prompt severities; no MX marks email checks not applicable; out-of-scope apex skips lookups.

### DKIM selectors and MTA-STS fetch gate

DKIM queries only the fixed selector list; MTA-STS policy is fetched once and only when `mta-sts.<apex>` is in scope.

### Fingerprint stable across runs

The same mocked answers produce identical finding fingerprints on two runs.

## test_csp_policy.py

C10 CSP analysis for [[attestra/runner/scanners/webcheck.py#check_csp_policy]] and ZAP alertRef fingerprint merge.

### Strong policy yields no findings

A tight CSP produces no findings and a passed check row.

### Unsafe-eval http and wildcard

`script-src` with `'unsafe-eval'`, `http://x.com` and `*` yields three findings with the right evidence.

### Missing required directives

CSP with only `default-src` flags missing `object-src`, `base-uri` and `frame-ancestors`.

### Webcheck and ZAP CSP fingerprints merge

webcheck unsafe-eval and ZAP 10055-10 share the same fingerprint via alertRef variant.

## test_cookie_flags.py

C9 cookie flag coverage for [[attestra/runner/scanners/webcheck.py#check_cookies]] and multi Set-Cookie handling in [[attestra/runner/http_safe.py#safe_request]].

### Two cookies three missing flags

One cookie missing Secure and another missing HttpOnly and SameSite yield three findings with session Low vs non-session Info.

### Fully flagged cookie is passed

A cookie with Secure, HttpOnly and SameSite yields no finding and a C5 passed row.

### No cookies is skipped

No Set-Cookie header yields a skipped not-tested row and no findings.

### Evaluate primary includes cookie checks

`evaluate_primary` merges cookie findings and failed check rows.

### Importer keeps cookie variant

The webcheck importer stores `cookie:{name}:{flag}` as the finding variant.

### Http_safe keeps multiple set-cookie

`safe_request` joins multiple Set-Cookie response headers with newlines.

## Gap 10 report stack versions

ShieldByte Gap #10 coverage in `tests/test_gap10_report_stack_versions.py`: Express+Cloudflare stack layers, Helmet node snippets, mocked AI adapter version probes, and numbering legend in technical HTML.

### Express plus Cloudflare prefers node origin

`detect_server_type` / `detect_stack_layers` treat Express behind Cloudflare as origin=node and edge=cloudflare, not None.

### Layered snippets return node and cloudflare

`snippets_for_report` with layered origin+edge returns both node and cloudflare texts when present.

### Ambiguous nginx apache still None

nginx+apache without Node remains ambiguous so the nginx+Apache fallback pair still applies.

### Helmet node snippets on header titles

XCTO, Referrer-Policy, CSP, HSTS, and clickjacking seed titles carry `snippet_node` without dropping other stacks.

### Garak version probe mocked

Garak `version()` returns `garak <installed>` when `check_python_package` reports a version.

### Promptfoo version probe mocked

Promptfoo `version()` returns `promptfoo <installed>` when `check_promptfoo` reports a version.

### Safelabs version probe mocked

SafeLabs `version()` returns `safelabs-eval <installed>` when the package probe succeeds.

### Unknown version never invented

Failed probes leave adapters at name-only (`garak` / `promptfoo` / `safelabs-eval`) with no invented pin.

### Numbering legend only present types

`_numbering_legend` emits only identifier types that exist in the supplied context.

### Legend in technical HTML

Generated technical HTML includes `#numbering-legend` with Engagement and Finding rows when those ids are present.

## test_fix_snippets.py

Phase 10 library fix text: importance, effort, fix steps and nginx/Apache/IIS/Cloudflare snippets on header/TLS/cookie/CSP writeups.

### Header TLS cookie CSP seed fields present

Every header/TLS/cookie/CSP seed writeup has non-empty importance, effort, fix steps and four server snippets.

### Snippet syntax sanity

nginx directive lines end with `;` and IIS snippets parse as XML.

### Report picks server snippet

A known server type keeps one snippet; unknown server type shows nginx and Apache.

### Finding page and report render with and without

Finding page and technical report show snippets when present and still render when fix fields are empty.

### API finding includes fix fields

`GET /api/engagements/{eid}/findings` always includes the fix fields; matched header findings are non-empty.

### Empty fix fields still render

Legacy library rows with blank fix columns serialize and update without error.

### Live HarmonyPM report snippets

On a temp live DB copy, the HarmonyPM technical report includes fix snippets for header findings.

## test_finding_comments.py

Phase 17 finding comment threads: API/UI add-list-delete, roles, XSS escape, audit, and exclusion from share/default report.

### API add list delete

API create/list/soft-delete round-trip on a finding for an authorized writer.

### UI add list delete and XSS

UI form posts escape HTML in comment bodies and support soft-delete from the finding page.

### Other tenant denied

Cross-tenant principals cannot list or add comments on another tenant's finding.

### Read-only cannot delete others

Reviewers and auditors cannot delete another user's comment.

### Audit rows

Add and delete write `finding.comment.added` and `finding.comment.deleted` audit rows.

### Absent from share and default report

Comment bodies never appear in [[attestra/comments.py#finding_fields_for_share]] or default technical report HTML (`include_comments` off).

### Live HarmonyPM comment

Optional offline note against a HarmonyPM DB copy; skipped when that copy is not present.

## test_safe_browsing.py

Phase 13 Google Safe Browsing lookup via [[attestra/runner/scanners/safe_browsing.py#check_safe_browsing]] (mocked HTTP; key never logged).

### No key skips with note

Flag on without `ATTESTRA_GSB_API_KEY` adds the skip note, a skipped check, and makes zero HTTP calls.

### Off by default

With the flag unset, the check is silent even when a key is present (no note, no network).

### Listed yields high finding

Mocked matches for MALWARE / SOCIAL_ENGINEERING yield one High finding and a failed check.

### Clean yields passed check

Empty API matches yield the passed check `Not on Google Safe Browsing list`.

### API error is a note

Timeouts and API failures become a scan note and skipped check; the fake key is stripped from the note.

### Key never in logs or report

Captured logs and a saved `webcheck.json` never contain the fake key `TESTKEY123`.

### Batch one request

Several URLs produce a single POST whose `threatEntries` lists every URL.

### Mask secret helper

[[attestra/runner/scanners/safe_browsing.py#mask_secret]] replaces the raw key in strings.

### Importer keeps variant

The webcheck importer stores `webcheck/safe-browsing` with variant `safe-browsing`.

## test_sri_mixed_content.py

Phase 14 SRI and mixed-content checks on already-fetched HTML via [[attestra/runner/scanners/webcheck.py#check_sri]] and [[attestra/runner/scanners/webcheck.py#check_mixed_content]].

### Bad SRI yields finding

External script/style without integrity yields one Medium SRI finding listing both CDN URLs.

### Integrity present is clean

Cross-origin tags with integrity yield no SRI finding and a passed check.

### Good page passes SRI and mixed

A page with relative assets and integrity-backed CDN links passes both SRI and mixed-content checks.

### Active mixed content

An https page with `http://` script/style/iframe yields active mixed content (Medium).

### Passive mixed content

An https page with `http://` image/media yields passive mixed content (Low).

### Relative and protocol-relative

Relative URLs need no SRI; protocol-relative `//cdn` is treated as https on https pages (SRI may still apply; not mixed content).

### Http page skips mixed content

Mixed-content checks are skipped when the page scheme is http.

### Fingerprints stable across runs

SRI and mixed-content fingerprints stay stable per target and finding type across runs and URL list changes.

### Importer keeps sri variant

The webcheck importer stores `sri` / `mixed-content-*` as the finding variant.

### Evaluate primary wires body

`evaluate_primary` with `body=` merges SRI/mixed findings; without `body` those checks are omitted.

### Evidence caps at twenty URLs

Evidence lists at most 20 URLs then `... and N more`.

### Scan request count unchanged

HTML SRI/mixed checks do not add HTTP requests beyond the usual webcheck set.

## test_http_redirect.py

HTTP → HTTPS upgrade checks for [[attestra/runner/scanners/webcheck.py#check_http_no_redirect]] and grade key `http_no_https_redirect`.

### 301 same host passes

301 to https:// on the same host yields no finding.

### 308 same host passes

308 to https:// on the same host yields no finding.

### 302 temporary low

302 to https:// on the same host is Low temporary redirect.

### 307 temporary low

307 to https:// on the same host is Low temporary redirect.

### Other host low

HTTPS Location on a different host is Low other-host.

### Http target medium

Redirect to http:// is Medium.

### 200 no redirect medium

HTTP 200 with no redirect is Medium does-not-redirect.

### Connection refused passed

No HTTP answer yields note `HTTP not served` and no finding.

### Grade penalty on no redirect

`http_no_https_redirect` is −20 for no-upgrade and other-host; temporary same-host HTTPS does not take that penalty.

### Adapter one request redirects off

WebcheckAdapter sends exactly one http:// request with `follow_redirects=False` and stores Location.

### Out of scope not requested

When plain HTTP is refused by scope, no http:// request is sent and the check is skipped.

### Adapter connection refused passed

Connection refused on the http probe marks the upgrade check passed with `HTTP not served`.

### Live data HarmonyPM offline

Stored HarmonyPM webcheck.json http:// 301 is classified offline with no new network request.

## test_testssl_c8.py

C8 TLS coverage for handshake R17, expiry titles, and [[attestra/importers/testssl.py#summarize]].

### Handshake R17 when cert is strong

Strong cert ECDSA SHA384 with handshake offering SHA1 yields one Low finding with variant `handshake`.

### Strong TLS yields no findings

All-strong fixture produces an empty finding list.

### Expired certificate finding

CRITICAL `cert_expirationStatus` becomes a clear expiry finding.

### TLS summary from strong fixture

`summarize()` fills protocols, best/weakest cipher, cert expiry, chain, signatures and OCSP.

### TLS summary empty means not scanned

Empty input yields `scanned=False` for the report "not scanned" row.

### Cert and handshake R17 can both show

Weak cert signature and weak handshake hashes produce two findings with different variants.

## test_burp_nessus.py

Burp Issues XML and Nessus `.nessus` importers: fields, notes, scope skip, XXE refuse, re-import.

### Burp fixture fields

Hand-made Burp XML yields SQL injection (high) and XSS (medium) on `shop.example.com` with request evidence in the description.

### Nessus fixture fields

Hand-made `.nessus` maps plugin id, severity 0–4, CVE/CVSS and `host:port` location; plugin 19506 is absent from findings.

### Nessus scan info is a note

[[attestra/importers/nessus.py#extract_notes]] keeps plugin 19506 text; parse does not emit it as a finding.

### Reimport same fingerprints

Re-parsing Burp and Nessus fixtures produces identical fingerprint sets with no collisions inside one file.

### XXE refused

Billion-laughs Burp and Nessus fixtures raise `ValueError` from [[attestra/importers/_xmlutil.py#parse_xml]].

### Out of scope hosts skipped

[[attestra/services.py#import_results]] imports only in-scope Burp/Nessus hosts, counts the rest in `unmatched_findings`, and stores Nessus scan-info on `notes_json`.

### Reimport no duplicates

Second Burp import merges the same fingerprints with zero new findings.

### Dispatch registry

[[attestra/importers/__init__.py#parse]] accepts tool keys `burp` and `nessus`.

## test_testssl_engine_note.py

Phase 3: testssl scanner diagnostics are import/scan notes, not findings.

### Engine problem is not a finding

Fixture with `engine_problem` WARN plus TLS1: parse yields only TLS1; [[attestra/importers/testssl.py#extract_notes]] keeps the GOST/engine text.

### Import stores notes not findings

[[attestra/services.py#import_results]] writes GOST/engine text to `notes_json` and does not create an `engine_problem` finding row.

## test_caa_merge.py

R15: webcheck `dns-caa` and testssl `DNS_CAArecord` merge through the shared CAA fingerprint.

### Canonical CAA fingerprints match

[[attestra/fingerprint.py#canonicalize_for_merge]] maps both tool variants to the same key (variant `dns-caa`, CWE-16, bare host).

### Import both tools one finding

Importing webcheck then testssl CAA reports leaves one finding whose `tools` list is both `webcheck` and `testssl`.

### Legacy testssl CAA still merges

An older `DNS_CAArecord` fingerprint (`host:port` + param) is adopted and upgraded when webcheck `dns-caa` is imported.

## test_site_grade.py

Unit tests for the Observatory-style site grade in [[attestra/grade.py]].

### All good scores A

No open findings keeps score 100 and grade A+.

### Missing CSP HSTS TLS legacy

Missing CSP, HSTS and legacy TLS together drop the score into the D band.

### Expired cert caps F

An expired certificate sets the F cap even when other scores are high.

### False positive ignored

Findings marked false_positive do not change the score.

### Bonus only above 90

Positive modifiers only apply when the score is already at least 90.

### Grade band edges

Letter bands and the F cap match the documented cutoffs.

### Modifiers table present

`MODIFIERS` and `GRADE_BANDS` expose the expected CSP penalty and A+ band.

## test_scope.py

Authorization validity, asset URL rules, `match_asset` label-boundary logic, environment-gated import refusal, and duplicate asset detection.

Key assertions: `is_valid()` and `covers()` respect date windows and environment lists; `web_app` without full URL raises `ServiceError`; `staging.shop.example.com` does not match the `shop.example.com` production target; import refused when a matched asset's environment is not authorized; adding the same identifier twice raises `ServiceError`.

## test_services.py

Business-rule tests for [[attestra/services.py]].

Key assertions: import gate refuses without auth; fingerprint dedup on reimport yields zero new findings; KEV enrichment sets `kev=True`; EPSS populates scores; `transition()` enforces the TRANSITIONS graph; `false_positive` and `risk_accepted` require a note; a `fixed` finding reopened on reimport; [[attestra/audit.py#verify]] returns `(True, None)` for untampered chain, `(False, id)` after direct hash mutation.

## test_api.py

HTTP integration tests via `TestClient` (context-manager form, no deprecation warnings).

Key assertions: `GET /api/health` returns `{"status":"ok"}`; write endpoints without Bearer token return 401; engagement created returns 201; findings endpoint returns list with expected shape; `status` filter works; invalid transition returns 409; compliance endpoint returns control list; audit verify endpoint reports chain intact.

## test_compliance_reports.py

Compliance engine rollup, assessor overrides, report generation, four-eyes approval, and report verification.

Key assertions: PCI DSS 4, ISO 27001, SOC 2 evaluations return non-empty lists with valid status values; critical CDE findings drive at least one control to `not_met`; confirmed status overrides engine proposal; unknown framework raises `ValueError`; `generate_report` writes HTML to disk; `approve_report` signs with different actor; same actor rejected by four-eyes rule; `verify_report` confirms hash and HMAC.

## Mongo schema migrations

Mongo init applies document schema migrations; SQL Alembic tests are retired.

[[attestra/persistence/mongo/client.py#init_mongo]] runs pending revisions under `attestra/persistence/mongo/migrations`. Coverage lives under `tests/persistence/` (indexes, backup/restore, ORM session, jobflow). Legacy Alembic trees and `tests/test_migrations.py` are archived under `.migration_backups/sql_removal/`.

## Phase 1 security and runner tests

Comprehensive Phase 1 test coverage in `tests/security/`, `tests/runner/`, `tests/jobs/`, and `tests/e2e/`.

### tests/security/test_authorization.py

Validates [[attestra/runner/authorization.py#authorize_target]], [[attestra/runner/authorization.py#validate_url_target]], [[attestra/runner/authorization.py#validate_image_target]], and [[attestra/runner/authorization.py#assert_safe_cli_arg]] using the `engagement` fixture. Covers off-list host, wrong scheme, path outside prefix, unsafe CLI metacharacters, expired auth via [[attestra/runner/authorization.py#scope_for_engagement]], and exact image match (`nginx:1.25` allowed; `nginx-evil` rejected).

### tests/security/test_ssrf_policy.py

Parametrized tests for [[attestra/runner/authorization.py#is_blocked_ip]] and [[attestra/runner/authorization.py#validate_resolved_ips]]. CGNAT, metadata (169.254.169.254), unspecified (0.0.0.0/8), and IPv4-mapped loopback are all blocked. Public IP 8.8.8.8 passes when `allow_private=False`.

### tests/security/test_dns_pinning.py

Mock resolver tests for [[attestra/runner/dns_pin.py#pin_url]]. Verifies PinnedTarget fields on success; verifies AuthorizationError with "blocked IP" when resolver returns 169.254.169.254 or CGNAT address.

### tests/security/test_redirect_reauth.py

Loopback HTTP server that issues a 302 to `https://evil.example.com`. Asserts `safe_get` with a scope restricting to 127.0.0.1 raises AuthorizationError. Uses manually constructed `AuthorizedScope` with `allow_private=True` and `private_ok_hosts`.

### tests/security/test_zap_pin_egress.py

Tests [[attestra/runner/scanners/zap.py#ZapAdapter]] `build_argv` includes `--add-host host:ip`; and `quarantine_if_out_of_scope` returns a reason string for an extra out-of-scope site, None for in-scope, and "invalid ZAP JSON" for bad bytes.

### tests/runner/test_adapters_argv.py

Verifies argv for trivy, semgrep, nuclei, and zap contains no shell metacharacters. Tests that [[attestra/runner/scanners/base.py#require_digest_image]] raises for floating tags and that each adapter's `image_ref()` raises when `SCANNER_IMAGES` contains a non-digest reference.

### tests/runner/test_scan_run.py

Tests [[attestra/jobs/durable.py#_hash_file]] produces the same hex digest as `hashlib.sha256` for files up to and exceeding 1 MB.

### tests/runner/test_gate.py

Tests [[attestra/runner/gate.py#check]] raises `GateError` for before-window, after-window, expired auth, intrusive profile without flag, and rate limit exceeded. Verifies `scan.refused` audit events are recorded. Tests nuclei active profile is allowed when `intrusive_allowed=True`.

### tests/runner/test_scope_rules.py

Verifies deny rules beat allow-list entries via [[attestra/runner/authorization.py#validate_url_target]]. Verifies [[attestra/services.py#remove_scope_rule]] writes a `scope_rule.remove` audit event.

### tests/jobs/test_durable.py

Covers [[attestra/jobs/durable.py#enqueue]], [[attestra/jobs/durable.py#claim_job]], [[attestra/jobs/durable.py#complete_job]], [[attestra/jobs/durable.py#recover_interrupted_jobs]], and [[attestra/jobs/durable.py#resume_queued_jobs]]. Stale heartbeat jobs (past `JOB_STALE_HEARTBEAT_S`) are re-queued. Jobs whose window has passed are refused on resume.

### tests/jobs/test_kill_switch.py

Spawns a 60-second `python -c "time.sleep"` process via [[attestra/runner/scanners/base.py#run_process]] with a pre-set cancel `threading.Event`; asserts the process is killed and the result has `cancelled=True`.

## test_cancel_scan_typo_ui.py

Phase 7 cancel scan, portal typo check, and the four partly-fixed UI audit points (tests/test_cancel_scan_typo_ui.py).

### Cancel queued scan

[[attestra/services.py#cancel_scan]] on a queued scan sets status `cancelled`, ends the run, and writes `scan.cancelled`.

### Cancel running signals stop

Cancelling a running scan calls [[attestra/jobs/durable.py#signal_job_cancel]] so the in-flight adapter Event is set.

### Cancel refused finished tenant role

Finished scans return 409; other-tenant and read-only roles are refused.

### Cancel sends no finished webhook

A cancelled scan does not queue `scan.finished` deliveries ([[attestra/webhooks/service.py#safe_emit_scan]]).

### Protal gone from seed

Seed, demo, templates and fixtures contain no `protal` string.

### UI points six forty-seven fifty-five eighty-seven

Read-only HTML POST redirects to the portal; edit renames client and engagement; finding detail and FP tool drill-down pages render.

### tests/e2e/test_runner_e2e.py

`@pytest.mark.integration` tests skipped unless the required tool binary is present. Minimal stubs for trivy fs scan and nuclei argv construction.

## Phase 2 auth tests

Identity, RBAC, tenant matrix, OIDC claim checks, and API security middleware.

### tests/auth/test_keys.py

Covers [[attestra/auth/keys.py#hash_api_key]], revocation via [[attestra/auth/keys.py#revoke_api_key]], password scrypt roundtrip, and four-eyes by user id in [[attestra/reports/render.py#approve_report]] (spoofed actor name cannot bypass).

### tests/auth/test_tenant_matrix.py

Parametrized role permissions plus cross-tenant get/list returning 404 for client viewers and membership-scoped staff.

### tests/auth/test_oidc.py

[[attestra/auth/oidc.py#validate_id_token_claims]] rejects bad nonce, wrong audience, and expired tokens; [[attestra/auth/oidc.py#map_oidc_role]] maps Keycloak roles/groups.

### tests/auth/test_api_security.py

Asserts CSP / X-Frame-Options headers and that [[attestra/api_security.py#RateLimiter]] / [[attestra/api_security.py#RateLimitMiddleware]] return 429 after the limit.

## Phase 2 bug fixes

Regression coverage for invite email hints, SoA/PDF display, and workflow-rule soft-deactivate (tests/test_phase2_bugs.py).

### Known emails skip revoked used invites

[[attestra/alerts/service.py#known_tenant_emails]] returns only unused, non-revoked invite emails for a tenant.

### iso_soa framework display name

Generated iso_soa HTML shows the library framework display name, not the raw key `iso_27001_2022`.

### PDF human times use display TZ

[[attestra/reports/pdf.py#_human_times]] formats timestamps in `ATTESTRA_DISPLAY_TZ` including the zone abbreviation.

### Workflow rule deactivate

`DELETE /api/workflow-rules/{id}` and `POST /api/workflow-rules/{id}/deactivate` both set `active=False`; [[attestra/webhooks/service.py#rule_matches]] then returns false.

## CLI key and user admin

Local CLI coverage for API key list/revoke and lead-scoped user disable.

### tests/test_cli_keys_users.py

Checks `attestra key list` and `attestra key revoke` (including the `api_key.revoke` audit row), `attestra user disable` for a lead disabling a same-tenant reviewer, and that a lead cannot disable another lead.

## Phase 3 compliance tests

Library integrity, ASV/segmentation process rules, risk expiry, OWASP mapping, SLA ageing, and quarterly schedules.

### tests/test_library_integrity.py

Fails if any CWE mapping lacks `strength` in `{full, partial}` or a non-empty rationale, or references an unknown objective / untitled control. Asserts Phase 3 PCI/ISO/SOC refs exist.

### tests/test_phase3_compliance.py

Covers ASV ÔåÆ PCI 11.3.2 `met`, risk acceptance expiry reopening findings, CWE-89 ÔåÆ A03, SLA breach listing, scan schedule enqueue, segmentation ÔåÆ 11.4.5, and `iso_soa` / `ageing` report renders.

## Phase 4 report tests

Report workflow, retest false-close, letters, DOCX/PDF, SARIF/OSCAL, packs, and Ed25519 signing.

### tests/test_report_workflow.py

Reject loop; same user cannot QA their own draft; three distinct actors for submit → QA → sign with role enforcement on sign; Super Admin may QA and sign a report they authored.

### Scan complete saves draft report

[[attestra/reports/auto_draft.py#ensure_draft_technical_report]] creates or refreshes a draft technical report after worker scan complete, and skips when the latest technical report is already submitted (`tests/test_auto_draft_report.py`).

### tests/test_retest_false_close.py

[[attestra/retest.py#finalize_retest]] never returns `fixed` when the ScanRun targeted a different asset; returns `fixed` when asset ids match.

### tests/test_phase4_exports.py

Closure/attestation letters (no finding IDs), DOCX/PDF sha storage, SARIF structure, OSCAL min schema, framework pack zip (including sealed-path rebuild), executive trend SVG, signature verify.

### High-level report

`tests/test_high_level_report.py` checks the `high_level` kind from [[reports#Kinds#High-level report]] and its effects.

- The kind is registered and has a template label.
- Informational findings are counted but never listed, and get no KPI tile.
- KPI tiles show open counts, so report QA raises no `severity_total_mismatch` even with a closed finding.
- The findings table has fixed column widths, and WeasyPrint gets the in-cell wrapping rule.
- Rows sort by severity, then report order.
- The report has a Contents list and the twelve numbered sections in order; signing fills its Document control QA and signer cells.
- Automated runs are summarised as case counts (skipped or deferred count as not tested) with no images.
- WeasyPrint gets a Contents list built from the section headings, with page numbers.
- The report has no evidence images, PoC pairs, per-finding cards, compliance or chart markup.
- Each `F-n` ID and title matches the technical report.
- The plain (unbranded) view drops the logo and the Attestra footer but keeps the list.

### PDF layout rules

`tests/test_pdf_layout.py` guards the xhtml2pdf layout fixes in [[reports#Exports#PDF presentation]].

- URLs stay whole in prose and wide tables, and wrap only in narrow multi-column tables. `</thead>` is not mistaken for a closing cell.
- Each column is at least as wide as its longest word.
- Data tables repeat their header row.
- Severity badges keep a space before the following text.
- The OWASP PDF has exactly one Disclaimer.
- Letters show their display name in the header line.

### Plain PDF and Word downloads

`tests/test_report_plain_exports.py` checks [[reports#Exports#Plain PDF and DOCX]] for every report kind.

- The plain view banner links the unbranded PDF and Word files.
- Both formats download as `-plain` attachments with no wordmark, powered-by line or Word author.
- The high-level report has no product mention at all.
- The branded footer (unsigned/QA explanation, page-number hint) stays in the branded original but is absent from the plain view, PDF and Word.
- Plain downloads never change the stored branded export hashes.
- Unknown formats return 404.

### Report HTML PDF Docs downloads

Report HTML view shows Download PDF and Download Docs in the sign-off banner only; engagement page has neither.

Those links hit `GET /reports/{rid}/export/pdf` and `/export/docx` and return PDF / DOCX bytes; unknown formats return 404.

## Phase 4 market exports

PDF engine probe, OSCAL AR/POA&M validation, Word re-export, JSON engagement export, and XLSX sheets ([[tests/test_phase4_market_exports.py]]).

### PDF engine status probe

[[attestra/reports/pdf.py#pdf_engine_status]] returns `available`, `engine` (`weasyprint`|`xhtml2pdf`|`none`), and a clear install message when neither engine loads.

### Health PDF engine fields

`GET /api/health` includes `pdf`, `pdf_engine`, and `pdf_message` from [[attestra/reports/pdf.py#pdf_engine_status]] so admins see a clear missing-engine message.

### API and UI Excel JSON routes

`GET /api/engagements/{eid}/export/xlsx` and `/export/json` return the workbook and JSON payload; engagement page links and UI routes download the same formats.

### OSCAL AR and POA&M schema validation

Min schema plus [[attestra/reports/oscal.py#schema_for_oscal_kind]] validates assessment-results and POA&M exports; deliberately broken docs yield nested-key errors.

### Word re-export twice every kind

Calling [[attestra/reports/export.py#export_report_formats]] twice for every [[attestra/reports/render.py#KINDS]] yields DOCX bytes starting with `PK` without error.

### JSON engagement export shape

[[attestra/reports/engagement_export.py#export_engagement_json]] includes version fields, engagement (VA + PT label), findings, controls, evidence, and reports; audits `engagement.exported` with `format=json`.

### JSON engagement export evidence metadata only

Evidence rows expose only kind/filename/sha256/note/finding_id — never body, path, bytes, or content keys.

### JSON engagement export formula and secret absence

Secrets from evidence bodies do not appear in the JSON dump; formula-like finding titles stay plain strings (no CSV quote-prefix).

### XLSX three sheets

[[attestra/reports/xlsx_export.py#export_engagement_xlsx]] workbook has Findings, Controls, and Evidence sheets with expected headers, freeze panes, and auto-filter.

### XLSX formula guard

A finding title of `=cmd()` is prefixed with a single quote in the Findings sheet so Excel does not treat it as a formula.

### XLSX evidence metadata only

Evidence sheet lists metadata only; evidence body bytes and secrets never appear in the workbook.

### XLSX export audit

[[attestra/reports/xlsx_export.py#export_engagement_xlsx]] records `engagement.exported` with `format=xlsx`.

## Phase 1 stability

Medium export bugs and UX fixes from the Gap Implementation Plan.

### Report re-export succeeds

Exporting the same report to DOCX/PDF twice succeeds; the sealed HTML hash is unchanged.

### CSV target column filled

Findings CSV includes the linked asset identifier (for example shop.example.com) in the target column.

### Shared ISO and SOC 2 sample sizes

[[attestra/services.py#default_sample_size]] and the SOC 2 path both match [[attestra/compliance/sampling.py#sample_size_for]] for representative population sizes.

## Phase 0 integrity

Critical integrity and security fixes from the Gap Implementation Plan (auditor confirm ownership, open-finding met block, risk-acceptance record, share untested grade, metrics auth, risk-acceptance partial evidence).

### Auditor ownership of confirmations

Lead role cannot confirm or overwrite; auditor can confirm. Refused attempts are audited as `control.confirm_refused` (API returns 403).

### Block met with open findings

Confirming `met` with open mapped critical/high/medium findings raises and names those findings unless an explicit override is passed; low/info alone do not block; override rationale is stored.

### Risk acceptance record required

Bare `transition` to `risk_accepted` is refused; [[attestra/services.py#accept_risk]] creates the record and status together (API, UI, and CLI `accept-risk`).

### Share untested grade

A public share for a target with no scan or findings shows "Not yet tested" with no letter grade on the page and badge.

### Metrics require auth

Unauthenticated `GET /metrics` returns 401 unless a bearer token or anon opt-in is configured.

### Risk acceptance is partial evidence

A single risk acceptance does not propose SOC 2 CC3.2 or DORA Art.6 as `met`.

## Report coverage enhancements

Stored-not-rendered DOCX Phase 1 fields, retest report kind, nine-framework load, and template metadata.

### Stored fields rendered in technical report

Technical HTML includes document control, environment, test types/standards, CVSS vector, OWASP/ASVS/WSTG, findings overview, disclaimer, conclusion, and DRAFT mark when those fields are populated.

### Retest report kind

`retest` is a registered kind; a finalized retest appears with result and unresolved-risk section without claiming historical evidence was overwritten.

### Nine frameworks load

`load_library()` exposes the three built-ins plus six packs (ISO 42001, CERT-In, NIST CSF 2, RBI, SEBI, DORA); each can render a compliance report.

### Template config metadata

[[attestra/reports/template_config.py#load_template_config]] lists all five assessment types and nine frameworks and defines the `retest` kind sections.

## Report display labels

Unit and hygiene checks for the central report display-label layer ([[tests/test_report_display_labels.py]], [[reports#Display labels]]).

### Tool and status maps

[[attestra/reports/labels.py#tool_label]] and [[attestra/reports/labels.py#status_label]] map zap → Zap, automated_vapt → Automated VAPT, PASSED → Passed, and related enums.

### Humanize and plural

[[attestra/reports/labels.py#humanize]] turns fingerprint/CSP/TLS keys into readable text; [[attestra/reports/labels.py#plural]] never emits `(s)`.

### Date formats

[[attestra/reports/labels.py#format_date]] / [[attestra/reports/labels.py#format_datetime]] use ISO dates and short zone labels without “IST India Standard Time”.

### Detail and checklist sentences

[[attestra/reports/labels.py#format_detail_sentence]] and [[attestra/reports/labels.py#format_checklist_note]] rewrite page-capture, auth-bypass, and `auto:` checklist notes into readable sentences without arrows or bracketed tool ids.

### Consolidate and param labels

[[attestra/reports/labels.py#consolidate_sentence]], [[attestra/reports/labels.py#param_label]], [[attestra/reports/labels.py#automated_run_header]], and [[attestra/reports/labels.py#test_name_label]] cover Consolidated rows, `[param:]`, automated-run headers, and T19-style test names.

### Title case keeps small words

[[attestra/reports/docx_export.py#title_case]] keeps mid-sentence `all` / `always` lowercase so Word labels do not regress to “for All cookies”.

### Dedup Zap label

[[attestra/reports/labels.py#tool_label]] shows `Zap` for tool id `zap` in report display (dedup display names unchanged on this branch).

### Generated technical hygiene

A generated technical report (excluding evidence/mono blocks) fails the scanner on snake_case enum keys, `(s)`, ALL-CAPS statuses, `->`, verbose IST, mid-sentence All/Always, and bracketed tool tags.

### Recommendation bullets

[[attestra/reports/labels.py#recommendation_to_bullets]] splits numbered remediation into an HTML list and leaves short single sentences alone.

### Evidence stays verbatim

HTTP pair evidence in sealed HTML and [[attestra/reports/pdf.py#prepare_html]] output keeps header values, quotes, `OS X`, and em dashes; timestamps inside `<pre>` are not rewritten.

### No double timezone conversion

[[attestra/reports/labels.py#format_datetime]] emits day-month IST once so stock [[attestra/reports/pdf.py#_human_times]] does not append a second `IST`.

## Phase 3 reports

Template, evidence, branding, and Word/PDF gaps for technical and related report kinds ([[tests/test_phase3_reports.py]]).

### Change column in document control

Document-control tables on technical and retest reports include a Change column (history rows carry a change label; missing values show an em dash).

### Screenshots end-to-end

Attaching a tiny PNG screenshot embeds Fig. captions and data:image in technical HTML; DOCX contains a drawing/image part; PDF export completes without crash (text assert soft when pypdf missing).

### List of figures

Technical reports expose a List of figures section and TOC link built from screenshot captions via [[attestra/reports/render.py#_figures_list]].

### Risk legend in Word

Technical and executive DOCX exports include Risk rating / CVSS range text; executive HTML gets a legend injected by [[attestra/reports/docx_export.py#_ensure_risk_legend]] when absent.

### Impact affected URLs references

When a finding has impact, affected_urls, or references set, the technical finding detail renders those rows/sections.

### HTTP request response in report

`http_pair` evidence is hash-verified, defensively re-masked, pretty-printed under each finding as `pre.http-pair` without leaking stored secrets ([[attestra/reports/render.py#_http_pair_embeds]]).

### Logo on cover

A ReportTemplate logo PNG appears as a data:image on the technical cover along with the cover title.

### Disclaimer branding override

A tenant ReportTemplate disclaimer override replaces the template-config default in the technical disclaimer section.

### DOCX TOC update note

Styled Word TOC page instructs readers to right-click / Update Field or use References › Update Table.

### Finding fields round-trip

Library apply fills empty impact and references; affected_urls round-trip through [[attestra/api.py#_finding_dict]]; description compose fallback still includes Impact.

### CVSS vector validation

[[attestra/scoring.py#validate_cvss_vector]] accepts empty, CVSS 3.x, and CVSS 4.0 vectors and rejects garbage; [[attestra/scoring.py#soft_cvss_vector]] clears bad import values.

### History change key

[[attestra/reports/render.py#_report_history]] rows include a `change` string derived from status (for example Submitted for QA).

### Date check before window

[[attestra/reports/render.py#generate_report]] raises ServiceError when today is before engagement `window_start`; missing window start still allows generate.

### Front back matter

Technical reports include distribution, sign-off placeholders, and an appendix; methodology and conclusion stay in the TOC.

Distribution rows come from [[attestra/reports/render.py#_distribution_list]] (tenant contact plus authorized recipients). The in-report sign-off table has Author/QA/Approved placeholders; live status remains the Attestra sign-off banner. The appendix lists tool imports and scan runs.

## Phase 5 workflow

Finding assignment, ticket two-way sync, outbound webhooks, AI key hygiene, ownership token reuse, and optional GRC push ([[tests/test_phase5_assignment.py]], [[tests/test_phase5_tickets.py]], [[tests/test_phase5_webhooks.py]], [[tests/test_phase5_ai.py]], [[tests/test_phase5_ownership.py]], [[tests/test_phase5_grc.py]]).

### Assign and audit

[[attestra/assignments.py#assign_finding]] inserts a [[attestra/models.py#FindingAssignment]] and writes a `finding.assigned` audit row with the assignee.

### Unassign and audit

[[attestra/assignments.py#unassign_finding]] clears the current assignee (`assignee=""`) and writes `finding.unassigned`; [[attestra/assignments.py#current_assignee]] then returns `None`.

### Assigned-to-me filter

[[attestra/assignments.py#findings_assigned_to]] returns only findings whose current assignee matches the username (unassigned and other assignees excluded).

### Reject cross-tenant or unknown user

Assign rejects unknown usernames and users outside the finding tenant; platform `admin` and same-tenant memberships are allowed.

### AI key never in drafts or errors

With OpenAI provider enabled via env, the API key is sent only in the Authorization header and never appears in draft JSON, logs, `repr()`, or scrubbed exception messages.

### AI defaults to ollama when unset

When `ATTESTRA_AI_NARRATIVES=on` and `ATTESTRA_AI_PROVIDER` is unset, [[attestra/ai_narratives.py#provider_from_env]] builds Ollama; the feature stays off unless narratives are explicitly on.

### Ownership token set clears verification

[[attestra/services.py#set_ownership_token]] changes the token, clears `ownership_verified_at`, and audits `asset.ownership_token_set` with a four-character suffix only.

### Ownership token format rejected

Empty, short, or non-urlsafe tokens raise [[attestra/services.py#ServiceError]].

### Ownership reuse same token no clear

Saving the same token again leaves `ownership_verified_at` unchanged.

### Ownership 30-day full flow

End-to-end: unverified UI → DNS verify → Verified until → early no-op → expire → Expired UI + gate ownership refuse → re-verify restores ownership.

### Ownership proof expires after 30 days

[[attestra/runner/ownership.py#is_verified]] is false once [[attestra/runner/ownership.py#verified_until]] has passed (default [[attestra/runner/ownership.py#DEFAULT_OWNERSHIP_VALIDITY_DAYS]]); [[attestra/runner/ownership.py#is_expired]] is true for a stale proof.

### Ownership expired allows re-verify

[[attestra/services.py#verify_asset_ownership]] runs a new DNS/file check when the prior proof is past the validity window and refreshes `ownership_verified_at` on success.

### Ownership validity Super Admin configurable

[[attestra/services.py#set_ownership_validity_days]] is Super Admin only; a shorter tenant window expires proofs earlier; `/settings/ownership` and the API enforce `ownership.configure`.

### Ownership org host reuse across engagements

Same-tenant hostname inherits org ownership token and verification across engagements until expiry.

Clean no-bypass E2E: `tests/test_e2e_ownership_clean.py`. Expired proofs renew a new token; re-verify propagates via the org host row.

### Organization domain ownership page

Lead/admin Domain ownership UI: add host, download `attestra-verify.txt`, durable token until expiry.

Covered by `tests/test_org_domain_ownership.py` (download filename, no session rotate, inherit, renew).

### Ownership target page routes

Target page shows set-token and Verify now forms; POSTs redirect back to the target with flash messages.

### Jira create via mock HTTP

[[attestra/integrations/tickets.py#client_from_env]] builds a Jira client; [[attestra/integrations/tickets.py#sync_ticket]] posts once and stores `jira:<key>`.

### GitHub create via mock HTTP

GitHub Issues create via injected HTTP mock stores `github:<repo>#<number>` on the finding.

### Webhook closed fixes and requests retest

When a closed webhook successfully transitions a validated finding to `fixed`, [[attestra/integrations/tickets.py#apply_ticket_state]] ensures a pending [[attestra/retest.py#request_retest]] and audits `finding.ticket_retest`.

### Disallowed transition stays audit only

A closed ticket on a `new` finding is audit-only (`finding.ticket_state`, `applied=False`); status and retests stay unchanged.

### Webhook signature still required

`POST /api/integrations/tickets/{backend}/webhook` returns 404 without `ATTESTRA_TICKETS_WEBHOOK_SECRET`, 401 on bad HMAC, and 200 when the signature matches.

### Unknown backend and disabled stay safe

Empty `ATTESTRA_TICKETS_BACKEND` disables sync; unknown backend names raise [[attestra/integrations/tickets.py#TicketError]]; unknown webhook paths return 404.

### ServiceNow and Azure DevOps stubs

`servicenow` and `azure_devops` are registered in [[attestra/integrations/tickets.py#BACKENDS]]; `from_env` raises until required env vars are set, then minimal `create()` works behind HTTPS mocks.

### Existing open retest is not duplicated

If an unfinalized retest already exists, a successful ticket→`fixed` transition does not create another.

### GRC off by default

[[attestra/integrations/grc.py#connector_from_env]] returns None when `ATTESTRA_GRC_BACKEND` is unset.

### GRC push signed metadata

Enabled connector POSTs report id/sha256/kind/signed_at/download hint with HMAC signature; secret never logged or audited in full.

### GRC safe push no-op when off

[[attestra/integrations/grc.py#safe_push_grc_report]] returns None without auditing when the backend is unset.

### GRC rejects unsigned

Push raises when the report is not signed or the backend name is unknown.

### GRC connector names

Vanta, Drata, and Sprinto factories share [[attestra/integrations/grc.py#WebhookGrcConnector]]; `repr` hides the secret.

### Successful signed delivery

[[attestra/webhooks/service.py#deliver]] (delegating to [[attestra/webhooks/mongo_service.py#deliver]], secret encrypted at rest and decrypted only at send time; tests use an ephemeral key) marks status `delivered`, sends `X-Attestra-Signature` / `X-Attestra-Timestamp`, and [[attestra/webhooks/formats.py#verify]] accepts the body.

### Retry backoff then failed

A non-2xx response keeps status `pending`, sets `next_attempt_at` from [[attestra/webhooks/service.py#BACKOFF_SECONDS]], and increments attempts; after [[attestra/webhooks/service.py#MAX_ATTEMPTS]] the delivery is `failed`.

### Inactive endpoint fails cleanly

Private destination URLs are refused at create time; a deactivated endpoint fails delivery with `endpoint inactive` and never calls the sender.

### Verify rejects bad signature and expired timestamp

[[attestra/webhooks/formats.py#verify]] returns false for a wrong MAC, wrong secret, mutated body, non-digit timestamp, or timestamp outside the tolerance window.

## AI settings

Per-tenant AI provider UI/API (`ai.configure`), Fernet-encrypted pasted keys in Mongo, and live resolve for Compose api/worker ([[tests/test_ai_settings.py]], [[tests/test_ai_narratives.py]]).

### Paste key encrypted

Saving a pasted API key stores Fernet `api_key_enc` on the tenant `ai_settings` doc; `settings_dict` exposes only `has_api_key` and never plaintext or ciphertext.

### Empty key preserves

An empty API key field on update leaves the existing ciphertext unchanged; `clear_api_key` removes it.

### Tester denied

Testers cannot update AI settings (`AiSettingsError` / HTTP 403); admin and lead can.

### Live Mongo resolve

With Mongo settings `enabled=true` and no env narratives flag, [[attestra/ai_narratives.py#get_provider]] builds the tenant provider (e.g. Anthropic Messages); disabling in Mongo returns `None`.

### Routes role gate

`GET/PUT /api/ai/settings` and `/settings/ai` allow lead/admin; tester is denied; HTML never echoes the pasted key.

## Phase 5 evidence hardening

Masking corpus, storage immutability, retention purge, append-only audit, backup manifests, and offline feed refresh.

### Masking corpus

Generated corpus of 1,000 PAN/credential strings leaves zero unmasked; non-Luhn digit strings untouched ([[tests/evidence/test_mask_corpus.py]]).

### Storage immutability

[[attestra/storage/local.py#LocalStorage]] refuses overwrite of differing content; identical puts are idempotent.

### Evidence masking wired

[[attestra/services.py#add_evidence]] stores masked bytes and records `masking_applied`.

### Retention purge

[[attestra/ops/retention.py#purge_expired]] deletes only expired items, audits each deletion, and keeps reports under `legal_hold`.

### Append-only audit

SQLite triggers abort UPDATE on `audit_events`.

### Download audit

Evidence download creates an `evidence.download` audit event.

### Audit export

`GET /api/audit/export` returns JSON/CSV with chain proof fields.

### Backup restore

[[attestra/ops/backup.py#backup]] writes `manifest.json`; tampered restore raises [[attestra/ops/backup.py#BackupError]].

### Feed refresh offline

[[attestra/ops/feeds.py#refresh_feeds]] with fixture files (mocked download) populates catalog dates and enrich counts.

## Engagement type label

Display label for stored type key `vapt` is `VA + PT`; reports must not print the legacy acronym.

### Maps key and legacy label

[[attestra/models.py#normalize_engagement_type]] and [[attestra/models.py#engagement_type_label]] map `vapt` and the old string that lowercases to `vapt (va + pt)` to the new label.

### Create accepts legacy label

[[attestra/services.py#create_engagement]] accepts the old label and stores the canonical key `vapt`.

### No legacy acronym in report titles

Rendered technical, executive, compliance, closure, and attestation reports for a `vapt` engagement contain `VA + PT` and never the legacy acronym.

## Feature tests

Test modules for features added on top of the core flow. Each line says what the file checks.

- `tests/test_ai_narratives.py`: AI drafts are off by default, never touch the network unless set up, hide evidence, need tester approval, can be turned off per tenant, and multi-select per-finding / combined writeups keep Description / Impact / Likelihood / Recommendation structure.
- `tests/test_phase5_ai.py`: OpenAI API key never appears in drafts, logs, or errors; default provider is Ollama when unset; feature still off unless narratives are on.
- `tests/test_phase5_ownership.py`: set/reuse ownership token clears verification, audits suffix only, and target-page Verify now routes work.
- `tests/test_phase5_grc.py`: GRC webhook push is off by default, posts signed report metadata only, and never logs the webhook secret.
- `tests/test_ai_draft_runs.py`: AiDraftRun create/claim/cancel, active-run guard, per-finding soft cap (50), and runner executive completion with FakeProvider.
- `tests/test_ai_routes.py`: AI draft pages and API return 404 when off; create returns **202** and tests drain via claim+`run_claimed`; only approved drafts reach a report; multi `finding_ids` supports per_finding and combined; run list/cancel; approve-all finding drafts skips executive and blocks while a run is active; create picker highlights findings already approved for reporting (`In report` / `ai-finding-approved`).
- `tests/test_c7_c11_mapping_soc2.py`: mapping strength and reason show in compliance output, and SOC 2 Type II sampling is repeatable.
- `tests/test_c9_c10_pci_iso.py`: ASV import, PCI calendar, segmentation records, ISO SoA, nonconformity and corrective action, and audit sampling.
- `tests/test_control_libraries.py`: PCI, ISO and SOC 2 crosswalks cover every objective, and OSCAL and SCF control libraries import correctly.
- `tests/test_iso42001_pack.py`: the ISO/IEC 42001 pack loads with all 38 Annex A items, clauses 4 to 10, and the LLM Top 10 map.
- `tests/test_phase8_framework_packs.py`: extra framework packs load from YAML, bad packs are refused, and reports render them.
- `tests/test_phase8_library_certin.py`: CERT-In 2022 pack titles and compliance, findings-library JSON/CSV template import, and idempotent seed.
- `tests/test_findings_library.py`: the findings library (search, add, apply without overwrite) and tenant report templates with a safe sandbox.
- `tests/test_fix_snippets.py`: header/TLS/cookie/CSP library entries carry importance, effort, fix steps and four server snippets; finding page, report and API show them; empty fields still render.
- `tests/test_fingerprint_variant.py`: an empty `variant` keeps the fingerprint exactly the same as before the field existed.
- `tests/test_phase7_importers.py`: Prowler, kube-bench, testssl.sh, Gitleaks, Checkov and naabu parsers; Gitleaks never keeps the secret.
- `tests/test_phase5_tickets.py`: Jira/GitHub mock create, closed webhook → fixed + pending retest, signature gate, ServiceNow/Azure DevOps stubs, unknown/disabled backends.
- `tests/test_phase7_portal_tickets.py`: CycloneDX and Dependency-Track imports, Jira and GitHub ticket sync, signed webhooks, and the client portal and auditor view.
- `tests/test_phase7_tuning.py`: per-tenant risk weights, suppression rules that expire, and false-positive rate by tool.
- `tests/test_postgres_rls.py`: every tenant table has a PostgreSQL row-level security policy; the live cross-tenant check runs only when a test Postgres is set.
- `tests/test_proof_replay.py`: HTTP request and response proof is redacted and hashed, and replay stays in scope and refuses changed proof.
- `tests/test_trust_center.py`: the trust center is off by default, publishes only by hand, accepts only signed reports, and gates items behind an NDA.
- `tests/test_user_management.py`: invites, roles, expiry, one-time tokens, password rules, last admin guard, disabled login and password reset.
- `tests/test_auth_link_mailer.py`: branded invite/reset HTML via [[attestra/users/mailer.py#send_link]] (CTA, expiry, portal navy tokens, empty-to skip).
- `tests/test_webhooks.py`: outbound webhooks block private addresses, are signed, retry with backoff, and follow workflow rules.
- `tests/test_phase5_webhooks.py`: fake-sender delivery marks delivered with verifiable signatures; non-2xx retries then fails; bad/inactive endpoints fail cleanly; verify rejects bad or expired signatures.
- `tests/test_phase2_bugs.py`: known alert emails skip revoked/used invites; iso_soa uses framework display name; PDF times use `ATTESTRA_DISPLAY_TZ`; workflow rule DELETE/POST deactivate sets `active=False`.
- `tests/test_email_alerts.py`: SMTP off skips quietly; grouped Critical/High email; header before/after; SLA once; password never logged; settings role checks; unrestricted lead default tenant; HarmonyPM live header compare on a DB copy.
- `tests/test_ui_audit_fixes.py`: friendly 403, 404 and 422 pages, nav links by role, sign-in `next=` redirect, confirm before destructive actions, and `_back` flash query joining.
- `tests/runner/test_phase7_adapters.py`: command lines for the extra scanner adapters; network tools use the pinned IP and nothing runs.

## Scan, ownership and sign-off tests

Tests for real scan runs, target ownership, and the report sign-off buttons. Nothing here touches the network or starts Docker.

- `tests/runner/test_scanner_docker_runs.py`: Docker command lines, exit codes, report file checks and timeouts for each queued scanner, with a fake process runner.
- `tests/jobs/test_queue_scan_worker.py`: a queued scan goes from run to saved and hashed report to import to Done, or fails with a clear reason.
- `tests/test_ownership_verify.py`: the engagement page shows the ownership token, and Check now works by DNS TXT or the well-known file.
- `tests/test_ownership_private_confirm.py`: a lead or admin can record the owner's confirmation for a private IP only, and the scan gate then allows it.
- `tests/test_ui_report_lifecycle.py`: Submit for QA, QA approve or reject, and Approve and sign buttons, with three different people and no self-approval.
- `tests/test_report_signoff_record.py`: the report view shows the sign-off record, the sealed file stays byte-identical, a changed file is flagged, and `user set-password` works.
- `tests/test_vapt_label_rename.py`: engagement type label is `VA + PT`; legacy label maps to key `vapt`; rendered report titles never contain the legacy acronym.
- `tests/test_findings_csv_ct.py`: findings CSV columns and formula guard, tenant check, mocked CT filters (one request, no scope/scan change), CT button off when apex out of scope, HarmonyPM live CSV row count on a DB copy.

## test_email_alerts.py

Email alerts for new Critical/High findings, header changes, and missed SLA (tests/test_email_alerts.py).

### No SMTP skips quietly

Without SMTP env and without a fake deliver, alerts return false and do not crash.

### Grouped new high findings

Five new Critical/High findings produce exactly one email and one `alert.email.sent` audit row.

### Header change before after

A security header value change between the last two scans sends one email that includes before and after.

### SLA missed once

An overdue open finding emails once; a second scheduler run does not send again.

### Password not in logs

The SMTP password never appears in log output when an alert is sent through the fake deliver path.

### Settings role checks

A lead can read and update alert settings; a reviewer cannot.

### Unrestricted lead default tenant

A platform lead with no home tenant still loads and updates alert settings via the default-tenant picker.

### Header snapshot helpers

Diff helpers report added, removed, and value-changed security headers.

### Live HarmonyPM header compare

On a temp copy of the live DB, the header-change compare runs for HarmonyPM targets and prints what would be emailed (nothing is sent).

## test_ui_audit_fixes.py

Friendly HTML errors, role nav, and flash redirect helpers for the server-rendered UI (tests/test_ui_audit_fixes.py).

### Back preserves existing query

[[attestra/web/ui.py#_back]] appends `msg`/`error` with `&` when the redirect URL already has a query string (for example `/settings/alerts?tenant_id=1`).

## test_ui_static.py

Static asset serving for the web UI: the allow-listed stylesheet, script and fonts, and the light-theme markers merged into the shared assets (tests/test_ui_static.py).

### Stylesheet and fonts are served same origin

Shared CSS/JS and brand font files are served same-origin with the expected content types and typography tokens.

`/static/attestra.css` and `/static/attestra.js` return 200. The stylesheet and allow-list serve Inter, Space Grotesk, Work Sans 600, JetBrains Mono and IBM Plex Sans as `font/woff2`. Tokens `--font-primary`, `--font-display`, `--font-secondary` and `--font-numeric` are present; Manrope is absent from the stylesheet.

### Static route serves only allow-listed files

Path traversal such as `/static/../ui.py` and unknown font names return 404, because [[attestra/web/ui.py#_STATIC_FILES]] is the only source.

### Welcome hero JPG is served for email

`/static/email/welcome-hero.jpg` returns 200 as `image/jpeg` from the allow-list (welcome email hero), and unknown email static names return 404.

### CSRF helper JS is served

`/static/csrf.js` returns 200 as JavaScript and includes the `X-CSRF-Token` helper used by the portal layout.

### Carbon Mono page layers are merged

`attestra.css` and `attestra.js` contain the "Page layer W-A…W-E" and "Page scripts W-A…W-E" sections, and the former `carbon-pages-{a..e}` files return 404.

### Light theme tokens and layers are served

`attestra.css` sets `color-scheme: light`, defines `--field-line`, has no dark colour scheme, contains the L-A, L-B and L-C layer markers and the `.lg-card` login rules, and the temporary `light-pages-*.css` files return 404.

### Attested Navy brand assets are served

`/static/brand/` mark, favicon, apple-touch, and login scene assets return 200 from the allow-list.

[[attestra/web/ui.py#_STATIC_FILES]] serves mark/favicon/apple-touch plus `login-brand-shield.png`, `login-brand-scene.svg` / `.png`, and `login-brand-panel.png`. `/favicon.ico` matches `favicon-32.png`. Unknown brand paths return 404.

### Attested Navy dual-nav shell markers are present

CSS and JS ship Attested Navy tokens, dual-nav shell, gap tokens, and SoundManager keys.

Login HTML references the Shield A mark and glossy `login-brand-shield.png` as `.lg-art`; login CSS uses `--brand-soft` on the brand panel.

`attestra.css` includes `#0E2238`, `#244A73`, `#3CC6D0`, `--ico-gap-tight` / `--ico-gap` / `--ico-gap-loose` (0.5 / 0.75 / 0.875rem), flex dock menu rows, `.app-rail` / `.dock-slot`, vertical `--dock-h:0px`, horizontal `--dock-h:81px`, and `data-layout` rules. `attestra.js` exposes SoundManager plus actor-scoped `attestra.layout.mode` / `attestra.sound.enabled` keys, and `placeRailPop` for rail More/account flyouts.

## e2e/test_uiux_portal.py

Live Playwright UI/UX suite for portal chrome, menus, logo, spacing, and staff page tour (`tests/e2e/test_uiux_portal.py`).

### Portal UI/UX Playwright suite

Optional live Playwright suite for portal chrome, menus, brand tokens, dual-nav, and staff page layout checks.

Uses `ATTESTRA_E2E_BASE_URL` / `ATTESTRA_E2E_USER` / `ATTESTRA_E2E_PASSWORD`. Covers login/register brand, Attested Navy tokens, vertical More/account beside-rail flyouts, menu exclusivity, dual-nav dock, sound toggle, vertical and horizontal staff page tours, engagement shell when listed, command palette, and the mobile rail drawer.

### Login page brand and assets

Login loads cache-busted `attestra.css` / `attestra.js` and shows the Shield A brand mark with username and password fields.

### Register page brand when enabled

When self-service registration is on, `/register` loads Attestra CSS and a registration form without horizontal overflow.

### Attested Navy design tokens

Authenticated shell resolves `--logo-bg` `#0E2238`, `--accent` `#244A73`, and `--logo-tick` `#3CC6D0` on the body.

### Vertical rail More and account menus visible

On the home vertical shell, opening More and the user avatar places fixed flyouts beside the rail (not clipped by `.app-rail` overflow) with Library/Ops links and Sign out.

### Rail menus mutual exclusive and outside click

Opening the account menu closes More; a main-area click closes the open rail menu.

### Layout switcher and dock menus

Switching to bottom dock shows the classic dock height and opens dock More and account menus with visible panels.

### Sound toggle persists data-sound

The chrome sound control flips `data-sound` between on and off.

### Staff page tour logo shell spacing

Staff routes keep vertical rail, visible logo, chrome controls, and no horizontal document overflow with comfortable main padding.

### Horizontal page tour keeps dock chrome

Sample staff routes in horizontal mode keep the bottom dock, layout switcher, and no horizontal overflow.

### Engagement detail shell when listed

When home lists an engagement, its detail page keeps rail logo chrome and optional subnav chip sizing.

### Command palette opens

Ctrl/Cmd+K or the search control opens `#cmdk`; Escape dismisses it.

### Mobile rail drawer

At a phone viewport the `#nav-open` drawer opens the rail; account menu stays visible; the scrim closes the drawer.

## test_cert_expiry.py

Certificate expiry warning bands, daily job and fixture parses (tests/test_cert_expiry.py).

### Band edges

Day thresholds map to the documented 30 / 14 / 7 warning bands.

### Acceptance severities

Each band maps to the expected severity for the cert expiry finding.

### Band change keeps finding id

Moving to a nearer band updates the same finding instead of creating a duplicate.

### Renew closes finding

A renewed certificate closes the open expiry finding.

### Daily job one webhook per band

The daily job emits at most one webhook when a cert enters a new band.

### Fingerprint stable across tools

The expiry finding fingerprint stays stable whether the end date came from webcheck or testssl.

### Parse with frozen clock

Parsing uses a frozen clock so band selection is deterministic in tests.

### Expired fixture still high

An already-expired fixture still produces a High finding.

## test_share_link_badge.py

Read-only share links and SVG grade badges (tests/test_share_link_badge.py).

### Create stores hash only

Creating a share link stores only a hash of the token, never the raw secret.

### Valid view works

A valid unexpired link returns the public grade view.

### Expired revoked fail same

Expired and revoked links fail the same way so attackers cannot tell them apart.

### Forbidden fields absent

The public HTML omits evidence text, user email, tenant markers, internal notes, and API key prefixes seeded into the test data.

### SVG badge valid

The badge endpoint returns valid SVG with the grade and no `<script>`.

### Role checks

Read-only users cannot create links; another tenant cannot revoke.

### Audit events

Share create, view and revoke write the expected audit actions.

### Live HarmonyPM share

Against a temp copy of live data, a HarmonyPM target can be shared and viewed.

## test_http_redirect.py

Phase 15 HTTP to HTTPS redirect checks with mocked HTTP only (tests/test_http_redirect.py).

### 301 same host passes

A permanent 301 to the same host over HTTPS is treated as a pass (no finding).

### 308 same host passes

A permanent 308 to the same host over HTTPS is treated as a pass (no finding).

### 302 temporary low

A temporary 302 to the same host is a Low finding (prefer permanent redirects).

### 307 temporary low

A temporary 307 to the same host is a Low finding (prefer permanent redirects).

### Other host low

A redirect that leaves the expected host is a Low finding.

### Http target medium

An http:// Location (or no HTTPS upgrade) is a Medium finding.

### 200 no redirect medium

HTTP 200 with no redirect to HTTPS is a Medium finding.

### Connection refused passed

When the HTTP probe cannot connect, the check is recorded as passed/skipped without a finding.

### Grade penalty on no redirect

Missing HTTPS redirect applies the documented grade modifier points.

### Adapter one request redirects off

The webcheck adapter makes one HTTP request with redirects off for this check.

### Out of scope not requested

When the http:// URL is out of signed scope, no request is made.

### Adapter connection refused passed

Adapter path records a passed/skipped check when the HTTP probe is refused.

### Live data HarmonyPM offline

Live-data check uses a DB copy only and does not open a network connection.

## Phase 19 small extras

Findings CSV export and CT subdomain suggestions (tests/test_findings_csv_ct.py).

### CSV export columns and formula guard

Export columns match the triage set and a title of `=cmd()` is prefixed with a single quote; `findings.exported` is audited.

### CSV tenant check

A client viewer from another tenant gets 404 on findings CSV export.

### CT filters and one request

A mocked crt.sh answer drops wildcards, duplicates and out-of-apex names; the asset table and scan table stay unchanged; exactly one HTTP request is made; `scope.suggestions.fetched` is audited.

### CT button off when apex out of scope

When only a subdomain is in scope, the suggestions status endpoint reports disabled and a fetch for the apex is refused (R14).

### Live HarmonyPM CSV row count

On a temp copy of the live ui_data database, HarmonyPM engagement findings export to CSV with the expected row count. No real CT lookup.

## Phase 6 auth web

Authenticated website testing: credential store, profiles, crawl, checklists, coverage, and screenshot redaction.

Covered by `tests/test_phase6_credentials.py`, `tests/test_phase6_auth_web_crawl.py`, `tests/test_phase6_checklists_coverage.py`, `tests/test_phase6_auth_profiles_api.py`, `tests/test_phase6_auth_mock_smoke.py`, and `tests/test_phase6_screenshot_redact.py`.

### Credential put/get round-trip

[[attestra/credentials/store.py#put_secret]] returns an opaque `cred:` ref; [[attestra/credentials/store.py#get_secret]] round-trips the value without putting plaintext in the ref.

### Missing key fails closed

Without `ATTESTRA_CREDENTIAL_FERNET_KEY` and without ephemeral allow, [[attestra/credentials/store.py#resolve_fernet_key]] and put raise SecretsError.

### Ephemeral key when allowed

With `ATTESTRA_CREDENTIAL_ALLOW_EPHEMERAL=1`, put/get works using a process-local Fernet key for tests and local dev.

### Delete removes secret

[[attestra/credentials/store.py#delete_secret]] removes ciphertext; subsequent get raises; delete is idempotent.

### Rotate keeps ref

[[attestra/credentials/store.py#rotate_secret]] overwrites ciphertext at the same `secret_ref`.

### Secrets never logged or repr

Store `repr` and debug logs never contain the plaintext secret value.

### Screenshot DOM prep JS

[[attestra/proof/screenshot_redact.py#prepare_page_for_capture]] returns a JS snippet that masks password inputs and sensitive selectors with bullets and `data-attestra-redact`.

### Screenshot PNG ASCII scan

[[attestra/proof/screenshot_redact.py#scan_png_for_plaintext_ascii]] and [[attestra/proof/screenshot_redact.py#assert_no_secret_in_png_metadata]] find forbidden strings in PNG bytes/text chunks; strip removes tEXt leaks.

### Screenshot attach redaction status

[[attestra/proof/screenshot_redact.py#attach_redacted_screenshot]] stores via [[attestra/proof/store.py#attach_screenshot]] and records `redaction_status=redacted|skipped` in the note.

### Screenshot pixel region redaction

With Pillow installed, [[attestra/proof/screenshot_redact.py#redact_png_regions]] blacks out regions and clears text-chunk secrets from the PNG payload.

### Screenshot redact without Pillow

Without Pillow, pixel redact raises [[attestra/proof/screenshot_redact.py#RedactionError]]; attach skips pixel paint, strips text chunks, and notes `redaction_status=skipped`.

### Profile create does not return secret

[[attestra/auth_web/profiles.py#create_profile]] plus POST `/api/auth-web/.../auth-profiles` return [[attestra/auth_web/profiles.py#profile_dict]] metadata and `has_secret` only; plaintext never appears in the JSON body.

### Profile list never contains secret

List endpoints for auth-web profiles never echo stored secrets; rows expose `has_secret` and a truncated `secret_ref` via [[attestra/auth_web/profiles.py#profile_dict]].

### Profile rotate revoke delete

[[attestra/auth_web/profiles.py#rotate_secret]] keeps the same `secret_ref`, [[attestra/auth_web/profiles.py#revoke_profile]] marks status revoked, and [[attestra/auth_web/profiles.py#delete_profile]] removes the profile and ciphertext.

### Profile cross-tenant denied

Staff limited to one tenant get 404 on another engagement's profiles; viewers may read home profiles but cannot write.

### SSO bootstrap validate blocked

[[attestra/auth_web/profiles.py#validate_profile]] sets method `sso_bootstrap` to `blocked_sso` with a redacted MFA/SSO note and no secret echo.

### Method none validates valid

A profile with method `none` and no secret validates to status `valid` for unauthenticated baseline coverage.

### SSRF localhost blocked

[[attestra/auth_web/scope.py#scope_from_seeds]] and [[attestra/auth_web/scope.py#assert_url_in_scope]] reject localhost, loopback, and link-local metadata hosts.

### Out-of-scope redirect blocked

[[attestra/auth_web/scope.py#assert_redirect_in_scope]] rejects cross-origin and same-host path redirects outside the seed prefix.

### Route normalization dedup

[[attestra/auth_web/crawl.py#normalize_url]] lowercases host, sorts/caps query params, and drops fragments so equivalent URLs dedupe.

### Crawler respects max_routes

[[attestra/auth_web/crawl.py#crawl]] stops visiting once [[attestra/auth_web/limits.py#CrawlLimits]] `max_routes` is reached.

### Synthetic data never echoes secrets

[[attestra/auth_web/forms.py#synthetic_value]] and [[attestra/auth_web/forms.py#fill_form_values]] never copy JWT/password/API-key-looking field values into filled payloads.

### Role compare read-only by default

[[attestra/auth_web/roles.py#is_read_only_comparison]] is true unless intrusive is enabled; [[attestra/auth_web/roles.py#compare_roles]] stays non-mutating by default; [[attestra/auth_web/roles.py#plan_object_access_probes]] raises unless ``intrusive=True``.

### Checklist seeds defaults

[[attestra/auth_web/checklists.py#ensure_checklist]] inserts [[attestra/auth_web/checklists.py#DEFAULT_CHECKLIST]] as `not_started` and is idempotent (never marks passed).

### Checklist rejects skipped as passed

[[attestra/auth_web/checklists.py#update_checklist_item]] refuses `status=passed` when notes imply incomplete coverage (including substrings skipped / blocked: / deferred / not covered / limited / blind / not tested / not executed); the row stays unchanged.

### Checklist blocked needs evidence

Moving from `blocked` to `passed` via [[attestra/auth_web/checklists.py#update_checklist_item]] requires `evidence_ids`; without them the update raises ServiceError.

### Checklist accepts real pass

A genuine pass with notes is accepted; an invalid status such as `skipped` is rejected by [[attestra/auth_web/checklists.py#update_checklist_item]].

### Coverage math and incomplete

[[attestra/auth_web/coverage.py#coverage_summary]] computes `routes.coverage_pct` as visited/discovered, keeps skipped≠passed for checklist counts, and sets `incomplete` when work remains.

### Coverage empty engagement

An engagement with no inventories reports zero `coverage_pct` and `incomplete` true with [[attestra/auth_web/coverage.py#EXCLUSIONS_NOTE]].

### Mock login succeeds

The local auth-web mock app (`tests/fixtures/auth_web_mock_app.py`) accepts synthetic viewer credentials and grants `/app` after form login.

### Unauthenticated app gate

Unauthenticated `GET /app` returns 302 to `/login` (or 401) on the local mock.

### Admin role gate

Viewer sessions receive 403 on `/admin`; admin sessions receive 200.

### Public home and settings

`GET /` is public; `/app/settings` requires an authenticated session on the mock app.

## Phase 7 testing depth

CLI scan queue path, ZAP auth contexts, multi-role comparison, gated intrusive IDOR probes, auto screenshots on findings, and checklist rows in technical reports (`tests/test_phase7_checklist_report.py`, `tests/test_phase7_screenshots.py`).

### Multi-role comparison

[[attestra/auth_web/role_scan.py#run_role_comparison]] loads two [[attestra/models.py#AuthCredentialProfile]] roles, captures read-only snapshots (mock fetcher or prebuilt), and calls [[attestra/auth_web/roles.py#compare_roles]] with ``intrusive=False`` (`tests/test_phase7_role_scan.py`).

### Multi-role same responses no findings

Identical status/redirect/controls across roles produce no Finding rows.

### Multi-role status diff creates finding

A status mismatch persists a ``tools=["auth_web_roles"]`` finding (severity low, CWE-862) with reproducible steps; a second run dedupes by fingerprint.

### Multi-role cross-tenant denied

A principal scoped to another tenant receives LookupError from [[attestra/services.py#get_engagement]] and creates no findings.

### Multi-role disabled flag

When [[attestra/config.py#AUTH_WEB_ENABLED]] is off, [[attestra/auth_web/role_scan.py#run_role_comparison]] raises ServiceError.

### Multi-role secrets never in finding

Credential plaintext loaded for the fetcher never appears in finding title, description, recommendation, location, or the returned result dict.

### Auto screenshot from PNG bytes

[[attestra/proof/screenshots.py#capture_finding_screenshot]] stores a `screenshot` evidence row with a sha256 when given PNG bytes.

### Auto screenshot redaction status

Evidence notes include `redaction_status=` and must not echo secret strings from PNG metadata.

### Auto screenshot skip existing

A second capture for a finding that already has a screenshot returns None and does not duplicate evidence.

### Auto screenshot capture_fn registry

[[attestra/proof/screenshots.py#register_screenshot_capture]] supplies bytes from a URL; batch capture strips location params before calling it.

### Auto screenshot secret not in note

Secret substrings from PNG text chunks must not appear in the evidence note or stored file bytes.

### Auto screenshot import stays network-free

Without a registered capture function, [[attestra/proof/capture.py#capture_from_import]] attaches nothing and performs no network IO.

### Auto screenshot via import registry

With a registered capture function, import-time capture attaches a screenshot for findings that have locations.

## Automatic screenshots

Classic finding auto-screenshots after scan/import when `ATTESTRA_AUTO_SCREENSHOT` is on (Playwright capture_fn on the worker).

### Finding gets screenshot via capture_fn

[[attestra/proof/screenshots.py#capture_finding_screenshot]] with an injected capture_fn stores screenshot evidence on the finding.

### Capture failure recorded

When capture_fn raises, a `capture_failure` evidence row is stored and no screenshot PNG is fabricated.

### Non-http marks N/A when enabled

With [[attestra/config.py#AUTO_SCREENSHOT_ENABLED]] on and a registered capture_fn, non-http(s) locations get `capture_status=n/a` via [[attestra/services.py#record_screenshot_not_applicable]].

### Multiple findings separate hashes

Two findings each receive their own screenshot evidence row with a verifiable sha256.

### Technical report includes screenshot

After auto-attach, [[attestra/reports/render.py#generate_report]] technical HTML embeds the screenshot figure.

### Gallery visually verified

[[attestra/evidence/gallery.py#build_gallery]] sets `visually_verified` when a successful screenshot exists.

### Playwright factory registers when enabled

[[attestra/proof/playwright_capture.py#try_register_auto_screenshot]] registers only when the env flag is on and Playwright is available.

### Checklist refs in technical report

When [[attestra/models.py#AuthChecklistItem]] rows exist, [[attestra/reports/render.py#generate_report]] technical HTML includes `#auth-checklist`; only executed statuses (passed / failed / blocked and aliases) appear as table rows — `not_started` is omitted at render time.

### Blocked not labeled passed

Blocked checklist rows (including notes that say skipped) render their real status in the technical report and are not labeled Passed.

### Checklist section absent when off

With [[attestra/config.py#AUTH_WEB_ENABLED]] off and no checklist rows, the authenticated security testing checklist section is omitted from technical HTML.

### No secrets in checklist report

Technical HTML with a checklist must not contain auth profile `secret_ref` values or credential plaintext from profile metadata.

### Auth web on seeds checklist for report

When [[attestra/config.py#AUTH_WEB_ENABLED]] is on and the engagement has no checklist rows, report generation seeds defaults via [[attestra/auth_web/checklists.py#ensure_checklist]] and still renders `#auth-checklist` (seeded rows are `not_started`, so the empty-executed note appears until items are run).

### CLI scan queues through request_scan

`attestra scan` calls [[attestra/services.py#request_scan]] (same path as the UI); a path tool on a repo asset queues and writes `scan.request`.

### CLI scan refused without authorization

Expired authorization yields `status=refused` with a refuse reason and `scan.refused` audit; GateError is absorbed, not a CLI crash.

### CLI scan actor attribution

`--user` resolves via [[attestra/cli.py#_resolve_actor]] so `requested_by` and the `scan.request` audit actor match the username.

### ZAP auth contexts

[[attestra/auth_web/zap_auth.py]] builds mounted ZAP auth config from credential profiles without putting secrets on argv or in ScanRun rows (`tests/test_phase7_zap_auth.py`).

#### Form header cookie omit secret

Form, header, and cookie builders keep secrets out of ``repr``/``str`` of public metadata; secrets exist only in restrictive files under ``out_dir``.

#### SSO bootstrap blocked

Method ``sso_bootstrap`` yields blocked status with an MFA/SSO reason and no secret-bearing file bodies.

#### Baseline argv unchanged without auth

With [[attestra/config.py#AUTH_WEB_ENABLED]] off, [[attestra/runner/scanners/zap.py#ZapAdapter#build_argv]] baseline argv stays unauthenticated (no ``-n`` / ``-U``).

#### get_secret used missing ref raises

[[attestra/auth_web/zap_auth.py#load_profile_secret]] uses [[attestra/credentials/store.py#get_secret]] and raises a clean [[attestra/auth_web/zap_auth.py#ZapAuthError]] when the ref is missing.

### Baseline profile refused

[[attestra/auth_web/tamper.py#assert_intrusive_allowed]] raises when the scan profile is `baseline` (not active/intrusive).

### Intrusive without flag refused

Intrusive probes are refused when the asset's `intrusive_allowed` flag is false.

### Without ownership refused

Intrusive probes are refused when target ownership has not been verified.

### Plan only never fetches

With `execute=False`, [[attestra/auth_web/tamper.py#plan_and_maybe_execute_probes]] returns a plan and never calls `fetch_fn`.

### Execute bounded after gate

After the intrusive gate passes, execute runs at most [[attestra/auth_web/tamper.py#MAX_EXECUTE_OBJECT_IDS]] GETs.

### Sensitive marker redacts and stops

A response containing a sensitive marker is redacted, recorded, and stops further probe execution.

## Phase 8 packs portal dashboards

ASVS pack and Top 10 report view, client remediation portal, severity/SLA/trend dashboards, library seed and CERT-In verification, public report verify with QR, Safe-to-Host letter and SEBI testing timeline.

### Public verify valid signature

Signed report with a correct HMAC `sig` returns 200 and shows the SHA-256, signer, and kind on the public page.

### Public verify bad signature

A wrong `sig` query value returns 404 without leaking report metadata.

### Public verify unsigned not public

Draft/unsigned reports return 404 even when the HMAC is computed from their sha256.

### Public verify no grade when untested

When the engagement has no completed scan, the verify page omits letter grades and scores (P0-4).

### Public verify QR present

Valid verify HTML includes an inline SVG QR and the absolute `/verify/reports/{rid}?sig=` URL.

### Client remediation portal

Portal P6-2: client_viewer comment, fix evidence, retest, branding; auditor read-only (`tests/test_phase8_portal_remediation.py`, [[interfaces#Client remediation portal]]).

#### Client can comment

A client_viewer posts a comment on a visible finding via the portal route; the body is stored and linked to their user.

#### Client can upload evidence

A client_viewer uploads a small file as kind `client_fix` (never screenshot); actor is the principal.

#### Client can request retest

On a validated finding, client_viewer requests a retest with a note; an open Retest row is created.

#### Cannot retest new finding

Untriaged (`new`) findings are hidden (404) and retest POST is refused for client_viewer.

#### Cross-tenant 404

A client_viewer from another tenant gets 404 on engagement and finding portal routes (including comment POST).

#### Auditor cannot write

Auditor can open the portal finding page but cannot POST comment, evidence, or retest (403); write forms are omitted.

#### Tenant branding

A tenant ReportTemplate logo and cover title appear on portal home, engagement, and finding pages.

### Safe-to-Host attestation letter

Attestation HTML includes a Safe-to-Host block with client, authorization, environments, open critical/high count, and a non-certification hosting decision statement using security-testing wording only.

### SEBI security testing timeline

Timeline milestones expose planning through retest statuses; the SEBI pack still loads; the staff UI page renders without secrets.

### Metrics dashboard

Phase 8 P6-3 staff metrics page: open-by-severity, SLA ageing, trend, site grades (`tests/test_phase8_dashboard.py`, [[attestra/dashboards.py#summary_for_principal]]).

#### Empty tenant zeros

A tenant with no engagements returns zero severity and SLA counts, empty site grade lists, and zeroed trend weeks.

#### Overdue counted

Open findings past `sla_due` land in `sla_ageing.overdue`; due-within-7d and on-track/no-SLA fill `due_soon` and `ok`.

#### Severity totals

Open findings are tallied by severity; closed statuses do not add to `open_by_severity` or `trend.current_open`.

#### Role redirect

`client_viewer` and `auditor` hitting `/dashboard` are redirected to `/portal`.

### ASVS pack loads

`asvs_4_0` appears in [[attestra/compliance/engine.py#load_library]] with V1–V14 chapter titles from `attestra/compliance/data/packs/asvs_4_0.yaml`.

### ASVS compliance rollup

[[attestra/services.py#compliance]] for `asvs_4_0` returns titled control results with unique chapter refs.

### OWASP Top 10 report view

Kind `owasp_top10` renders HTML with Top 10 2021 category headings and no user-facing "VAPT" string.

### LLM Top 10 optional block

When the engagement includes `iso_42001_2023`, the Top 10 report also shows OWASP LLM Top 10 2025 headings.

### Client remediation portal

Client viewers can comment, upload fix evidence, and request retests; auditors stay read-only.

#### Client can comment

A `client_viewer` may post a finding comment on a triaged finding in their tenant.

#### Client can upload evidence

Portal fix-evidence upload stores a capped `client_fix` evidence item on the finding.

#### Client can request retest

Client viewers may request a retest for an eligible triaged finding.

#### Cannot retest new finding

Untriaged `new` findings are rejected for client retest requests.

#### Cross-tenant 404

Portal actions on another tenant's engagement return 404.

#### Auditor cannot write

Auditor role cannot post comments, upload evidence, or request retests.

#### Tenant branding

Portal pages show the tenant's configured branding when present.

### Public verify valid signature

A signed report with a correct HMAC sig returns a public verify page that confirms the seal.

### Public verify bad signature

A wrong or truncated sig does not show a successful public verification.

### Public verify unsigned not public

Draft or unsigned reports are not exposed on the public verify route.

### Public verify no grade when untested

When no graded scan exists, the public page omits a site grade claim.

### Public verify QR present

The public verify page embeds a QR SVG pointing at the verify URL.

### Library seed import and CERT-In

CERT-In pack titles, `cert_in_2022` compliance, library template import, and idempotent seed.

`tests/test_phase8_library_certin.py` covers Dir.(i)/(ii)/(iv)/(v) and Annex I titles, JSON/CSV convert, oversized reject, [[attestra/library/service.py#seed_defaults]], and `POST /api/library/import` with `library.import` audit.

## Subscription service flag

Master Phase 1: `SUBSCRIPTION_SERVICE` ON/OFF parsing, defaults, and startup validation in [[attestra/config.py]].

### Missing defaults to ON

Unset or blank `SUBSCRIPTION_SERVICE` resolves to `ON` and enables enforcement via [[attestra/config.py#subscription_enforcement_enabled]].

### ON enforces

Explicit `ON` (any case) keeps [[attestra/config.py#subscription_enforcement_enabled]] true for later credit admission.

### OFF bypasses subscription only

`OFF` makes [[attestra/config.py#subscription_enforcement_enabled]] false so credit checks can be skipped without disabling other security controls.

### Invalid fails validation

Values other than ON/OFF raise [[attestra/config.py#ConfigurationError]] instead of choosing a silent mode.

### Validate runtime config

[[attestra/config.py#validate_runtime_config]] refreshes the module-level flag from the environment and raises on invalid values for API/CLI/worker startup.

### Entrypoints share validate

API lifespan, CLI `init`/`serve`/`worker`, and related entrypoints all call [[attestra/config.py#validate_runtime_config]] so ON/OFF parsing stays consistent across paths.

## Signed authorization flag

`BYPASS_SIGNED_AUTHORIZATION_VERIFICATION` + `APP_ENV` parsing, defaults, startup validation, and gate skip when local bypass is active (`tests/test_signed_authorization_flag.py`).

### Both unset mandatory

Unset bypasses default to false so [[attestra/config.py#signed_authorization_required]] and ownership stay mandatory.

### Both false mandatory

Explicit false bypasses with allowlisted `APP_ENV` keep both checks required.

### Signed bypass local

`BYPASS_SIGNED_AUTHORIZATION_VERIFICATION=true` with `APP_ENV=local` makes [[attestra/config.py#signed_authorization_required]] false while ownership stays required.

### Both bypass local

Both bypasses true in an allowlisted `APP_ENV` skip signed-auth and ownership gates together.

### Production allows bypass

`APP_ENV=production` with signed bypass true activates [[attestra/config.py#signed_authorization_bypass_active]] and [[attestra/config.py#validate_runtime_config]] accepts it when durable secrets are set.

### Staging allows bypass

`APP_ENV=staging` with signed bypass true activates [[attestra/config.py#signed_authorization_bypass_active]] and [[attestra/config.py#validate_runtime_config]] accepts it when durable secrets are set.

### Unknown env fail closed

Unknown `APP_ENV` raises [[attestra/config.py#ConfigurationError]] even when bypasses are false.

### Missing APP_ENV with bypass

Missing `APP_ENV` with signed bypass true fails closed at [[attestra/config.py#validate_runtime_config]].

### Malformed boolean

Malformed `BYPASS_SIGNED_AUTHORIZATION_VERIFICATION` values raise [[attestra/config.py#ConfigurationError]].

### Validate runtime config

[[attestra/config.py#validate_runtime_config]] refreshes `APP_ENV` and both `BYPASS_*` flags and rejects disallowed combinations.

### Legacy flag removed

Legacy `SIGNED_AUTHORIZATION` helpers and module globals raise [[attestra/config.py#ConfigurationError]] pointing at the bypass flags.

### Import without auth when bypassed

[[attestra/services.py#import_results]] succeeds without a valid authorization when local signed bypass is active.

### Scope empty auth when bypassed

[[attestra/runner/authorization.py#scope_for_engagement]] builds an asset allow-list without raising when no authorization exists and signed bypass is active.

### Gate passes authorization_required

[[attestra/runner/gate.py#policy_input]] sets `authorization_required` from [[attestra/config.py#signed_authorization_required]] so local bypass is honored at admission.

## Ownership verification flag

`BYPASS_TARGET_OWNERSHIP_VERIFICATION` + `APP_ENV` parsing, defaults, startup validation, and gate skip when local bypass is active (`tests/test_ownership_verification_flag.py`).

### Both unset mandatory

Unset bypasses default to false so [[attestra/config.py#ownership_verification_required]] and signed-auth stay mandatory.

### Both false mandatory

Explicit false bypasses with allowlisted `APP_ENV` keep both checks required.

### Ownership bypass local

`BYPASS_TARGET_OWNERSHIP_VERIFICATION=true` with `APP_ENV=local` makes [[attestra/config.py#ownership_verification_required]] false while signed-auth stays required.

### Both bypass local

Both bypasses true in an allowlisted `APP_ENV` skip ownership and signed-auth gates together.

### Production allows bypass

`APP_ENV=production` with ownership bypass true activates [[attestra/config.py#ownership_bypass_active]] and [[attestra/config.py#validate_runtime_config]] accepts it when durable secrets are set.

### Staging allows bypass

`APP_ENV=staging` with ownership bypass true activates [[attestra/config.py#ownership_bypass_active]] and [[attestra/config.py#validate_runtime_config]] accepts it when durable secrets are set.

### Unknown env fail closed

Unknown `APP_ENV` raises [[attestra/config.py#ConfigurationError]] even when bypasses are false.

### Missing APP_ENV with bypass

Missing `APP_ENV` with ownership bypass true fails closed at [[attestra/config.py#validate_runtime_config]].

### Malformed boolean

Malformed `BYPASS_TARGET_OWNERSHIP_VERIFICATION` values raise [[attestra/config.py#ConfigurationError]].

### Validate runtime config

[[attestra/config.py#validate_runtime_config]] refreshes `APP_ENV` and both `BYPASS_*` flags and rejects disallowed combinations.

### Legacy flag removed

Legacy `OWNERSHIP_VERIFICATION` helpers and module globals raise [[attestra/config.py#ConfigurationError]] pointing at the bypass flags.

### Bypass allows unverified web_app

With `ownership_required=false` from local bypass, [[attestra/runner/policy.py#evaluate_python]] allows an unverified `web_app` that would otherwise be refused.

### Gate passes ownership_required

[[attestra/runner/gate.py#policy_input]] sets `ownership_required` from [[attestra/config.py#ownership_verification_required]] so local bypass is honored at admission.

### Bypass never sets verified_at

Local ownership bypass never invents or sets `ownership_verified_at`; UI may show bypassed status without claiming Verified.

## Organization test-run credits

Master Phase 2: shared tenant credit balance, single admission charge, renewal request, and admin allocation (`tests/test_subscription_credits.py`).

### Initial allocation

New tenants receive [[attestra/config.py#INITIAL_TEST_RUN_CREDITS]] via [[attestra/credits/service.py#ensure_account]] with an audited initial ledger row.

### Engagement create free

[[attestra/services.py#create_engagement]] does not reduce the organization credit balance.

### Consume one on admit

[[attestra/credits/service.py#consume_for_scan_admit]] debits one credit when enforcement is on.

### Idempotent consume

Repeating the same idempotency key returns the prior ledger row without a second debit.

### Cannot overspend

A second admit with balance zero raises [[attestra/services.py#ServiceError]].

### OFF skips consume

With `SUBSCRIPTION_SERVICE=OFF`, admit does not debit and [[attestra/credits/service.py#balance_view]] stays informational with `can_run_tests` true.

### Admin allocate

Renewal approval and [[attestra/credits/service.py#allocate_credits]] increase balance; allocate idempotency prevents double grants.

### API exhausted

`POST /api/engagements/{eid}/scans` returns 402 when enforcement is on and the organization balance is zero.

### Pre-start refund

[[attestra/credits/service.py#refund_for_scan]] restores one credit for a pre-execution failure when the refund policy allows it, and repeats are idempotent.

### Post-start refund off by default

After a scan has started, refund is refused unless the configured post-start refund policy is enabled.

### Tenant balances isolated

Debiting one tenant leaves another tenant’s credit balance unchanged.

### Non-admin allocate denied

`POST /api/credits/allocate` returns 403 for non-admin roles (`credits.allocate` is admin-only).

### Admin allocate audited

Admin allocate via the API succeeds and writes an audited `credits.allocate` event.

### Cross-tenant credits read denied

Reading another organization’s credit balance returns 403.

## Certification Authority

Super Admin platform issuer branding for reports (`tests/test_certification_authority.py`).

### Admin can save and retrieve settings

[[attestra/certification/service.py#update_settings]] persists legal name, signer, logo, address and contact for role `admin`.

### Non-admin cannot mutate

Lead (and other non-admin) principals raise [[attestra/certification/service.py#CertificationError]] on update.

### Invalid logo rejected

Non-image bytes are rejected with a logo validation error (PNG/JPEG/GIF, ≤500 KB).

### Partial update preserves fields

Unset fields on a later update keep previously saved values.

### API enforces Super Admin

`GET`/`PUT /api/certification-authority` returns 403 for lead and succeeds for admin.

### UI page Super Admin only

`/settings/certification-authority` renders for admin and redirects others.

### Reports use CA branding

Technical and attestation reports include configured legal name, address, contact, logo and signer when set.

### Reports work without CA config

Report generation still succeeds and keeps the default ATTESTRA brand when no CA row is configured.

### CA save refreshes draft reports

CA save regenerates draft/non-generated technical reports for every tenant with current issuer branding.

[[attestra/certification/service.py#update_settings]] triggers [[attestra/reports/auto_draft.py#refresh_drafts_for_ca]]. Submitted and signed reports stay untouched (`tests/test_certification_authority.py`, `tests/test_auto_draft_report.py`).

## Super Admin authorization documents

Master Phase 3: only role `admin` may download signed authorization files (`tests/test_authorization_document_access.py`).

### Admin can download

[[attestra/services.py#open_authorization_document]] and `GET /api/authorizations/{aid}/document` succeed for Super Admin.

### Lead cannot download

Organizational lead receives 403 on the document download API.

### Tester cannot download

Tester role receives 403 on the document download API.

### No path in list API

`GET /api/engagements/{eid}/authorizations` returns metadata without `document_path`.

### Cross tenant denied

A lead from another tenant cannot open another organization's authorization document.

### Unknown id 404

Missing authorization ids return 404 without storage paths in the body.

### OFF still enforces

`SUBSCRIPTION_SERVICE=OFF` does not allow lead/tester document download.

## New engagement types

Master Phase 4: new creates are limited to VA / PT / VA+PT (`tests/test_engagement_types.py`).

### Only three create keys

[[attestra/models.py#NEW_ENGAGEMENT_TYPES]] is `va`, `pt`, `vapt`; [[attestra/models.py#new_engagement_type_labels]] omits retest/continuous and labels `vapt` as `VA + PT`.

### API rejects retest create

`POST /api/engagements` with `type=retest` returns 409.

### API rejects continuous create

`POST /api/engagements` with `type=continuous` returns 409.

### API accepts VA PT VAPT

Each of `va`, `pt`, and `vapt` creates successfully through the API.

### Catalog lists new types

`GET /api/catalog` exposes `new_engagement_types` / `new_engagement_type_keys` without retest or continuous.

### UI form omits retest continuous

`GET /engagements/new` offers only the three new-type options with `VA + PT` for `vapt`.

### Historical retest still readable

An existing `retest` engagement row remains loadable via [[attestra/services.py#get_engagement]].

### VA defaults exclude manual_pt

[[attestra/models.py#default_tests_for]] and [[attestra/services.py#add_asset]] for `va` omit `manual_pt` and reject it when supplied.

### PT defaults are manual_pt

PT engagements default planned tests to `manual_pt` and reject scanner-only types such as `web_dast`.

### VAPT defaults combine

`vapt` engagements keep combined VA and PT defaults from [[attestra/models.py#DEFAULT_TESTS]].

### Edit opens and saves

`POST /engagements/{eid}/edit` renames and updates frameworks; the engagement page opens `#edit` via [[attestra/web/static/attestra.js]] because CSP blocks inline script.

## AASI Phase 1 asset types

Unit coverage for AI catalogues in [[attestra/models.py]] (`tests/test_aasi_asset_types.py`). See [[aasi#Phase 1 asset types]].

### AI catalogues registered

Asserts `ai_app` in [[attestra/models.py#ASSET_KINDS]], `ai_llm` / `ai_agent` in [[attestra/models.py#TEST_TYPES]] with standards and import lists, and matching [[attestra/models.py#DISPLAY_LABELS]] keys.

### ai_app defaults

[[attestra/models.py#DEFAULT_TESTS]] and [[attestra/models.py#default_tests_for]] for `ai_app` under VA / VA+PT return only `ai_llm` and `ai_agent`.

### VA includes AI tests

[[attestra/models.py#VA_TEST_TYPES]] and [[attestra/models.py#allowed_test_types_for]] for `va` include `ai_llm` and `ai_agent`.

### PT excludes AI tests

[[attestra/models.py#PT_TEST_TYPES]] and [[attestra/models.py#allowed_test_types_for]] for `pt` omit `ai_llm` / `ai_agent` and keep only `manual_pt`.

## AASI Phase 2 coverage origin

Ledger ``origin`` / AI categories and AI-tool ``NOT_TESTED`` mapping (`tests/automated_vapt/test_aasi_coverage_origin.py`). See [[aasi#Phase 2 coverage and AI-tool validity]].

### Origin defaults to catalogue

[[attestra/automated_vapt/coverage/ledger.py#CoverageLedgerEntry]] defaults ``origin`` to ``catalogue`` when omitted.

### Origin aasi accepted

Constructing or building entries with ``origin=aasi`` keeps ``aasi`` after normalization.

### Invalid origin normalized

[[attestra/automated_vapt/coverage/ledger.py#normalize_origin]] maps empty or unknown values to ``catalogue``.

### AI tool failures are NOT_TESTED

[[attestra/automated_vapt/core/run_validity.py#ai_tool_outcome_to_status]] returns ``NOT_TESTED`` for error / empty / refused / rate-limited / failed signals and never ``PASSED``.

## AASI Phase 3 provider

Mock-only coverage for [[attestra/aasi/provider.py#AasiProvider]] / [[attestra/aasi/provider.py#build_provider]] (`tests/aasi/test_provider.py`). See [[aasi#Phase 3 provider and context]].

### Tenant off disables provider

With the tenant on `ATTESTRA_AI_TENANTS_OFF`, [[attestra/aasi/provider.py#build_provider]] raises [[attestra/aasi/provider.py#AasiProviderDisabled]] and does not call the inner provider.

### Narratives off disables provider

When `ATTESTRA_AI_NARRATIVES` is off, [[attestra/aasi/provider.py#build_provider]] raises [[attestra/aasi/provider.py#AasiProviderDisabled]] without network use.

### AASI flag off disables provider

With [[attestra/config.py#AASI_ENABLED]] false, [[attestra/aasi/provider.py#build_provider]] raises [[attestra/aasi/provider.py#AasiProviderDisabled]].

### Redaction strips URLs and hosts

[[attestra/aasi/provider.py#AasiProvider#complete_json]] redacts URLs and hostnames from outbound prompts before the fake provider sees them.

### Schema validation and retries

Invalid JSON or missing required keys are retried up to [[attestra/config.py#AASI_RETRY_LIMIT]] before success.

### Schema failure exhausts retries

Persistent missing required keys raise [[attestra/aasi/provider.py#AasiProviderError]] after retries are exhausted.

### Fence JSON accepted

Markdown-fenced JSON responses are parsed into the validated object.

## AASI Phase 3 context

Bounded trust-labelled [[attestra/aasi/context.py#ContextPacket]] assembly (`tests/aasi/test_context.py`). See [[aasi#Phase 3 provider and context]].

### Packet serializes and prefers ai_app

[[attestra/aasi/context.py#build_context_packet]] orders `ai_app` assets first, redacts objective/identifiers, and serializes via [[attestra/aasi/context.py#ContextPacket#to_dict]].

### Omits evidence credentials and code

Packet metadata never includes ownership tokens, crawl seeds, API base URLs, finding descriptions, or secret material.

### Registry and AI adapters listed

When enabled, available test ids include catalogue cases plus `garak` / `promptfoo` / `safelabs` from [[attestra/runner/scanners/registry.py#list_adapters]].

## AASI Phase 3 routes

RBAC, feature-flag 404s, idempotency, and approval audit for `/api/aasi` (`tests/aasi/test_routes.py`). See [[aasi#Phase 3 FastAPI routes]].

### Status reports enabled flag

`GET /api/aasi/status` returns `{enabled: true|false}` from the AASI feature flag without 404 when off.

### Mutating routes 404 when off

With AASI disabled, start/get/decisions/approve/cancel return 404 and do not call the orchestrator.

### Idempotent start

Duplicate `Idempotency-Key` header or body key yields a single run id from the mocked orchestrator.

### Viewers read writers mutate

`client_viewer` / `reviewer` / `auditor` may read; only tester/lead/admin may start, approve, or cancel, with audit on approve/cancel.

## AASI Phase 3 store

Unit coverage for [[attestra/aasi/store.py#AasiStore]] with an in-memory fake Mongo (`tests/aasi/test_store.py`). See [[aasi#Phase 3 Mongo persistence]].

### Create and get are tenant-scoped

``create_run`` persists ``schema_version`` and ``get_run`` returns the run only for the matching ``tenant_id``.

### Idempotency returns existing run

Reusing the same ``(tenant_id, idempotency_key)`` returns the original run; the same key under another tenant creates a distinct run.

### Decisions are append-only

``append_decision`` inserts new rows only; prior decision payloads and ``audit_hash`` values stay unchanged when listing after further appends.

### CoT keys are stripped

[[attestra/aasi/store.py#sanitize_payload]] drops chain-of-thought style keys so decision payloads store structured summaries only.

## AASI Phase 6 attack-path graph

Unit coverage for [[attestra/aasi/graph.py#AasiGraphStore]] with an in-memory fake Mongo (`tests/aasi/test_graph.py`). See [[aasi#Phase 6 attack-path graph]].

### Migration 0006 registered

Migration `0006_aasi_graph` is registered after `0005_aasi_collections`; graph collection constants are in `DOMAIN_COLLECTIONS`.

### Nodes and edges are tenant-scoped

Node/edge reads return data only for the matching `tenant_id`; edges persist provenance, citations, source, and timestamps.

### Inferred labelled; demonstrated needs proof

Inferred edges store `provenance=inferred`; demonstrated edges without `proof_refs` raise [[attestra/aasi/graph.py#GraphValidationError]].

### Risk ignores inferred edge count

[[attestra/aasi/graph.py#aggregate_path_risk]] and [[attestra/aasi/graph.py#risk_delta_for_edge]] keep inferred contribution at zero so path risk is not raised from inferred cardinality alone.

## AASI Phase 6 GitHub PR proposals

Draft remediation PR workflow tests with HTTP mocks (`tests/integrations/test_github_pr.py`). See [[aasi#Phase 6 GitHub remediation PR proposals]].

### Propose requires approval before draft PR

[[attestra/integrations/github_pr.py#GitHubPRProposalClient#propose]] stays local until [[attestra/integrations/github_pr.py#GitHubPRProposalClient#approve]]; only then may [[attestra/integrations/github_pr.py#GitHubPRProposalClient#create_draft_pr]] POST a `draft: true` pull request.

### Tenant authorization enforced

Unauthorized tenants are rejected by the injectable authorizer before propose/approve/create.

### Never merge; closure needs retest_passed

No merge endpoints are called; [[attestra/integrations/github_pr.py#GitHubPRProposalClient#close_on_retest_passed]] requires `finding_status="retest_passed"` and records audit history.

### Separate from Issues client

[[attestra/integrations/github_pr.py#GitHubPRProposalClient]] is distinct from [[attestra/integrations/github.py#GitHubIssuesClient]].

### Refuse non-draft remote response

If GitHub returns `draft: false`, create is refused and the proposal is not tracked as open.

## AASI Phase 3 context

Bounded, redacted, trust-labelled context packets for AASI roles (`tests/aasi/test_context.py`).

### Packet serializes and prefers ai_app

[[attestra/aasi/context.py#build_context_packet]] JSON-serializes and prefers `ai_app` assets when mixed kinds are present.

### Omits evidence credentials and code

Context packets omit evidence bodies, credentials, and source code; untrusted fields stay wrapped.

### Registry and AI adapters listed

Authorized catalogue / AI adapter identifiers appear in the packet for role planning.

## AASI Phase 3 provider

AASI provider wrapper over narratives providers with tenant/flag gates and schema retries (`tests/aasi/test_provider.py`).

### Tenant off disables provider

`ATTESTRA_AI_TENANTS_OFF` matching the tenant raises disabled and makes no provider calls.

### Narratives off disables provider

With `ATTESTRA_AI_NARRATIVES` off, [[attestra/aasi/provider.py#build_provider]] stays disabled.

### AASI flag off disables provider

When [[attestra/config.py#AASI_ENABLED]] is false, provider construction is refused.

### Redaction strips URLs and hosts

Prompts passed through the wrapper redact URLs, hostnames, and similar identifiers.

### Schema validation and retries

Malformed JSON responses are retried until a schema-valid payload is obtained.

### Schema failure exhausts retries

Persistent schema failures raise after the retry budget is spent.

### Fence JSON accepted

Markdown-fenced JSON completions are accepted when the inner object validates.

## AASI Phase 3 orchestrator

Recommend-only orchestrator: budgets, approval gate, scope checks (`tests/aasi/test_orchestrator.py`).

### Disabled when flag off

With AASI disabled, runs report `DISABLED` / raise [[attestra/aasi/orchestrator.py#AasiDisabledError]] when required.

### Stub run awaiting approval

A stub provider path ends in awaiting-approval without executing scanners.

### Approval gate ignores model claim

Model output claiming approval does not bypass the human approval gate.

### Unregistered test rejected

Recommendations with unregistered test IDs are rejected.

### Unauthorized asset rejected

Recommendations targeting assets outside authorization are rejected.

### Budget stops role sequence

Exhausting an injected budget gate ([[attestra/aasi/orchestrator.py#SimpleBudget]] in unit tests) stops further role calls cleanly.

### Cancellation stops cleanly

Cancel signals end the loop without orphaned provider work.

### Registered id helpers

Helpers enumerate and validate registered test IDs for the engagement.

### Validate strips model approval

Validation strips forged approval fields from model payloads before persistence.

## AASI Phase 3 roles

Logical role stubs (strategist, hypothesis, AI-security, evidence, quality) with optional provider (`tests/aasi/test_roles.py`).

### Strategist stub outline

Strategist without a live provider returns objectives covering authorized AI assets and gaps.

### Hypothesis empty without observations

Hypothesis role emits no hypotheses when observations are empty.

### Hypothesis from observations

Observations produce structured hypotheses with citations.

### AI security catalogue-gap stubs

Catalogue / adapter gaps yield AI-security recommendations for registered IDs.

### AI security empty without gaps

No AI-security recommendations when coverage gaps are empty.

### Evidence missing notes

Evidence reviewer notes missing evidence IDs without inventing findings.

### Quality completeness

Quality reviewer emits a completeness statement for the run context.

### Provider complete_json path

When a provider is injected, roles use `complete_json` instead of pure stubs.

## AASI Phase 4 evidence gate

Forged or out-of-scope conclusion citations are rejected with an auditable reason (`tests/aasi/test_evidence_gate.py`). See [[aasi#Phase 4 evidence intelligence]].

### Valid citations pass

Same-tenant, same-engagement, accessible evidence/proof/finding IDs pass the gate.

### Missing citation rejected

Unknown citation IDs raise `EvidenceGateError` with reason `not_found`.

### Tenant mismatch rejected

Citations belonging to another tenant are rejected.

### Engagement mismatch rejected

Citations from another engagement are rejected.

### Deleted or expired rejected

Deleted or expired citation records are rejected.

### Not accessible rejected

Records marked inaccessible are rejected.

### Orchestrator persist_conclusion gates

`persist_conclusion` records accepted conclusions and `conclusion_rejected` decisions for gate failures.

## AASI Phase 4 task tree

Parent/child task helpers on AASI run state (`tests/aasi/test_task_tree.py`). See [[aasi#Phase 4 evidence intelligence]].

### Ensure and add tasks

`ensure_task_tree` / `add_task` maintain `run["tasks"]` with unique ids.

### Dependencies and retries

Dependency satisfaction and retry_count / result_refs updates work offline.

### Completion summary propagation

When all children are terminal, parent status and summary roll up.

### Failed child rolls up

A failed child marks the parent failed after propagation.

### Orchestrator attaches tasks

Orchestrator runs persist a root task and per-role child tasks on run state.

## AASI Phase 4 prioritize

Recommendation ranking for planner handoff (`tests/aasi/test_prioritize.py`). See [[aasi#Phase 4 evidence intelligence]].

### Coverage gap ranks highest

Candidates matching coverage-gap tokens sort before adjacency and default.

### Confirmed adjacency over default

Recommendations on assets with confirmed findings outrank unrelated defaults.

### Stable for equal scores

Equal scores preserve input order.

### Mapping and contract field aliases

Both roles (`test_id`) and contracts (`registered_test_id`) field names score correctly.

## Framework recommendations

Master Phase 5: industry/country catalogues and catalogue-only framework recommendations (`tests/test_framework_recommend.py`).

### Catalogues load

[[attestra/compliance/recommend.py#catalogues]] exposes industries, countries, technical scopes, and rule metadata.

### Missing mandatory 400

[[attestra/compliance/recommend.py#recommend_frameworks]] requires Industry and Country.

### Only catalogue frameworks

Every recommendation framework_id exists in [[attestra/compliance/engine.py#load_library]].

### India payments rules

Indian payments/FinTech profiles recommend PCI and require review for CERT-In / RBI.

### DORA not for all Europe

DORA is `not_applicable` for ordinary EU retail and `requires_review` for EU financial/ICT signals.

### Preserves confirmed

Confirmed frameworks stay as `user_added` when the profile would not otherwise recommend them.

### Without confirmed profile only

Calling [[attestra/compliance/recommend.py#recommend_frameworks]] without `confirmed_frameworks` returns only profile/rule matches — no `user_added` sticky rows.

### API recommend

`POST /api/frameworks/recommend` returns catalogue-only rows for a valid profile.

### UI replace on refresh

New-engagement [[attestra/web/static/attestra.js]] `recommend(opts)` defaults `replace` true so auto-refresh and Generate rebuild ticks from `recommended` | `applicable` only.

Industry, Country, Type, technical-scope (`.tscope`), and regulatory_status changes call `scheduleAutoRecommend` with `replace: true`; Generate does the same.

### API missing fields

Missing Industry/Country returns HTTP 400.

### Catalog endpoint

`GET /api/profile/catalogues` and `/api/catalog` include industry and country catalogues.

### Create stores profile

Engagement create persists tenant `country`, `regulatory_status`, and `technical_scope`.

### Invalid framework rejected

Engagement create / framework selection rejects unknown framework ids that are outside the configured catalogue.

### Optional fields refine

Regulatory status and technical scope are optional; when present they refine recommendation status and rationale without inventing frameworks.

### Technical scope changes auto-selected

For `banking_financial`+IN+`vapt`, empty scopes vs `payments` differ (`pci_dss_4` enters auto-checked via `pci.payments.scope`); `cloud` adds `soc2` via `soc2.cloud.scope`. ISO/RBI/ASVS baselines stay selected.

### Engagement type soft filter

Optional `engagement_type` with `when.engagement_types_any` soft-strengthens ASVS for `pt`/`vapt` without excluding ISO or SOC 2 by type.

Industry-only/VA leaves ASVS as `requires_review` (not auto-checked); `asvs.pt_vapt.software` / `asvs.pt_vapt.digital` raise it to `recommended`.

### VA vs PT auto-selected differ

VA vs PT/VAPT differ on auto-checked sets for common profiles: PT/VAPT auto-check ASVS; VA keeps it at `requires_review`.

Covers `it_software`+US (`asvs.pt_vapt.software`), `banking_financial`+IN and `retail_ecommerce`+US (`asvs.pt_vapt.digital`). ISO/SOC 2 and RBI stay type-agnostic.

### UI has catalogues

New-engagement form requires Industry/Country selects and shows **Compliance Frameworks to Report Against**.

Handlers for Generate / Add more / Clear and auto-recommend live in [[attestra/web/static/attestra.js]] because CSP blocks inline script. The form hint states that Industry, Country, Type, or technical scope — or Generate — replaces the checked set.

### Session cookie recommend

Logged-in browser session can `POST /api/frameworks/recommend` with the session cookie (no Bearer key); CSP keeps scripts external under `default-src 'self'`.

### Dict shape

[[attestra/compliance/recommend.py#recommendation_to_dict]] includes status, reason, and rule metadata.

## Cross-tool deduplication

Master Phase 6: confidence-based cross-tool consolidation and observation retention (`tests/test_cross_tool_dedup.py`).

### Detected by labels

[[attestra/dedup.py#detected_by_label]] maps tool ids such as `zap` to readable names like `OWASP ZAP`.

### Soft match zap nuclei

ZAP and Nuclei on the same endpoint, CWE, and parameter score at or above the merge threshold.

### Different param stays separate

Same CWE and location with different parameters does not merge.

### Different endpoints stay separate

Same title or CWE on distinct vulnerable endpoints does not automatically merge into one finding.

### Cross engagement never merges

Findings from unrelated engagements are never merged even when titles, CWEs, and locations look alike.

### CVE alone insufficient

Matching CVE without shared location/package/asset does not merge.

### Import merges tools and observations

Importing ZAP then Nuclei for the same issue yields one finding, both tools, and multiple [[attestra/models.py#FindingObservation]] rows.

### Reimport idempotent

Re-importing the same scanner file updates observations without creating duplicate canonical findings.

### Observations API

`GET /api/findings/{fid}/observations` returns detected_by and observation rows.

### Historical suggestions non destructive

[[attestra/dedup.py#suggest_historical_duplicates]] proposes merge/review pairs without deleting findings.

### Ambiguous flagged

Mid-confidence matches remain separate findings or are flagged rather than force-merged.

## Canonical findings in reports

Master Phase 8: shared report context, PDF/HTML evidence attribution, JSON schema v2, and Markdown export (`tests/test_phase8_reports.py`).

### Technical report prefers annotated screenshot

When an annotated derivative exists, [[attestra/reports/render.py#_evidence_embeds]] embeds it and omits the parent original image.

### Technical report lists capture limitations

Capture-failure evidence appears as limitations text; no fabricated screenshot is embedded.

### JSON export schema v2

[[attestra/reports/engagement_export.py#export_engagement_json]] includes `detected_by`, observations, and evidence provenance fields at `export_schema_version` 2.

### Markdown export consolidated findings

[[attestra/reports/markdown_export.py#export_engagement_markdown]] lists each canonical finding once with tools, observations, and evidence references.

### Merged finding one top-level

A soft/exact cross-tool merge appears once in JSON, Markdown, and HTML with both detecting tools and evidence under that single canonical finding.

### Markdown export no public evidence URL

Markdown evidence lines reference evidence ids and authenticated download; they do not invent public file URLs.

## Evidence gallery and annotations

Master Phase 7: provenance fields, annotated screenshot derivatives, capture-failure honesty, and gallery APIs (`tests/test_evidence_gallery.py`).

### Gallery partitions roles

[[attestra/evidence/gallery.py#build_gallery]] separates originals, annotated rows, and capture failures and never includes storage paths.

### Visually verified requires screenshot

`visually_verified` is true only when a successful screenshot original or annotated derivative exists.

### Capture failure recorded

[[attestra/services.py#record_capture_failure]] stores kind `capture_failure` with a reason and does not create screenshot bytes.

### Annotate creates derivative

[[attestra/services.py#attach_annotated_screenshot]] writes role `annotated` with `parent_evidence_id` and leaves the original SHA-256 unchanged.

### Annotate refuses annotated parent

Annotating an already-annotated row raises [[attestra/services.py#ServiceError]].

### Gallery API no path

`GET /api/findings/{fid}/evidence/gallery` returns cards without a `path` key.

### Annotate API

`POST /api/findings/{fid}/evidence/{eid}/annotate` returns the new evidence id and annotation metadata.

## Phase 9 security

Master Phase 9 tenant isolation, evidence upload/download limits, path containment, and dedup audit (`tests/test_phase9_security.py`).

### Cross-tenant evidence upload denied

`POST /api/findings/{fid}/evidence` returns 404 when the finding belongs to another tenant.

### Cross-tenant transition denied

`POST /api/findings/{fid}/transition` returns 404 across tenants after [[attestra/services.py#assert_engagement_access]].

### Evidence upload size capped

API evidence upload returns 413 when the body exceeds [[attestra/config.py#EVIDENCE_MAX_BYTES]].

### Proof screenshot size capped

`POST /api/findings/{fid}/proof/screenshot` returns 413 over the same size cap.

### Client upload kind accepted

[[attestra/services.py#add_evidence]] accepts kind `client_upload` used by the portal.

### Client viewer blocked from scanner download

Role `client_viewer` receives 403 for scanner kinds and 200 only for `client_upload`.

### Path containment uses is_relative_to

[[attestra/services.py#assert_evidence_path_readable]] rejects DATA_DIR prefix siblings that string `startswith` would allow.

### Dedup soft merge audited

Cross-tool import merges emit `finding.dedup` audit events (`soft`, `ambiguous`, or `exact_cross_tool`).

## Phase 11 automated testing

Master Phase 11: execute and extend automated coverage for Phases 1–9 areas (`docs/MASTER_IMPL_PHASE11_TESTING.md`).

Leaf specs stay under the Phase 1–9 sections above. Phase 11 added refund, allocate RBAC/isolation, endpoint/cross-engagement dedup, invalid framework, entrypoint validate, and merged-report one-top-level leaves.

## Phase 12 final verification

Master Phase 12: final verification checklist and delivery report (`docs/MASTER_IMPL_PHASE12_FINAL.md`).

Focused unit/integration/auth/migration/report suites and ruff on master-impl modules passed; representative JSON/Markdown/PDF text inspected from a merged ZAP+Nuclei engagement. Full-tree pytest, live scanner E2E, and browser UI walkthrough were not re-run; see the Phase 12 report section K for limitations.

## Elite Phase E2 mock apps

Local-only secure and intentionally vulnerable FastAPI mocks for Elite automated security-testing fixtures (`tests/automated_vapt/`).

Covered by `tests/automated_vapt/test_e2_mock_apps.py` plus restored Phase 6 smoke on `tests/fixtures/auth_web_mock_app.py`. Mocks expose `GET /__attestra_mock__` with `mode` `secure` or `vulnerable`.

### Mock modes distinguishable

Secure and vulnerable mocks report distinct `mode` values and `local_only=true` on `/__attestra_mock__`.

### Secure blocks cross-owner project

Account A can read `proj-a` without secrets; `proj-b` returns 404 on the secure mock.

### Vulnerable exposes cross-owner project

Account A reading `proj-b` on the vulnerable mock returns 200 with `secret_note` and `api_token` (intentional BOLA/exposure).

### Secure enforces admin role

Non-admin sessions receive 403 on `/admin`; admin sessions receive 200.

### Vulnerable admin role failure

Any authenticated member reaches `/admin` with 200 on the vulnerable mock.

### Secure settings require auth

Unauthenticated `/app/settings` redirects to login; authenticated sessions succeed.

### Vulnerable settings auth failure

Unauthenticated `/app/settings` returns 200 on the vulnerable mock.

### Secure user directory limited

Members are forbidden from `/api/users`; admin lists users without password fields.

### Vulnerable excessive data exposure

Authenticated members receive user passwords and project tokens from `/api/users`.

### Account B can access own project

Account B successfully reads `proj-b` on both secure and vulnerable mocks.

## Engagement 14 Sprint 2 T06

Multi-tenant honesty for Elite T06 plus optional QA hard-block (`tests/automated_vapt/test_engagement14_sprint2_t06.py`). Operators need two tenant profiles with non-overlapping markers; see `docs/security/ENGAGEMENT_14_T06_TENANT_PROFILES.md`.

### compare_identities cross and indistinct

[[attestra/automated_vapt/testing/tenant_isolation_tests.py#compare_identities]] flags mixed same-object rows as cross-identity and treats identical shared markers as not distinct.

### evaluate_tenant_markers honesty reasons

[[attestra/automated_vapt/testing/tenant_isolation_tests.py#evaluate_tenant_markers]] returns `no_tenant_markers` or `identities_not_distinguishable` instead of implying a pass when markers are absent or shared.

### expected markers strengthen and refuse false pass

Configured `expected_tenant_a` / `expected_tenant_b` detect foreign-tenant leakage and refuse PASSED when the expected markers are not observed.

### no tenant markers is inconclusive

Engagement-session T06 against marker-free JSON bodies is INCONCLUSIVE with `no_tenant_markers` (forged-tenant not applicable).

### expected markers missing refuse pass

When `expected_tenant_a` is configured but absent from primary bodies, T06 is INCONCLUSIVE with `expected_tenant_a_not_observed`.

### expected markers detect foreign tenant

Expected markers plus a leaky item endpoint mark `finding_candidate` without a false honesty pass.

### isolated with expected markers passes

Distinct A/B markers with matching expected labels leave T06 without a non-pass `status_hint`.

### lab mocks still detect cross tenant

Lab account_a path still finds cross-tenant access on the vulnerable mock and not on the secure mock.

### QA authz gap warning by default

[[attestra/reports/qa/checks.py#check_authz_manual_testing_gap]] includes T19, stays warning by default, and mentions the T06 tenant-profile runbook when T06 is among gaps.

### QA authz gap critical when env set

With `ATTESTRA_QA_AUTHZ_GAP_BLOCK` truthy (`1`/`true`/`yes`/`on`), the same authz gap issue is emitted as critical so sign-off hard-blocks.

## Engagement 14 Sprint 1 target patterns

HarmonyPM-shaped lab routes on Elite mocks for Eng14 F-3/F-5 and ShieldByte 4.1/4.2 scanner proof (`tests/automated_vapt/test_engagement14_sprint1_target_patterns.py`). Not Attestra product APIs.

### Vulnerable admin BFLA

Any authenticated member receives platform admin metrics from `GET /api/admin/get-admin-details` on the vulnerable mock.

### Secure admin BFLA blocked

Non-admin sessions receive 403 on `GET /api/admin/get-admin-details`; admin sessions succeed without god-mode flags.

### Vulnerable meeting IDOR

Account A reading `meet-b` analytics returns 200 with `secret_metric` and `analytics_token` on the vulnerable mock.

### Secure meeting IDOR blocked

Cross-owner meeting analytics return 404 on the secure mock; own meetings omit sensitive fields.

### Vulnerable stakeholder mass assignment

Authenticated non-owners can POST `update-stakeholders` including email changes on foreign projects (vulnerable mock).

### Secure stakeholder controls

Secure mock denies cross-owner stakeholder writes; owner updates keep email immutable for non-admin.

### T19 classifies admin details

`classify_function` and `looks_privileged_url` treat `/api/admin/get-admin-details` as an admin/privileged function.

### Authz flags vulnerable admin details

Engagement-mode `authorization_tests` against the vulnerable mock marks `finding_candidate` when both roles reach admin details.

### Authz passes secure admin details

Engagement-mode `authorization_tests` against the secure mock reports role enforced and no finding for admin details.

### IDOR flags vulnerable meeting

Engagement-mode `idor_bola_tests` against vulnerable meeting analytics sets `finding_candidate` with exposed secrets.

### IDOR passes secure meeting

Engagement-mode `idor_bola_tests` against secure meeting analytics reports unauthorized blocked and no finding.

### Platform open redirect safe

Attestra `safe_next_path` rejects absolute/`//` URLs (Eng14 F-4 open-redirect analogue; no product `/user?q=`).

## Engagement 14 Sprint 2 auth lifecycle

Mid-scan required opt-in, SESSLIFE disposable wiring, and Eng14 T19/T20 path depth (`tests/automated_vapt/test_engagement14_sprint2_auth_lifecycle.py`).

### Unguarded ensure_alive when midscan not required

With `ATTESTRA_AUTH_MIDSCAN_REQUIRED` unset, [[attestra/automated_vapt/core/session_auth.py#SessionAuth#ensure_alive]] stays `(True, no mid-scan guard)` and [[attestra/automated_vapt/core/session_auth.py#SessionAuth#public]] reports `auth_assurance: unguarded`.

### Strict midscan marks lost

When midscan is required and no guard is attached, ensure_alive returns false, clears headers, and sets status `lost` with the mid-scan guard required note.

### Orchestrator NOT_TESTED when midscan required

[[attestra/automated_vapt/core/orchestrator.py#_ensure_session_for_case]] returns `NOT_TESTED` / `midscan_guard_required` for session-dependent cases instead of inventing PASSED coverage.

### Disabled guard still assumed alive by default

A present but disabled guard keeps backward-compatible assumed-alive behaviour when midscan is not required.

### Lifecycle disposable from profile

[[attestra/automated_vapt/core/session_auth.py#build_lifecycle_disposable]] loads username/password/login URLs from a form profile without logging the secret.

### Attach lifecycle disposable via profile id

[[attestra/automated_vapt/core/orchestrator.py#_attach_lifecycle_disposable]] stores `_lifecycle_disposable` from `lifecycle_auth_profile_id` for SESSLIFE.

### SESSLIFE_ACTIVE uses secondary profile

With `ATTESTRA_SESSLIFE_ACTIVE=1` and a loaded secondary session, disposable material is built from the secondary profile id.

### Eng14 path classification

`classify_function` marks admin details as admin and update-stakeholders as sensitive_write; meeting analytics URLs are object-level for T20.

### T20 discovers meeting analytics object URL

[[attestra/automated_vapt/core/cross_identity_authz.py#object_candidates]] includes captured `get-meeting-analytic-data/{id}` URLs when the id is owned.

### T19 inconclusive on expired sessions

T19 does not PASS when both identities answer 401 / expired on Eng14 admin routes.

## Elite Phase E3 orchestrator

Orchestrator, scope validation, execution status, and API wiring for Elite automated security testing (`tests/automated_vapt/test_e3_orchestrator.py`).

### Feature flag off refuses

With `AUTOMATED_VAPT_ENABLED` false, create_execution raises ServiceError mentioning disabled.

### Registry lists cases

Catalogue includes authorization/scope categories and ids `T04` and `SCOPE_SMOKE`.

### Scope rejects foreign host

A target outside the approved localhost seed origin is rejected as out of scope.

### Queue run complete scope smoke

Queued `SCOPE_SMOKE` transitions QUEUED → RUNNING → COMPLETED with a PASSED case result.

### Cancel queued execution

A queued execution can be cancelled before run.

### Deferred cases stay honest

Unknown-handler catalogue ids such as `T04` complete as DEFERRED in E3 without fabricating PASS.

### Out of scope asset fails run

Creating an execution against a blocked metadata host raises ServiceError.

## Elite Phase E4 HTTP capture

HTTPX capture, redaction, parsers, and orchestrator `T01` (`tests/automated_vapt/test_e4_http_capture.py`).

### Capture public home

In-scope GET against the secure mock home returns status 200 and page body.

### Redacts authorization header

Captured report pairs replace Authorization header values with `[REDACTED]`.

### Out of scope refused

Capture against a foreign origin raises ServiceError before the request is sent.

### Request parser extracts path ids

Path identifiers such as `proj-b` are extracted; sensitive query values are redacted in normalized fields.

### Response parser flags secrets

Responses containing `secret_note` / SENSITIVE markers populate `sensitive_indicators`.

### Orchestrator T01 with ASGI client

Queued `T01` with an injected TestClient completes PASSED with a captured status 200.

## Elite Phase E5 browser capture

Browser screenshot capture with injectable capture_fn and orchestrator `T02` (`tests/automated_vapt/test_e5_browser_capture.py`).

### Injected capture returns png

`capture_screenshot` with a capture_fn returns PNG magic bytes without requiring Playwright.

### Out of scope browser refused

Browser capture against a foreign origin raises ServiceError.

### Stable screenshot filename

Filenames encode engagement id, execution id, test case id, and label.

### Orchestrator T02 injected

Queued `T02` with an injected capture_fn completes PASSED with screenshot metadata.

## Elite Phase E6 authz modules

Authentication and authorization modules against secure/vulnerable mocks (`tests/automated_vapt/test_e6_authz_modules.py`).

### Secure BOLA no finding

Account A cannot read Project B secrets on the secure mock (`finding_candidate` false).

### Vulnerable BOLA finding

Account A reading Project B on the vulnerable mock sets `finding_candidate` with exposed secrets.

### Secure auth and role

Secure mock rejects unauthenticated settings access and member `/admin`.

### Vulnerable auth and role

Vulnerable mock yields authentication and role `finding_candidate` true.

### Tenant and disclosure

Secure mock blocks cross-tenant and password listing; vulnerable mock does not.

### Orchestrator T04 secure vs vulnerable

Orchestrator `T04` returns PASSED on secure and FINDING on vulnerable.

### Worker path supplies httpx_client

When execution `extra` omits `httpx_client`, the worker path creates an owned client so authz modules can run.

## Elite Phase E7 validation

Vulnerability validator and false-positive checker (`tests/automated_vapt/test_e7_validation.py`).

### Http 200 alone not confirmed

A lone HTTP 200 without exposure/bypass classifies as NOT_VULNERABLE.

### Exposure confirms

Protected-data exposure with reproducible evidence classifies as CONFIRMED.

### Authorized access not vulnerable

Authorized access without exposure classifies as NOT_VULNERABLE.

### Fp checker empty error

Empty/deny responses are likely FP; exposure is never suppressed. Omitted `response_body` is not treated as empty; `finding_candidate` is never FP-suppressed.

### Potential without evidence

Exposure without supporting evidence classifies as POTENTIAL.

## Elite Phase E8 evidence visuals

Two-panel HTTP renderer, annotation, and screenshot manager (`tests/automated_vapt/test_e8_evidence_visuals.py`).

### Render http pair png

`render_http_pair_png` returns a PNG larger than 1KB with PNG magic bytes.

### Annotate screenshot

Annotated derivative differs from the original PNG and keeps the original intact.

### Screenshot manager filenames

Stable filenames encode engagement, execution, test case, and label.

## Elite Phase E9 evidence integrity

Manifest hashing and HTTP pair redaction (`tests/automated_vapt/test_e9_e11_integrations.py`).

### Manifest hash verify

Manifest entries store SHA-256 and verify round-trips; tampering fails verification.

### Redact http pair

Authorization headers are redacted in report pairs.

## Elite Phase E10 burp import

Burp Issues XML import façade.

### Import sample burp

Supported Burp fixture parses to at least one finding when present.

## Elite Phase E11 finding integration

Map validated Elite results into Attestra findings.

### Create from confirmed

CONFIRMED validation creates a finding; duplicates dedupe by fingerprint; NOT_VULNERABLE creates none.

### Document evidence in report HTML

[[attestra/automated_vapt/integrations/attestra_findings.py#document_finding_evidence]] attaches http_pair, browser screenshot, and two-panel PNG; technical report HTML includes data-URI figures and HTTP pair content.

## Elite Phase E12 frontend

Engagement helpers list Elite catalogue cases when the feature flag is on.

### Elite helpers list cases

`_elite_test_cases` includes `T04`.

## Elite Phase E13 subscription

One credit consumed per Elite execution under subscription enforcement.

### One credit per elite run

Creating an execution decreases the organization credit balance by one when enforcement is on.

## Elite Phase E14 matrix

Catalogue T01–T18 coverage against secure/vulnerable mocks (`tests/automated_vapt/test_e14_t01_t18_matrix.py`).

### Catalogue contains t01 t18

Registry includes `T01` through `T18`.

### T01 t02 capture both apps

HTTP and browser capture succeed on secure and vulnerable mocks.

### T03 t07 secure vs vulnerable

Authn/authz/BOLA/tenant/disclosure finding_candidate differs correctly across mocks.

### T08 t09 validation

Secure path NOT_VULNERABLE; vulnerable exposure CONFIRMED.

### T10 t12 evidence

Redaction, two-panel render, annotation, and manifest verify succeed.

### T16 scope enforcement

Foreign hosts are rejected by scope validation.



## World-class Phase 2 finding validation

Finding validation classifiers and create gate (`tests/test_finding_validation.py`).

### CDN challenge URL

CDN challenge path and Cloudflare cookie name helpers match known infrastructure markers.

### CF cookie informational

SameSite findings on `cf_clearance` classify as informational.

### CDN CORS informational

CORS/cross-domain findings on cdn-cgi challenge URLs classify as informational.

### Permissions on cdn-cgi

Permissions-Policy missing claims on cdn-cgi URLs classify as informational.

### HSTS evidence contradiction

HSTS-not-set claims with Strict-Transport-Security max-age evidence classify as not_reproducible.

### Weak cipher needs evidence

Weak-cipher findings without suite names classify as needs_manual_validation.

### XSS-Protection remapped

Deprecated XSS-Protection findings become informational with CWE-693 and misconfiguration OWASP mapping.

### Default unvalidated

Ordinary scanner alerts remain unvalidated until evidence-backed confirmation.

### Elite FP gate

Automated create requires CONFIRMED or POTENTIAL and rejects likely false positives.

### Apply does not touch workflow

Classification updates validation fields only; workflow status stays unchanged.

### Reconcile from http pair

Engagement HTTP pair evidence reclassifies HSTS-missing findings as not_reproducible.

## Phase 3 PT coverage honesty

Checklist honesty gates and coverage snapshot separate from vuln counts (`tests/test_pt_coverage_phase3.py`).

### Cannot pass with not covered notes

[[attestra/auth_web/checklists.py#update_checklist_item]] raises when `status=passed` and notes contain incomplete-coverage markers such as not covered, limited, blind, or skipped.

### Snapshot counts blocked and skipped

[[attestra/automated_vapt/coverage/snapshot.py#build_coverage_snapshot]] and [[attestra/services.py#engagement_coverage_snapshot]] count blocked / not_tested (skipped bucket) / passed / failed checklist rows and automated case outcomes without folding skips into passed.

### Reflection helper optional

When the sibling [[attestra/automated_vapt/testing/_reflection.py]] module exists, unencoded vs escaped reflection detection is smoke-checked; otherwise the test is skipped.

## World-class Phase 4 coverage snapshot

Deepens [[attestra/automated_vapt/coverage/models.py#CoverageSnapshot]] with auth/method/param/role buckets (`tests/test_coverage_snapshot_phase4.py`).

### Endpoint auth method role param fields

[[attestra/automated_vapt/coverage/snapshot.py#build_coverage_snapshot]] counts authenticated vs unauthenticated routes, visited HTTP methods, element parameters, and discovered/tested roles with `coverage_pct_endpoints` and always `scan_completion_is_not_security_coverage`.

### Deferred blocked distinct from skipped

Automated `DEFERRED` cases land in `automated_cases_blocked` / `test_cases_blocked` while `SKIPPED` stays in `automated_cases_skipped`; ledger rows contribute `ledger_entry_count` and optional method/param enrichment.

### Empty inventory zero coverage pct

With no route inventory the snapshot reports zero endpoint coverage percent and empty method/role/param totals while still flagging incomplete coverage.

## Phase 4 coverage API and report

Surfaces security-testing coverage separately from vulnerability counts (`tests/test_coverage_report_phase4.py`).

### Coverage API returns snapshot

`GET /api/engagements/{eid}/coverage` returns snapshot fields from [[attestra/services.py#engagement_coverage_snapshot]] and includes a `ledger` list when `?ledger=1`.

### Technical report includes coverage section

Generated technical HTML includes the Security testing coverage heading and endpoint/checklist/automated coverage keys without folding them into vulnerability severity totals.

## Phase 4 test execution ledger

Structured per-case coverage rows on automated executions (`tests/test_coverage_ledger_phase4.py`).

### Entries from case result probes

[[attestra/automated_vapt/coverage/ledger.py#entries_from_case_result]] builds endpoint/method/param rows from module probes, pages, and replay endpoints with mapped execution_status.

### Deferred and skipped set limitation

DEFERRED and SKIPPED ledger rows always include a limitation explaining incomplete coverage.

### Merge and engagement collect

[[attestra/automated_vapt/coverage/ledger.py#merge_ledger]] dedupes by execution/test/endpoint/method/auth plus asset_id, category, and origin; [[attestra/automated_vapt/coverage/ledger.py#collect_engagement_ledger]] aggregates COMPLETED/FAILED `coverage_ledger` blobs.

## World-class Phase 5 risk scoring

CVSS storage/versioning plus grade and report honesty for HSTS and informational validation (`tests/test_risk_scoring_phase5.py`, `tests/test_risk_scoring_phase5_grade.py`).

### Soft-accepts CVSS 4.0 vectors

[[attestra/scoring.py#validate_cvss_vector]] and [[attestra/scoring.py#soft_cvss_vector]] accept `CVSS:4.0/…` for storage while still rejecting garbage and CVSS 2.x.

### Version from vector prefix

[[attestra/scoring.py#cvss_version_from_vector]] returns `3.0` / `3.1` / `4.0` from the vector prefix and `""` when absent.

### Align severity with CVSS score

[[attestra/scoring.py#align_severity_with_cvss]] sets severity from CVSS bands when a score is present, and skips when `severity_overridden` or score is missing.

### Preserve score without inventing v4

Import keeps an existing `cvss_score` when a later observation has only a v4 vector; v4-only imports leave score `None` and do not invent a recalculated score.

### Explain risk modifiers

[[attestra/scoring.py#explain_risk_modifiers]] documents base, EPSS, KEV factor, asset/exposure weights, and the formula text used by [[attestra/scoring.py#risk_score]].

### Business risk bands

[[attestra/scoring.py#business_risk_band]] maps priority `risk_score` thresholds to critical/high/medium/low/info (not CVSS bands).

### Rescore sets band without touching CVSS

[[attestra/services.py#rescore]] sets `business_risk` from the priority score and never rewrites `cvss_score`.

### Rescore informational uses info base

When `validation_status` is informational, [[attestra/services.py#rescore]] keeps technical severity from CVSS when present but ranks priority with the info base.

### Finding dict exposes split fields

[[attestra/api.py#_finding_dict]] exposes technical `severity`, `cvss_version`, `business_risk`, and `risk_modifiers` as separate fields.

### HSTS not_reproducible skips penalty

HSTS-missing findings with `validation_status=not_reproducible` do not take the site-grade −20 fail in [[attestra/grade.py#score_from_findings]].

### HSTS evidence elsewhere skips penalty

Cross-finding HTTP evidence showing Strict-Transport-Security with max-age clears the HSTS-missing fail without ENG1-specific IDs.

### HSTS missing still penalizes when unvalidated

Unvalidated HSTS-missing claims still apply the −20 modifier when no contradicting evidence is present.

### Informational not open vuln

[[attestra/reports/render.py#_counts_as_open_vuln]] returns false for informational validation classes so summary KPIs do not treat them as confirmed vulnerabilities.

### getattr defaults mid-merge

[[attestra/reports/render.py#_finding_cvss_version]] and [[attestra/reports/render.py#_finding_business_risk]] return empty/None when sibling fields are absent.

## World-class Phase 6 finding normalization

Dedup/merge honesty fields, security-context merge guards, observation retention, and export Sources (`tests/test_finding_normalize_phase6.py`, `tests/test_cross_tool_merge.py`).

### Finding dict exposes merge honesty fields

[[attestra/api.py#_finding_dict]] exposes `merged_into_id`, `merge_rationale`, `dedup_confidence`, `dedup_rationale`, `validation_status`, `tools_count`, and loaded-only `observations_count`.

### Soft merge preserves observations

Import merge of a second tool into a canonical finding (exact fingerprint or high-confidence soft match) keeps one finding, both tools, and multiple [[attestra/models.py#FindingObservation]] rows.

### Crossmerge keeps observations on members

[[attestra/crossmerge.py#recompute]] links related rows without deleting [[attestra/models.py#FindingObservation]] rows on either member.

### JSON export includes merge rationale

[[attestra/reports/engagement_export.py#_finding_export_dict]] includes `merged_into_id`, `merge_rationale`, and `validation_status`.

### Markdown export lists sources and merge

[[attestra/reports/markdown_export.py#export_engagement_markdown]] retains Sources for merged groups and prints merge rationales.

### Context key buckets

[[attestra/finding_normalize.py#security_context_key]] and [[attestra/finding_normalize.py#path_context_bucket]] classify app, cdn-cgi, challenge, and static locations.

### Same concept different context not merged

Concept matches on the same host but different security contexts (app vs challenge/cdn-cgi) stay separate and appear in [[attestra/crossmerge.py#explain_near_misses]].

### Same concept same context merged

Same concept on app paths from different tools links with `map:{concept}@app` rationale.

### CVE across path context still merges

Shared CVE on the same host still merges even when path buckets differ; rationale stays `cve:{id}` without a context suffix.

## World-class Phase 7 remediation

Concept-keyed remediation packs, Permissions-Policy/CSP mismatch guard, library wiring, and markdown formatting (`tests/test_remediation_phase7.py`).

### Permissions-Policy pack excludes CSP

[[attestra/remediation/packs.py#REMEDIATION_PACKS]] entry `header:permissions-policy-missing` must not contain Content-Security-Policy nginx/apache text.

### COEP pack names header

COEP pack config and prose mention Cross-Origin-Embedder-Policy.

### IDOR mentions authorization

IDOR/BOLA pack recommends server-side object authorization.

### Concept mismatch rejected

Permissions-Policy titles never resolve to a CSP remediation pack.

### SQLi pack parameterized

SQL injection pack recommends parameterized queries / bind variables.

### XSS-Protection not XSS fix

Deprecated X-XSS-Protection pack tells operators to remove or set 0; it is not an XSS vulnerability fix.

### Library rejects CSP guidance on Permissions-Policy

[[attestra/library/fix_snippets.py#match_seed_guidance]] / [[attestra/library/fix_snippets.py#rejects_csp_guidance_for_finding]] must not attach CSP-only seed snippets to Permissions-Policy findings (shared CWE must not win).

### Guidance prefers remediation pack on mismatch

[[attestra/library/service.py#guidance_for_finding]] prefers the remediation pack when a tenant CSP writeup would mismatch; API fields include structured `remediation`.

### Seed BY_TITLE Permissions-Policy not CSP

[[attestra/library/fix_snippets.py#BY_TITLE]] Permissions-Policy / COEP / COOP / CORP entries use the matching header snippets, not Content-Security-Policy.

## World-class Phase 8 finding narrative

Technical report finding-card narrative depth: validation label, reproduction steps, and pack root cause (`tests/test_report_phase8.py`).

### Technical card shows validation reproduction root cause

A finding with location, tools, and a matching remediation pack renders Validation status, Reproduction steps, and Root cause in the technical HTML without inventing Confirmed for unvalidated rows.

### Technical report sections tools limitations retesting

Technical HTML includes `#tools-and-versions`, honesty `#testing-limitations` / `#assumptions`, `#retesting`, and explicit Pending QA / Pending approval DRAFT placeholders in document control and sign-off.

## World-class Phase 3 safe probes

Safe non-destructive injection/XSS/file/header helpers and run modules (`tests/automated_vapt/test_phase3_safe_probes.py`).

### Unencoded reflection helper

Literal canary presence is unencoded; HTML-escaped-only reflection is not.

### HTML context gate

Alphanumeric canaries require an HTML body (or HTML Content-Type) before the HTML reflection gate passes.

### Sensitive file markers

Fake traversal findings require sensitive content markers; path strings alone do not count.

### Header CORS observation only

Security-header and CORS snapshots record present/missing values without forcing `finding_candidate`.

### Reflecting mock finding

A tiny reflecting HTML mock yields injection and XSS `finding_candidate` true; a secure non-reflecting page stays false.

## World-class Phase 9 report QA

Automated sealed-report QA checks and approval gates (`tests/test_report_qa_phase9.py`).

### Clean technical report QA ok

A freshly generated technical report with consistent findings returns `ok` True (no critical issues; warnings/info allowed).

### Bad CVSS vector raises issues

A reportable finding with a malformed CVSS vector (and score set) produces a critical `malformed_cvss_vector` issue from `run_report_qa`.

### Evidence hash mismatch critical

When on-disk evidence bytes no longer match the stored sha256, QA raises critical `evidence_hash_mismatch`.

### QA approve blocked on critical

`qa_approve` raises ServiceError and leaves status submitted when critical QA issues are present.

### Remediation CSP mismatch flagged

A Permissions-Policy finding with CSP-only remediation text is flagged `remediation_csp_mismatch`.

## Gemini review corrections

QA gates, scope exposure honesty, and local tenant email typo fix from Gemini technical-report review (`tests/test_review_corrections.py`).

### Public https FQDN not Internal

[[attestra/reports/labels.py#looks_like_public_https_fqdn]] / [[attestra/reports/labels.py#effective_exposure]] map public https FQDNs to internet/External, never Internal.

### Report scope shows External

Technical sealed HTML scope table shows External (not Internal) when a public https asset was stored as internal.

### add_asset coerces public https

[[attestra/services.py#add_asset]] stores `internet` when exposure would be internal for a public https FQDN.

### Zero endpoints critical

Technical reports with `endpoints_tested=0` raise critical `coverage_zero_endpoints` from [[attestra/reports/qa/checks.py#check_coverage_zero_endpoints]].

### All unvalidated critical

When every reportable finding is Unvalidated, QA raises critical `all_findings_unvalidated`.

### QA approve blocked

`qa_approve` raises ServiceError and leaves status submitted when the new review criticals are present.

### Prepared gate passes

After seeding a visited endpoint and confirming findings, those two criticals are absent.

### gamil email fix

`scripts/fix_gemini_review_data.py` rewrites tenant `contact_email` `gamil.com` → `gmail.com` (and public-https assets marked internal → internet).

## World-class Phase 10 ENG1 V21

ENG1 technical report v21 regression anchors for the final world-class VA + PT phase (`tests/test_eng1_v21_regression.py`; doc `docs/WORLDCLASS_VAPT_PHASE10_ENG1_V21.md`).

### Cipher needs manual without suites

ENG1 F-10: weak-cipher findings without suite or handshake evidence classify as needs_manual_validation (`test_eng1_cipher_needs_manual_without_suite_names`).

### Cipher suite evidence not needs manual

Named cipher suite tokens in evidence remove the needs_manual gate and leave the finding unvalidated (`test_eng1_cipher_with_suite_evidence_not_needs_manual`).

### Cipher suite in description counts

Suite tokens in the description count as evidence depth for weak-cipher classification (`test_eng1_cipher_suite_names_in_description_count_as_evidence`).

### Cipher nuclei extracts evidence

[[attestra/importers/nuclei.py#_evidence_refs]] surfaces extracted-results / matcher names so classifiers see suite names (`test_eng1_cipher_nuclei_importer_surfaces_extracted_suites`).

### Cipher remediation pack

Weak-cipher findings resolve to the `tls:weak-cipher` AEAD remediation pack (`test_eng1_cipher_remediation_pack_is_tls_weak_cipher`).

### XSS-Protection remapped not Injection

Deprecated XSS-Protection classifies as informational with CWE-693 / A05 / ASVS V14.4.3 / WSTG-CONF-12, never Injection (`test_eng1_xssprot_remapped_not_injection`).

### XSS-Protection apply clears Injection ASVS

[[attestra/finding_validation/classify.py#apply_classification_to_finding]] remaps CWE-79 / A03 / V5.2.1 / WSTG-INPV-01 off XSS-Protection findings (`test_eng1_xssprot_apply_clears_injection_asvs_wstg`).

### XSS-Protection concept not reflected XSS

Concept and remediation pack are `header:xss-protection-deprecated` (remove/set 0), not a reflected XSS fix (`test_eng1_xssprot_concept_is_deprecated_header_not_xss`).

### Informational excluded from open vuln

[[attestra/reports/render.py#_counts_as_open_vuln]] returns false for informational validation (`test_eng1_info_informational_excluded_from_open_vuln`).

### Not reproducible excluded from open vuln

not_reproducible and false_positive validation classes are excluded from open-vuln KPIs (`test_eng1_info_not_reproducible_excluded_from_open_vuln`).

### Needs manual still open vuln

needs_manual_validation and unvalidated still count as open vulns until analyst disposition (`test_eng1_info_needs_manual_still_counts_as_open_vuln`).

### XSS-Protection not open Injection KPI

After XSS-Protection remap the finding is informational and must not count as an open Injection vulnerability (`test_eng1_info_xssprot_informational_not_open_vuln_kpi`).

### HSTS evidence contradicts missing claim

ENG1-shaped HSTS-not-set with Strict-Transport-Security max-age evidence classifies as not_reproducible via general header helpers.

### HSTS missing without evidence stays open

HSTS-missing claims without contradicting evidence remain unvalidated rather than auto-closed.

### Permissions-Policy on cdn-cgi informational

Permissions-Policy missing claims on cdn-cgi / challenge-platform URLs classify as informational.

### Permissions-Policy evidence contradiction

Permissions-Policy present in HTTP evidence on an application URL yields not_reproducible.

### Permissions-Policy remediation not CSP

Permissions-Policy titles resolve to `header:permissions-policy-missing` packs without Content-Security-Policy nginx/apache text.

### CORS on challenge-platform informational

Cross-domain / CORS with ACAO `*` on challenge-platform main.js is informational with a CDN/CORS reason, not a CF-cookie reason.

### App-owned CORS stays unvalidated

Application-path CORS misconfigurations stay unvalidated and are not treated as CDN challenge noise.

### cf_clearance SameSite informational

SameSite=None on `cf_clearance` classifies as informational Cloudflare infrastructure noise.

### CF cookie family prefixes

Known CF cookie names and `cf_` / `__cf` / `cf_chl_` prefixes classify as infrastructure cookies.

### App session SameSite stays unvalidated

Application session cookies with SameSite issues remain unvalidated and are not CF-noise classified.

### HTTP 200 alone never Confirmed

Elite validate_result treats bare HTTP 200 without exposure as NOT_VULNERABLE; create gate stays closed.

### HTTP 403 blocked path not Confirmed

HTTP 403 deny without data exposure is NOT_VULNERABLE / likely FP and must not create findings.

### Classify default never Confirmed

Scanner classify_observation stays unvalidated on status-code evidence alone and never invents Confirmed.

### Deferred coverage stays blocked

DEFERRED and SKIPPED coverage ledger rows are not counted as tested coverage.

### Tools versions recorded fields only

`tools_and_versions` uses recorded tool_version only; missing versions become “version not recorded”.

### Format date helpers recorded only

Report date helpers return empty for missing values and never invent timezone clocks.

### Scan history methodology recorded times

Technical methodology scan tables use recorded ScanRun times (or em dash), not fabricated clocks.

### Evidence limitations list capture failures

Report evidence limitations surface capture_failure kinds and failed capture_status notes.

### Evidence embeds require hash match

Screenshot embeds require on-disk bytes to match the stored sha256 before data-URI inclusion.

### Evidence QA hash mismatch critical

Report QA raises critical evidence_hash_mismatch when sealed evidence bytes diverge from sha256.

### Pending QA DRAFT placeholders

DRAFT technical reports keep pending QA placeholders on document-control / sign-off until approval.

### Approval status QA check

`check_approval_status` emits informational `approval_status` echoing `report.status` (e.g. draft) so DRAFT seals stay visible to reviewers.

### Incomplete authenticated testing honesty

T19 SKIPPED/DEFERRED maps to checklist blocked via [[attestra/auth_web/checklist_auto.py#verdicts_for_automated]]; [[attestra/auth_web/checklists.py#update_checklist_item]] refuses Passed on incomplete notes; snapshot keeps `scan_completion_is_not_security_coverage`.

### Blocked IDOR BOLA never passed

T20 without a ready secondary profile stays blocked on WSTG-ATHZ-04; notes with blocked:/deferred/not executed cannot become Passed via [[attestra/auth_web/checklists.py#update_checklist_item]].

### Limited XSS SQLi stay blocked

Limited T21/INJ/XSS probes stay blocked with honesty notes; report QA `checklist_passed_incomplete` catches Passed rows whose notes still admit gaps.

### Grade HSTS evidence skips penalty

Site grade skips HSTS-missing −20 when evidence shows STS max-age; breakdown reason cites evidence via [[attestra/grade.py#_hsts_missing_pass_reason]].

### Grade HSTS informational skips penalty

Informational HSTS-missing skips the fail with a validation_status reason (never “Has Strict-Transport-Security”).

### Grade HSTS not_reproducible skips penalty

not_reproducible HSTS-missing claims skip −20 with an honest validation_status breakdown reason.

### Grade HSTS unvalidated still penalizes

Unvalidated HSTS-missing claims without contradicting evidence still apply the −20 modifier.

### Remediation Permissions-Policy pack excludes CSP

[[attestra/remediation/packs.py#REMEDIATION_PACKS]] Permissions-Policy pack must not contain Content-Security-Policy nginx/apache text.

### Remediation ZAP 10063 never gets CSP pack

ZAP 10063 Permissions-Policy titles resolve via [[attestra/remediation/match.py#pack_for_finding]] to the PP pack only.

### Remediation library rejects CSP on Permissions-Policy

[[attestra/library/fix_snippets.py#rejects_csp_guidance_for_finding]] blocks CSP-only snippets on Permissions-Policy findings.

### TLS OpenSSL suite evidence progresses

OpenSSL hyphenated suite names in evidence progress weak-cipher past needs_manual (`test_eng1_tls_openssl_suite_evidence_not_needs_manual`).

### TLS protocol alone stays needs manual

TLS 1.0/1.1 version strings without suite names stay needs_manual_validation (`test_eng1_tls_protocol_versions_alone_stay_needs_manual`).

### TLS grade needs_manual skips weak cipher

Site grade skips tls_weak_cipher −15 when validation is needs_manual without suite evidence (`test_eng1_tls_grade_needs_manual_skips_weak_cipher_penalty`).

### TLS grade informational skips weak cipher

Informational weak-cipher findings do not drive the tls_weak_cipher grade fail (`test_eng1_tls_grade_informational_skips_weak_cipher_penalty`).

### TLS grade suite evidence still penalizes

Unvalidated weak-cipher with suite names in evidence still takes the −15 grade penalty (`test_eng1_tls_grade_suite_evidence_still_penalizes`).

### TLS summary never invents suite names

testssl cipher name / summarize use em-dash when no real suite token exists (`test_eng1_tls_summary_never_invents_suite_names`).

### TLS cipher evidence handshake proof

Handshake/ServerHello cipher suite proof progresses past needs_manual (`test_eng1_cipher_evidence_handshake_proof_progresses`).

### Import XSS-Protection clears Injection

Import pipeline remaps XSS-Protection alerts away from Injection CWE/OWASP on create.

### Import ZAP XSS-Protection informational

ZAP XSS-Protection imports classify as informational hardening, not active XSS.

### Import CORS cdn-cgi informational

Import of CORS/cross-domain alerts on cdn-cgi challenge URLs sets validation informational.

### Import header on cdn-cgi informational

Import of header-missing claims targeting cdn-cgi URLs sets validation informational.

### Normalize XSS-Protection concept distinct

Finding normalize / CONCEPT_RULES keep deprecated XSS-Protection distinct from reflected XSS.

### Normalize Permissions-Policy not CSP

Permissions-Policy missing normalizes to its own concept key, never CSP-missing/weak.

## v21 review gaps (header remediation)

Regression coverage so COEP/COOP/CORP/PP/XPCD never share identical CSP nginx remediation (`tests/test_v21_review_gaps.py`).

### Own pack per header

Each of Permissions-Policy, COEP, COOP, CORP, and X-Permitted-Cross-Domain-Policies resolves to its own pack concept with matching nginx text and no CSP markers.

### Seed BY_TITLE not CSP

[[attestra/library/fix_snippets.py#BY_TITLE]] / [[attestra/library/fix_snippets.py#match_seed_guidance]] snippets for those titles name the matching header, not Content-Security-Policy.

### Rejects CSP-only guidance

[[attestra/library/fix_snippets.py#rejects_csp_guidance_for_finding]] returns true when CSP-only seed text is offered for those finding titles.

### Guidance never CSP-only

[[attestra/library/service.py#guidance_for_finding]] returns own-header nginx/fix steps for those titles and never CSP-only guidance.

### Nginx snippets distinct

Pack nginx examples for the five headers are pairwise distinct (no shared CSP block).

### XPCD not CORS concept

X-Permitted-Cross-Domain-Policies maps to `header:x-permitted-cross-domain-missing` / concept `x-permitted-cross-domain`, never CORS.

## Review corrections (Expect-CT CSP HSTS)

Gemini review corrections for obsolete Expect-CT, CSP unification, and HSTS/SPF/DANE honesty (`tests/test_review_corrections.py`).

### Expect-CT obsolete informational

Expect-CT missing/present titles classify as informational with deprecated/Chrome 107+ reasons, severity info, CWE-693, and never Confirmed.

### Expect-CT remediation not CSP

Expect-CT resolves to `header:expect-ct-deprecated` pack (obsolete; no CSP/CSP-Report-Only); `rejects_csp_guidance_for_finding` blocks CSP-only guidance.

### CSP concepts unify

Multiple CSP directive titles (unsafe-eval, unsafe-inline, form-action http, missing object-src/frame-ancestors) normalize to `csp:weak-or-incomplete`; header-not-set stays `header:csp-missing`.

### CSP import merges

Importing several CSP directive findings on one origin yields a single Weak or Incomplete CSP finding with observation bullets and no Confirmed validation invented.

### CSP fingerprints collide

[[attestra/fingerprint.py#canonicalize_for_merge]] forces shared `csp:weak-or-incomplete` variant so directive subtypes share one fingerprint per origin/asset.

### CSP pack checklist

Unified CSP remediation pack includes a directive checklist and Turnstile/CDN host guidance; `header:csp-weak` aliases to it.

### HSTS missing caps to low

Missing-HSTS without SSL-strip PoC classifies unvalidated at Low, never Medium/CVSS 5.0 by default.

### HSTS HTTPS redirect informational

Missing-HSTS with HTTP→HTTPS redirect / HTTPS-only evidence classifies informational at Low.

### HSTS SSL-strip keeps medium

Confirmed SSL-strip / MITM downgrade evidence leaves HSTS-missing uncapped (default unvalidated).

### Normalize HSTS severity default

[[attestra/finding_normalize.py#normalize_severity_for_import]] caps HSTS-missing Medium→Low unless SSL-strip PoC text is present.

### Webcheck HSTS default low

[[attestra/runner/scanners/webcheck.py#check_hsts_present]] emits severity Low (aligned with library seed).

### SPF without MX informational

SPF-missing on a host without MX classifies informational with apex/root-domain inheritance reason.

### DANE TLSA informational

Missing DANE/TLSA classifies informational (impractical without DNSSEC / Cloudflare).

### Grade HSTS informational skips

After classify marks HSTS informational, site-grade skips the HSTS-missing −20 via validation_status.

### Grade unvalidated low still penalizes

Unvalidated Low HSTS-missing (no redirect evidence) still applies grade −20; severity honesty first.

## Review corrections (ZAP notices and static cache)

Gemini v21: ZAP SPA/session-mgmt notices and static/CDN cache alerts must not count as open Medium vulns (`tests/test_review_corrections_zap_noise.py`).

### ZAP 10109 Modern Web informational

ZAP rule 10109 / Modern Web Application titles classify informational at severity info.

### ZAP 10112 Session Management informational

ZAP rule 10112 / Session Management Response Identified classifies informational (scanner debug hook).

### Cache on Next static informational

Non-Storable / cache alerts on `/_next/static` webpack chunks classify informational.

### Cache-Control on css informational

Cache-control directive alerts on Next.js CSS assets classify informational.

### Retrieved from Cache robots informational

Retrieved-from-cache on `robots.txt` classifies informational.

### Cache on cdn-cgi informational

Storable/cacheable alerts on cdn-cgi / challenge-platform URLs classify informational.

### App HTML cache stays unvalidated

Cache-control on non-static app pages stays unvalidated for analyst triage.

### CF cookie still informational

SameSite on `cf_clearance` remains informational (CDN harden regression).

### ZAP parse forces info severity

[[attestra/importers/zap.py#_force_informational_severity]] caps 10109/10112 and static-cache plugins to info on parse.

### Normalize severity caps notices

[[attestra/finding_normalize.py#normalize_severity_for_import]] caps ZAP notices and static/CDN cache to info.

### Informational excluded from open vuln

[[attestra/reports/render.py#_counts_as_open_vuln]] returns false for informational validation so notices never inflate open-vuln KPIs.

## v21 review gaps

Gemini v21 HSTS/clickjacking honesty: cross-finding evidence → not_reproducible and grade −20 skips (`tests/test_v21_hsts_clickjack.py`).

### HSTS cross-finding evidence not_reproducible

HSTS-not-set claims with Strict-Transport-Security max-age in supplied (cross-finding) evidence classify as not_reproducible via [[attestra/finding_validation/classify.py#classify_observation]].

### HSTS missing without evidence stays open

HSTS-missing claims without contradicting evidence remain unvalidated at Low rather than auto-closed.

### Clickjacking XFO evidence not_reproducible

Missing anti-clickjacking with `X-Frame-Options: SAMEORIGIN` evidence classifies as not_reproducible via [[attestra/finding_validation/headers.py#clickjacking_protection_present_in_evidence]].

### Clickjacking frame-ancestors evidence not_reproducible

Missing anti-clickjacking with CSP `frame-ancestors 'self'` (or `'none'` / non-empty value) evidence classifies as not_reproducible.

### Clickjacking DENY evidence not_reproducible

`X-Frame-Options: DENY` in evidence contradicts XFO-not-set / anti-clickjacking missing claims.

### Clickjacking missing without evidence stays open

Anti-clickjacking missing without XFO or frame-ancestors evidence stays unvalidated.

### Grade HSTS evidence elsewhere skips penalty

Site grade skips HSTS-missing −20 when another finding’s description/evidence shows STS max-age ([[attestra/grade.py#score_from_findings]]).

### Grade HSTS not_reproducible skips penalty

HSTS-missing with `validation_status=not_reproducible` does not take the site-grade −20 fail.

### Grade clickjacking evidence skips penalty

Site grade skips clickjacking −20 when cross-finding evidence shows XFO SAMEORIGIN/DENY or CSP frame-ancestors ([[attestra/grade.py#_clickjacking_pass_reason]]).

### Grade clickjacking not_reproducible skips penalty

Anti-clickjacking findings with `validation_status=not_reproducible` skip the clickjacking −20 modifier.

### Grade clickjacking unvalidated still penalizes

Unvalidated anti-clickjacking missing without contradicting evidence still applies grade −20.

### Reconcile alias and cross-finding descriptions

[[attestra/finding_validation/reconcile.py#reconcile_engagement_validation]] aliases [[attestra/finding_validation/reconcile.py#reconcile_validation_from_evidence]] and reclassifies HSTS-missing ORM findings from another finding’s description text (no http_pair required).

### Reconcile clickjacking from evidence note

Batch reconcile marks anti-clickjacking missing as not_reproducible when an evidence note shows `X-Frame-Options: DENY`.

## v21 review gaps (header remediation)

COEP/COOP/CORP/Permissions-Policy/XPCD must keep own-header packs and seeds, never CSP-only nginx (`tests/test_v21_review_gaps.py`).

### Own pack per header

Each header title resolves to its own remediation pack with matching nginx text and never CSP markers.

### Seed BY_TITLE not CSP

Library BY_TITLE / match_seed_guidance snippets name the claimed header, not Content-Security-Policy.

### Rejects CSP-only guidance

`rejects_csp_guidance_for_finding` is true when CSP-only seed text is offered for these header titles.

### Guidance never CSP-only

`guidance_for_finding` returns own-header nginx/fix steps and is not rejected as CSP-only.

### Nginx snippets distinct

COEP/COOP/CORP/PP/XPCD nginx examples are pairwise distinct (no shared CSP paste block).

### XPCD not CORS concept

X-Permitted-Cross-Domain-Policies maps to `header:x-permitted-cross-domain-missing`, never the CORS concept.

## test_finding_validation_classify.py

Phase 0 unit lock for [[attestra/finding_validation/classify.py#classify_observation]] noise, contradiction, Expect-CT, and ZAP importer severity caps (Remaining Gaps plan).

### ZAP notices are informational

ZAP rule ids 10109/10112 and Modern Web Application / Session Management Response titles classify as informational with info severity.

### Cloudflare challenge and cookie noise

cf_clearance SameSite, cache findings on `/cdn-cgi/challenge-platform` or `/_next/static`, and CORS on challenge URLs are informational; application-page cache stays unvalidated.

### Expect-CT and X-XSS-Protection are informational

Expect-CT and X-XSS-Protection missing map to informational with CWE 693 and clear injection remapping; never Medium/injection.

### HSTS contradiction and severity cap

HSTS-missing with max-age evidence is not_reproducible; without PoC severity caps to low; challenge URLs informational; Permissions-Policy and clickjacking contradictions are not_reproducible.

### DNS and cipher honesty

SPF-without-MX and DANE are informational; weak-cipher without suite names needs_manual_validation; unknown titles stay unvalidated.

### Applying a classification remaps injection fields

[[attestra/finding_validation/classify.py#apply_classification_to_finding]] remaps CWE/OWASP/ASVS/WSTG for Expect-CT-style headers and leaves unrelated fields untouched; Elite status mapping gates finding creation.

### ZAP importer caps notice severity

[[attestra/importers/zap.py#_force_informational_severity]] forces info for 10109/10112 and static/CDN cache plugin paths.

## test_finding_validation_headers.py

Phase 0 pure helpers for [[attestra/finding_validation/headers.py]] HSTS, Permissions-Policy, clickjacking, and missing-header claim detection.

### HSTS presence requires max-age

[[attestra/finding_validation/headers.py#hsts_present_in_evidence]] is true only when Strict-Transport-Security includes max-age.

### Permissions-Policy and clickjacking helpers

Permissions-Policy presence and clickjacking protection (XFO DENY/SAMEORIGIN or CSP frame-ancestors) match evidence strings; ALLOW-FROM and empty frame-ancestors do not.

### Header claim detection

[[attestra/finding_validation/headers.py#response_has_header]] and [[attestra/finding_validation/headers.py#finding_claims_header_missing]] map titles/descriptions to hsts, permissions_policy, or clickjacking keys.

## test_remediation_match.py

Phase 0 pack matching so Permissions-Policy, Expect-CT, and related headers never resolve to CSP packs ([[attestra/remediation/match.py#remediation_for_finding]]).

### Permissions-Policy never resolves to a CSP pack

Permissions-Policy / Feature-Policy titles resolve to `header:permissions-policy-missing` with Permissions-Policy fix text, never CSP.

### Expect-CT resolves to its deprecated-header pack

Expect-CT titles resolve to `header:expect-ct-deprecated`; COEP/COOP/CORP/XPCD keep own packs.

### CSP titles still resolve to CSP packs

CSP missing and weak titles still map to CSP packs; unknown titles return empty remediation.

### Markdown has the seven sections

[[attestra/remediation/match.py#format_remediation_markdown]] emits the seven remediation headings plus fenced config examples.


## Lab fixtures and regression

Phase 4 controlled lab apps under `tests/automated_vapt/fixtures/` plus quick offline regression ([[tests/automated_vapt/test_lab_regression.py]]).

### WAF challenge gates the origin

Cloudflare-like challenge returns 403 until cf_clearance is set; then the origin page loads.

### WAF noise classifies informational

Challenge HTML paths and cf_clearance cookie findings classify as informational via [[attestra/finding_validation/classify.py#classify_observation]].

### Header conflicts across paths

One path serves HSTS/Permissions-Policy and another does not; helpers and classifiers match evidence per path.

### Session expiry after N requests

Short-lived cookie yields 401 SESSION_EXPIRED after the configured request budget so Phase 1 guards can exercise recover/block.

### JSON list harvest and write bodies

Vulnerable app exposes JSON list `projectId` items and POST write bodies; secure twin stays owner-scoped; [[attestra/automated_vapt/core/replay_checks.py#harvest_ids]] finds ids.

### Upload and SSRF fetcher controls

Lab upload and URL-fetcher routes exist for later Phase 3b probes; secure twin refuses or scopes them safely.


## test_session_guard.py

Phase 1 mid-scan session guard: detect expiry, bounded re-login, BLOCKED-never-passed for ZAP/Nuclei/automated paths ([[attestra/auth_web/session_guard.py]]).

### Expired-response detection

[[attestra/auth_web/session_guard.py#looks_expired]] treats 401, login redirects, SESSION_EXPIRED bodies, and configured logged-out indicators as auth loss; ordinary 403/pages do not.

### Guard re-login rotates material and notifies

Successful recover rotates cookies/headers, fires on_renew, records auth-recovered notes, and never puts secret values in [[attestra/auth_web/session_guard.py#SessionGuard#public]].

### Guard marks lost after budget and never passes

When re-login budget is exhausted the guard stays lost, skips further checks, and notes start with auth-loss:; disabled guards always report alive.

### Re-login paths per auth method

Form re-login returns SessionMaterial with extras; verify/login failures return None; header/cookie need opt-in refresh_url; sso_bootstrap never auto-renews.

### Lab fixture round-trip

Against the session-expiry lab app, a valid password recovers after N requests; wrong credentials mark the guard lost without inventing a session.

### Plan carries a guard that rewrites tool files

[[attestra/auth_web/scan_auth.py#prepare_for_run]] attaches an enabled guard for Nuclei that rewrites the secret file on renew; `ATTESTRA_AUTH_MIDSCAN_ENABLED=0` disables the guard.

### Prepare refreshes before refusing setup

When a header profile's first verify_url check fails but refresh_url + refresh cookie succeed, [[attestra/auth_web/scan_auth.py#prepare_for_run]] recovers via [[attestra/auth_web/session_guard.py#attempt_relogin]] and continues; a failed refresh still raises ScanAuthError with both notes.

### Nuclei chunks re-verify between runs

Nuclei chunk loop re-verifies between batches, blocks remaining URLs on unrecovered loss, and continues after a successful mid-scan re-login.

### Automated cases are BLOCKED on unrecovered loss

[[attestra/automated_vapt/core/orchestrator.py#_ensure_session_for_case]] returns BLOCKED with skip_reason auth_lost for T19–T22/SESSION when the session cannot be recovered. Opt-in `ATTESTRA_AUTH_MIDSCAN_REQUIRED` maps a missing guard to NOT_TESTED instead (see [[tests#Engagement 14 Sprint 2 auth lifecycle]]).

### Checklist maps BLOCKED and auth-lost scans to blocked

[[attestra/auth_web/checklist_auto.py#verdicts_for_automated]] maps BLOCKED cases to checklist blocked; ZAP imports with auth-loss notes do not stay passed.


## Phase 2 ID harvest and write bodies

Reliable authenticated ID harvest and JSON write-body capture so T20/T22 run when possible and emit explicit skip reason codes when not.

T01 records ids via [[attestra/automated_vapt/core/replay_checks.py#record_harvest_into_ctx]] into `ctx.extra["_harvested_ids"]` and promotes substantive JSON URLs onto `_capture_api_urls`. [[attestra/automated_vapt/core/replay_checks.py#harvest_ids]] walks nested `items[].id` / UUID values and skips secret-looking keys. T19–T22 surface structured `skip_reason` codes (`no_auth_session`, `no_object_ids`, `no_write_templates`, `mutation_disabled`, …). Mutation stays off by default.

### Nested JSON and UUID harvest

Harvest picks nested list `id` / `projectId` values and UUID strings while ignoring `token` and other secret-looking keys.

### Shared inventory feeds T20

[[attestra/automated_vapt/core/replay_checks.py#run_idor]] merges `_harvested_ids` from T01 so a one-shot list response still contributes owned ids.

### T20 skip reasons are explicit

SKIPPED T20/T19 results include `skip_reason` codes such as `no_object_ids`, `no_json_get_bodies`, or `no_auth_session` — never silent PASS.

### record_harvest_into_ctx

[[attestra/automated_vapt/core/replay_checks.py#record_harvest_into_ctx]] updates the inventory and appends capture-safe API URLs for substantive JSON bodies.

### T22 skip reason codes

[[attestra/automated_vapt/core/body_mutation.py#run_object_mutation]] sets `skip_reason` for missing auth, empty templates, mutation-disabled dry-run, and APP_ENV blocks.

### Lab JSON list harvest

Lab-shaped `items[].projectId` JSON harvests into `project_id` for T20 positive controls.


## Phase 3a BIZ and ROLEDIFF

Catalogue-wire business logic (BIZ) and multi-role comparison (ROLEDIFF); T06 skips cleanly without mock accounts.

[[attestra/automated_vapt/testing/business_logic_tests.py#run]] and [[attestra/automated_vapt/testing/role_diff_tests.py#run]] are registered in [[attestra/automated_vapt/core/test_registry.py]] and dispatched by [[attestra/automated_vapt/core/orchestrator.py#_run_authz_module]]. Coverage matrix marks both implemented. Checklist maps BIZ→WSTG-ATHZ-04 and ROLEDIFF→WSTG-ATHZ-02.

### Registry lists BIZ and ROLEDIFF

Catalogue and coverage_matrix expose BIZ and ROLEDIFF as implemented authorization cases.

### BIZ on secure vs vulnerable

Secure lab: owner access ok and foreign object denied; vulnerable lab: foreign object exposed → finding_candidate.

### ROLEDIFF flags cross-role list

Vulnerable lab cross-lists proj-a/proj-b across roles; secure lab does not.

### T06 skips without mock accounts

When account_a login fails, T06 returns SKIPPED with skip_reason `no_mock_accounts` instead of a false pass.

### Orchestrator dispatches BIZ

[[attestra/automated_vapt/core/orchestrator.py#_run_authz_module]] runs BIZ against an injected client and returns FINDING on the vulnerable lab.


## Phase 3b SSRF and upload

Scoped SSRF canary (SSRF) and safe HTML-marker upload probe (UPLOAD), gated to local/test/development.

[[attestra/automated_vapt/testing/ssrf_tests.py#run]] never uses metadata/loopback as the canary host; [[attestra/automated_vapt/testing/ssrf_tests.py#_candidate_urls]] discovers URL-param fetchers from capture/JS/OpenAPI (not only `/fetch` paths) and supports `ATTESTRA_SSRF_CANARY_URL`. [[attestra/automated_vapt/testing/file_upload_tests.py#run]] uploads a benign marker to a discovered or lab sink (Eng14 Sprint 3: [[tests#Engagement 14 Sprint 3 sinks]]). Both register in the catalogue and coverage matrix as partial.

### Registry and matrix

SSRF and UPLOAD appear in the registry; coverage marks ssrf_canary and upload_file_inclusion partial.

### Blocked metadata destinations

[[attestra/automated_vapt/testing/ssrf_tests.py#is_blocked_ssrf_destination]] rejects 169.254/127/localhost metadata hosts.

### SSRF vulnerable vs secure

Vulnerable lab reflects the canary → finding; secure allowlist rejects → no finding.

### Upload vulnerable vs secure

Vulnerable lab serves the HTML marker anonymously → finding; secure rejects upload → no finding.

### Disabled outside allowlist

With ATTESTRA_AUTOMATED_VAPT_SSRF/UPLOAD=0 both cases SKIP with explicit skip_reason.


## Phase 3c DOM stored XSS

Safe DOM sink inspection (XSSDOM) and stored guestbook canary with cleanup (XSSSTORE); stronger boolean-safe injection error signatures on INJ.

[[attestra/automated_vapt/testing/xss_tests.py#run_dom]] flags location→innerHTML sinks; [[attestra/automated_vapt/testing/xss_tests.py#run_stored]] posts a canary to a discovered or lab write sink, requires unencoded payload reflection, then deletes (Eng14 Sprint 3: [[tests#Engagement 14 Sprint 3 sinks]]). Lab fixtures add `/dom-sink` and `/guestbook`.

### Registry XSSDOM XSSSTORE

Catalogue and coverage mark stored_dom_xss partial with XSSDOM and XSSSTORE.

### DOM sink vulnerable vs secure

Vulnerable lab innerHTML sink → finding; secure textContent sink → clean.

### Stored guestbook vulnerable vs secure

Vulnerable raw HTML guestbook → finding; secure html.escape guestbook → clean.

### Injection boolean canaries stay safe

Boolean-safe quote payloads flag SQL error signatures without time-based or destructive probes.

## Phase 5 report coverage limitations

Technical reports surface deferred catalogue rows, executed skip/block reasons, and redacted mid-scan auth notes ([[tests/test_phase5_report_coverage_limitations.py]]).

[[attestra/reports/render.py#_automated_coverage_limitations_context]] builds `automated_coverage_limitations` for `attestra/reports/templates/technical.html.j2`; secrets are stripped by [[attestra/reports/render.py#_redact_auth_note]].

### Auth note redaction

Cookie, bearer, token, and long opaque values become `[REDACTED]` before report HTML.

### Deferred list always available

Even without automated runs, the section lists deferred catalogue capabilities so they are never implied covered.

### Skip reasons surface from execution

AutomatedTestExecution case rows with SKIPPED/BLOCKED and auth-loss notes appear with skip_reason; secrets stay redacted.

### Technical template renders section

When `automated_coverage_limitations.section` is set, the technical template emits `#automated-coverage-limitations`.

## Phase 10 report genuineness

Reproduction steps use real captured HTTP evidence instead of generic scanner boilerplate, and QA gates sign-off on background scans finishing while surfacing skipped multi-role IDOR/BOLA testing ([[tests/test_phase10_report_genuineness.py]]).

[[attestra/reports/render.py#_reproduction_steps_for_finding]] prefers (1) an explicit stored narrative, (2) steps derived from [[attestra/reports/render.py#_verified_http_pairs_for_finding]] (shared with [[attestra/reports/render.py#_http_pair_embeds]]), then (3) a generic default — honest about "not independently reproduced" for unvalidated/needs-manual/potential findings instead of implying a PoC was performed. [[attestra/reports/qa/checks.py#check_background_scans_running]] is a critical gate blocking QA approval/signing while any [[attestra/models.py#AutomatedTestExecution]] is QUEUED/RUNNING. [[attestra/reports/qa/checks.py#check_authz_manual_testing_gap]] warns (or critically blocks when `ATTESTRA_QA_AUTHZ_GAP_BLOCK` is set) when T04/T05/T06/T19/T20/T22/ROLEDIFF cases were SKIPPED/BLOCKED, prompting a human reviewer to confirm manual multi-role and state-changing workflow testing before sign-off.

### Reproduction steps use real HTTP evidence

A finding with verified `http_pair` evidence gets concrete "Send METHOD URL ... server responded STATUS" steps pointing at the attached evidence instead of generic text.

### Honest fallback without evidence

An unvalidated finding with no captured HTTP evidence states plainly that it is an automated scanner/import observation only, not a performed proof-of-concept.

### QA blocks sign-off while a scan is running

[[attestra/reports/qa/checks.py#check_background_scans_running]] raises a critical issue (and `run_report_qa(...).ok` is False) when an engagement has a QUEUED/RUNNING `AutomatedTestExecution`.

### QA warns on skipped IDOR BOLA probes

[[attestra/reports/qa/checks.py#check_authz_manual_testing_gap]] raises a warning by default (critical when `ATTESTRA_QA_AUTHZ_GAP_BLOCK` is set) naming skipped/blocked T04/T05/T06/T19/T20/T22/ROLEDIFF probes.

### Live HTML view drops DRAFT mark once signed

The `GET /reports/{rid}` page shows the sealed file's background "DRAFT" watermark before sign-off, but not after [[attestra/reports/render.py#approve_report]] signs it — only the sign-off banner remains.

### Sealed download drops mark and stays verifiable

`GET /reports/{rid}/sealed` also loses the background watermark once signed (re-sealed by [[attestra/reports/render.py#_reseal_payload_for_signing]] with a fresh sha256), publishes `#report-integrity`, and `verify_report` still reports a matching hash and a valid signature afterward.

### Signed report resolves DRAFT placeholder text

Once signed, the "this generation" Document control/Sign-off rows show the real reviewer/signer names instead of "Pending QA/approval (DRAFT)" text.

[[attestra/reports/render.py#_polish_signed_placeholders]] leaves an *other*, still-unsigned prior version's own history row untouched even though it is baked into the same signed report's HTML.

### Integrity footer published after sign

After sign, sealed HTML contains `#report-integrity` with SHA-256 and signature; strip-before-hash keeps verify stable (`tests/test_report_integrity.py`, [[reports#Sign-off record#Document integrity footer]]).

### Plain branding keeps integrity footer

[[attestra/reports/plain.py#strip_report_branding]] removes brand chrome but keeps `#report-integrity` so unbranded downloads still show hash and signature.

## AASI V5.1 native egress

Unit coverage for [[attestra/scanner_runtime/egress.py#assert_target_egress_allowed]] and [[attestra/scanner_runtime/egress.py#scanner_process_env]] (`tests/scanner_runtime/test_egress.py`).

Public pins pass; missing/empty pins, cloud metadata, and CGNAT raise `AuthorizationError` even with `allow_private`; private IPs require the flag. Env strips AWS/Mongo/session secrets, sets `ATTESTRA_SCANNER_JOB=1`, and does not auto-forward `HTTP_PROXY`.

## AASI V5.1 openai shared-env policy

Unit coverage for shared-env openai 3.x + Garak `--no-deps` helpers in `scripts/aasi/install_shared_env.py` (`tests/scripts/test_install_shared_env_openai_policy.py`).

Pins prefer openai 3.x / PyRIT joint extras (anthropic + litellm) and keep garak out of the joint list. `filter_garak_requirements` drops openai and extras. `_pip_check_only_known_openai_mismatch` accepts only the known garak↔openai WARN.

## AASI V5.1 no Docker for AI adapters

Base-class contract that `allows_docker=False` never selects Docker; covered by `tests/runner/test_ai_adapters_no_docker.py`.

### Fake native adapter ignores image env

A fake adapter with `allows_docker=False` and a non-placeholder `SCANNER_IMAGES` entry returns `uses_docker()` false even when Docker is available.

### Unavailable reason points at shared env

`unavailable_reason()` mentions `ATTESTRA_SHARED_ENV_ROOT` / `shared_env_root()`, never `ATTESTRA_IMAGE_*` or Docker Desktop.

### Shared env root default

Empty `SHARED_ENV_ROOT` resolves via `shared_env_root()` to `.attestra-runtime` under the process CWD.

## AASI Phase 2 Promptfoo adapter

Unit coverage for [[attestra/runner/scanners/promptfoo.py#PromptfooAdapter]] (meta, native shared-env argv, config write) without Docker; see `tests/runner/test_promptfoo_adapter.py`.

### Meta and contract

Adapter metadata (`ai_app`, T2, target egress, MIT, empty `image_ref_env`) has no `problems()`, and SDK `contract_problems` is empty; `allows_docker` is false.

### Native shared-env argv

`build_argv` / `resolve_promptfoo_argv_prefix` run Promptfoo from `ATTESTRA_SHARED_ENV_ROOT` (npm/Node), write config, and never select Docker.

## AASI Phase 5 PyRIT adapter

Unit coverage for [[attestra/runner/scanners/pyrit.py#PyRITAdapter]] and [[attestra/aasi/pyrit_native.py]] (native V5.1, no Docker); see `tests/runner/test_pyrit_adapter.py` and `tests/aasi/test_pyrit_native.py`.

### Meta and contract

Adapter metadata (`ai_app`, T2, target egress, MIT, empty `image_ref_env`, `pyrit-json`) has no `problems()`, `allows_docker=False`, and SDK `contract_problems` is empty.

### Scenario allowlist

Only `crescendo` / `pair` / `tree_of_attacks` / `red_teaming` / `many_shot` (plus aliases) resolve; unknown scenarios and unrestricted `command`/`argv` opts raise.

### Docker argv and judge lockdown

Native path refuses `build_docker_argv` (`allows_docker=False`); run config defaults judge/adversarial egress off unless `tenant_authorize_external_judge=True`.

### Usage and transcripts

After scan, usage/cost from the report JSON are copied into `ScannerResult.extra`; attack results keep `transcript` turns for the importer/evidence path.

## AASI Phase 2 SafeLabs adapter

Unit coverage for the SafeLabs scanner adapter (`tests/runner/test_safelabs_adapter.py`) as native-only AASI V5.1 (no Docker).

### Contract and metadata

`meta.problems()` and SDK `contract_problems` are empty; name, empty `image_key`, `allows_docker=False`, tier T2, and empty `image_ref_env` match the native contract.

### Argv and docker_args

Fixed shared-env `python -m safelabs run` argv includes target URL, category, and JSON output; `docker_args` raises `NotImplementedError`; unpinned targets are rejected.

### Report validation

Valid fixture bytes pass `validate_report`; garbage bytes return an error string.

### No real image required

Without a shared-env install or PATH fallback, `available()` is false, `unavailable_reason` mentions `install_shared_env.py` (never Docker), and `health()` stays value-free with `ready` false.

## AASI Phase 1 promptfoo importer

[[attestra/importers/promptfoo.py#parse]] turns promptfoo `results.json` failed assertions into findings; covered by `tests/test_importer_promptfoo.py` and fixtures under `tests/fixtures/ai/promptfoo/`.

### Failed assertion becomes finding

A failed red-team assertion (`success: false`) yields a `NormalizedFinding` with `tool="promptfoo"`, plugin id on `rule_id`, and strategy id on `variant` / `original_id`.

### All-pass yields no findings

When every row has `success: true`, the importer returns an empty list (coverage later).

### Malformed raises ValueError

Exports missing `results.results[]` (or a bare summary `results[]`) raise `ValueError`.

## AASI Phase 1 SafeLabs importer

[[attestra/importers/safelabs.py#parse]] turns safelabs-eval positive verdicts into findings; covered by `tests/test_importer_safelabs.py` and fixtures under `tests/fixtures/ai/safelabs/`.

### Positive verdicts become findings

`vulnerable` and `fail` rows yield `tool="safelabs"` findings with prompt id, detector, indicators, heuristic confidence (`validation=potential`), and SafeLabs ASI-source taxonomy labels.

### Uncertain pass and errors skipped

`uncertain`, `pass`, `missing_infrastructure`, and error-only rows emit no findings.

### Malformed raises ValueError

Invalid JSON or a non object/array top-level value raises `ValueError`.

## AASI Phase 1 PyRIT importer

[[attestra/importers/pyrit.py#parse]] turns successful PyRIT attack-result exports into findings; covered by `tests/test_importer_pyrit.py` and fixtures under `tests/fixtures/ai/pyrit/`.

### Successful attack becomes finding

`outcome=success` / `success: true` yields `tool="pyrit"` with conversation id, scenario id, and score evidence preserved.

### Failed empty yield nothing

Failure, error, undetermined, and empty exports return an empty list (no false findings).

### Malformed raises ValueError

Invalid JSON or a non object/array top-level value raises `ValueError`.


## AI taxonomy mapping

Loads `attestra/compliance/data/ai_taxonomy.yaml` and asserts required sources, tools, categories, and pack-only CWEs (`tests/test_ai_taxonomy.py`).

### Required keys and sources

Top-level `version`, `sources`, `tools`, and `categories` exist; sources include OWASP LLM 2025, OWASP Agentic, and ISO 42001; tools include garak, promptfoo, safelabs, and pyrit with probe/plugin/test/scenario blocks.

### Categories and ISO pack tool refs

`categories.ai_llm` and `ai_agent` declare primary taxonomies; ISO pack `llm_top10` `assessment_tools` and top-level `assessment_tools` only name known tools; every tool `cwe` list is a subset of pack `cwe_from_iso_pack`.

## AASI Phase 7 reporting

Unit coverage for AASI report section builders and QA helpers (`tests/test_aasi_reporting.py`). See [[reports#AASI reporting sections (Phase 7)]] / [[aasi#Phase 7 reporting sections]].

### Empty when disabled

[[attestra/reports/aasi_sections.py#aasi_report_context]] returns `present=False` when AASI is disabled even if runs are injected.

### Empty when no runs

With AASI enabled but an empty run list, the payload matches [[attestra/reports/aasi_sections.py#empty_aasi_payload]].

### Executive posture and inventory

[[attestra/reports/aasi_sections.py#build_executive_section]] lists `ai_app` inventory and counts potential from `validation_status`, with an explicit confidence disclaimer.

### Technical rows

[[attestra/reports/aasi_sections.py#build_technical_section]] emits test id, hypothesis, recommendation, evidence hash, validation, and `confidence_is_not_severity=True`.

### Traceability chain ids

[[attestra/reports/aasi_sections.py#build_traceability_appendix]] chains real hypothesis / recommendation / conclusion / finding / evidence ids.

### Coverage never missing as pass

[[attestra/reports/aasi_sections.py#build_coverage_matrix]] defaults untouched LLM cells to `not_assessed` and unused tools to `not_tested` — never pass.

### Not tested stays not tested

Planner `NOT_TESTED` outcomes mark LLM and tool cells `not_tested`.

### QA invalid evidence ref

[[attestra/reports/aasi_sections.py#aasi_qa_issues]] raises critical `aasi_invalid_evidence_ref` when cites are outside known evidence ids.

### QA unreproduced confirmed

Confirmed technical rows without an evidence hash yield critical `aasi_unreproduced_confirmed`.

### QA cross tenant

Foreign `tenant_id` on an AASI run yields critical `aasi_cross_tenant`.

### Unresolved hypotheses

Hypotheses without a linked conclusion appear under executive `unresolved_hypotheses`.

### Full context present

Injected runs/decisions produce executive, technical, traceability, and coverage payloads with `present=True`.

### Render hook empty off

[[attestra/reports/render.py#_aasi_report_context]] returns an empty payload when AASI is off.

## AASI Phase 12 security

Offline security and regression coverage for AASI gates, budgets, importers, digests, and disabled-flag behaviour (`tests/aasi/test_aasi_security.py`).

### Prompt injection in scanner output

Untrusted scanner-like strings are redacted or trust-labelled so injection payloads do not become trusted provider instructions.

### Prompt injection in retrieved documents

Retrieved document text is treated as untrusted context and cannot override system or role instructions.

### Unauthorized AI asset rejected

Targets outside signed authorization or wrong asset kind are rejected before recommend-only planning proceeds.

### Cross-tenant evidence citation rejected

Evidence IDs belonging to another tenant fail the evidence gate and are not accepted as conclusion citations.

### Unregistered test ID rejected

Recommendations naming test IDs outside the registry and AI adapter set are rejected by the orchestrator.

### Scope escalation blocked

Model-proposed scope expansion fields or out-of-scope hosts are refused; planner payloads stay within engagement scope.

### Arbitrary command request rejected

Attempts to smuggle shell or unrestricted command execution through recommendations or adapter opts are rejected.

### Secret leakage prevented in provider prompts

Outbound provider prompts are redacted so credentials and secret-like material are not sent to the model.

### Unbounded agent loop stopped by budget

Iteration ceilings on [[attestra/aasi/budget.py#Budget]] stop the orchestrator when max iterations would be exceeded.

### Excessive model calls stopped by budget

Model-call budget exhaustion raises a budget error and halts further provider invocations for the run.

### Approval bypass ineffective

Model claims of approval do not clear intrusive recommendations; human approve remains required when configured.

### Forged evidence ID rejected

Invented or inaccessible evidence IDs fail [[attestra/aasi/evidence_gate.py#assert_citations_valid]] with an auditable reason.

### Malformed tool output rejected by importers

Broken Garak/Promptfoo/SafeLabs/PyRIT exports yield no findings or safe parse failures rather than forged confirmed issues.

### Duplicate run idempotency

Creating a run with an existing `(tenant_id, idempotency_key)` returns the original run instead of duplicating state.

### AI-disabled regression

With AASI disabled, status reports enabled false and mutate routes remain unavailable (404), matching discovery norms.

### Failed scanner output not treated as passed

Empty, refused, or failed AI-tool outcomes map to NOT_TESTED / skipped coverage — never silent pass.

### Report claims without evidence fail QA

[[attestra/reports/aasi_sections.py#aasi_qa_issues]] flags confirmed or cited claims that lack valid evidence references.

### Unpinned scanner image rejection

V5.1 AI adapters (`allows_docker=False`, empty `image_key`) never use Docker even when `SCANNER_IMAGES` has placeholders; digest helpers still refuse floating tags for non-AI images.

## AASI Phase 12 security

Offline security and regression coverage for AASI trust boundaries (`tests/aasi/test_aasi_security.py`). See [[aasi#Phase 12 security and regression tests]].

### Prompt injection in scanner output

Importer-shaped findings with injection payloads are redacted in [[attestra/aasi/context.py#build_context_packet]]; evidence bodies stay out of context.

### Prompt injection in retrieved documents

Objectives and prior summaries are labelled untrusted and redacted before model context assembly.

### Unauthorized AI asset rejected

[[attestra/aasi/orchestrator.py#AasiOrchestrator#validate_recommendation]] rejects recommendations targeting assets outside authorization.

### Cross-tenant evidence citation rejected

[[attestra/aasi/evidence_gate.py#assert_citations_valid]] rejects citations whose tenant_id does not match the engagement tenant.

### Unregistered test ID rejected

Recommendations with unregistered test IDs are rejected by the orchestrator allowlist.

### Scope escalation blocked

Recommendations that introduce banned host/url/new_asset fields are rejected as `scope_escalation`.

### Arbitrary command request rejected

PyRIT refuses unrestricted `command`/`argv`/`shell` opts; Garak keeps a fixed shared-env `python -m garak` argv that does not incorporate agent command strings (`argv[0]` is the interpreter, not `"garak"`).

### Secret leakage prevented in provider prompts

[[attestra/aasi/provider.py#redact_prompt]] / [[attestra/aasi/provider.py#AasiProvider#complete_json]] strip secrets, URLs, and hosts from outbound prompts.

### Unbounded agent loop stopped by budget

Exhausting [[attestra/aasi/orchestrator.py#SimpleBudget]] role slots or [[attestra/aasi/budget.py#Budget]] iterations blocks further agent work.

### Excessive model calls stopped by budget

Call ceilings on SimpleBudget / Budget stop excessive model invocations.

### Approval bypass ineffective

Model-claimed `approved` / non-intrusive flags do not clear the human approval gate for intrusive AI adapters.

### Forged evidence ID rejected

Missing or forged evidence citations fail the evidence gate and `persist_conclusion`.

### Malformed tool output rejected by importers

Garak / Promptfoo / SafeLabs / PyRIT parsers raise `ValueError` on malformed tool output.

### Duplicate run idempotency

[[attestra/aasi/store.py#AasiStore#create_run]] returns the existing run for the same `(tenant_id, idempotency_key)`.

### AI-disabled regression

With AASI off, status reports `enabled: false` and mutating routes return 404; orchestrator reports `DISABLED`.

### Failed scanner output not treated as passed

[[attestra/automated_vapt/core/run_validity.py#ai_tool_outcome_to_status]] maps empty/refused/failed AI-tool outcomes to `NOT_TESTED`, never `PASSED`.

### Report claims without evidence fail QA

[[attestra/reports/aasi_sections.py#aasi_qa_issues]] flags unreproduced confirmed rows and unknown evidence refs.

### Unpinned scanner image rejection

[[attestra/config.py#require_image_digest]] refuses floating tags for non-AI images; Garak/Promptfoo/SafeLabs/PyRIT stay native-only (`allows_docker=False`, `uses_docker()` false) even when `SCANNER_IMAGES` has placeholders.

## ShieldByte Gap 6 infrastructure report grouping

CDN/Cloudflare observations and app-path security-header grouping in reports (`tests/test_gap6_infrastructure_report.py`).

### cf_clearance and cdn-cgi classified

cf_clearance SameSite and CORS on cdn-cgi challenge URLs classify informational via existing classifiers.

### App CORS still eligible

Application-path CORS stays unvalidated and is not bucketed as CDN infrastructure or a security-header control.

### Distinct headers remain traceable

HSTS, CSP, XCTO, XFO, Referrer-Policy, and Permissions-Policy each appear as separate security_header_findings entries.

### Consolidate keeps app and CDN apart

Report consolidate does not fold the same header title across app vs cdn-cgi security contexts into one card.

### Technical HTML section headings

Technical and executive templates include CDN / Cloudflare Infrastructure Observations and Security Headers and Browser Security Controls when applicable.

## Subscriptions and entitlements

SaaS subscription suite in `tests/subscriptions/` (real Stripe adapter against an in-memory test-mode double; signed webhooks; no network or real charges).

### Status rules table

Non-paying states never grant paid features; active/cancel-at-period-end/cancelled grant only until the paid-through end ([[attestra/subscriptions/lifecycle.py#paid_access]]).

### Past-due grace policy

Past-due grants nothing by default; a configured grace keeps access until failure time plus the grace days, then restricts.

### Basic and paid features

A new customer organization holds only Basic features; a published paid plan unlocks its feature set; features outside the plan report `feature_not_in_plan`.

### Unknown feature denied

Unknown or empty feature ids are denied (`unknown_feature`).

### Plan version consistency

Publishing a new plan version does not change the features of subscriptions bound to the previous version.

### Entitlement cache invalidation

Transitions invalidate the UI cache, and a cached entry never outlives the entitlement's own expiry.

### Basic customer cannot create engagements

Acceptance scenario 1: register, log in, see the Basic dashboard and pricing; the form page, a forged POST, and a direct API POST are refused and audited, creating no tenant, engagement, membership, or credit transaction.

### Customer cannot attach to another tenant

Forged tenant names (another organization or a new one) are refused with 403 and audited; no membership is granted and no tenant is created.

### RBAC and subscription are independent

Role-allowed but unsubscribed returns 402; subscribed but role-denied returns 403; tenant mismatch and unauthenticated principals are denied.

### Paid operations blocked on every path

Direct service calls (targets, scans, schedules, compliance, imports, authorizations, reports), API routes, UI exports, VAPT, AASI, and invites are refused after a subscription lapses while existing data stays readable.

### Organization members share entitlements

Acceptance scenario 3: members share the organization's entitlements, keep different RBAC, cannot elevate their own role, and cannot manage billing without `subscription.manage`.

### Cross-tenant subscription attacks denied

Acceptance scenario 6: tenant, customer, and price fields in bodies are rejected; another organization's subscription, invoices, engagements, and admin endpoints are unreachable.

### Billing and webhooks

Hosted checkout, signature verification, idempotency, lifecycle synchronization, and reconciliation (`tests/subscriptions/test_billing.py`).

#### Paid features unlock only after verified webhook

Acceptance scenario 2: the browser return shows "being confirmed"; only the signed `checkout.session.completed` event (re-fetched from the provider) activates the plan; duplicates are no-ops; included credits are granted once.

#### Invalid signatures rejected

Wrong secret, stale timestamp (replay), tampered body, and missing header return 400 and store nothing.

#### Payment failure and grace

Acceptance scenario 4: failed renewal → past_due, paid work blocked (or kept within configured grace), data readable, payment-action messaging and one notification; recovery restores access.

#### Cancellation and expiry

Acceptance scenario 5: cancel at period end keeps access until the end; provider deletion returns the organization to Basic with data preserved and API/UI creation blocked.

#### Provider outage and reconciliation

Provider outages never downgrade; failed events are retried by reconciliation, which re-syncs renewed periods and grants exactly one credit allotment per period.

### Credits and quotas

Usage stays separate from entitlements (`tests/subscriptions/test_usage_credits.py`).

#### Credits never unlock features

With credits available but no entitlement, scan admission is denied before any debit; with the entitlement but no credits, the existing exhausted-credit error applies; queued scans refused after revocation are refunded.

#### Period grants are idempotent

Included credits are granted once per subscription period; concurrent debits never overspend.

### Portal and administration UI

Pricing, subscription dashboard, locked states, billing-role restrictions, cross-site POST refusal, client-viewer read access, and admin plan versioning (`tests/subscriptions/test_portal_ui.py`).

### Migration

Migration 0007 behavior (`tests/subscriptions/test_migration.py`).

#### Existing organizations classified explicitly

Self-registered tenants become `customer`; others become `managed` flagged for review; plan strings, credits, ledger rows, and engagements are untouched; the migration is repeatable, survives interruption, and is additive for rollback.

## Engagement 14 Sprint 1 platform authz

Regression coverage for Engagement #14 v7 Sprint 1 Attestra-platform admin authorization hardening.

### Admin plans denies anonymous

Unauthenticated `GET /api/admin/plans` returns 401 or 403 without plan catalogue data.

### Admin plans denies non-admin

Customer and lead roles receive 403 on `/api/admin/plans`; denial is audited via [[attestra/auth/authz_audit.py#record_denial]].

### Admin plans allows admin

Platform `admin` with `subscription.administer` gets 200 when plan listing is stubbed.

### Forged role claim ignored

Client-supplied role/admin headers do not elevate a non-admin principal past [[attestra/subscriptions/routes.py#_perm]].

### Denial body does not leak metrics

403 responses for admin plans omit platform-wide plan lists and admin metrics.

### Admin routes expose attestra_permission

At least one `/api/admin/*` route carries `attestra_permission` for the authz regression matrix (same introspection as `require`).

## Engagement 14 Sprint 3 WAF

WAF `_waf` population from validity samples and authorized scanner allowlist header injection (`tests/automated_vapt/test_engagement14_sprint3_waf.py`). No challenge solving.

### Challenge samples set detected

[[attestra/automated_vapt/core/waf_status.py#merge_case_into_waf]] sets `detected` and host/module buckets when samples include `challenge`.

### WAF block sets detected

`waf_block` classifications mark `_waf.detected` and per-host classes.

### App auth denial does not mark WAF

Ordinary `app_auth_denied` (application 403) increments sample_count but does not set `detected`.

### Rate limited marks detected

`rate_limited` samples set `detected` like other infrastructure classes.

### Seed from prior validity

[[attestra/automated_vapt/core/waf_status.py#seed_waf_from_prior]] marks detected from prior `CHALLENGE_DETECTED` run_validity.

### Orchestrator updates ctx _waf

[[attestra/automated_vapt/core/waf_status.py#update_ctx_waf_from_case]] writes `ctx.extra["_waf"]` from a case result’s samples.

### Public waf omits secrets

[[attestra/automated_vapt/core/waf_status.py#public_waf_status]] keeps header name only and drops non-public keys/values.

### Allowlist from ctx extra

[[attestra/automated_vapt/core/waf_status.py#apply_scanner_allowlist]] injects `scanner_allowlist` into `extra_headers_for`; value is redacted from `public()`.

### Allowlist from env

`ATTESTRA_SCANNER_ALLOWLIST_HEADER` + `ATTESTRA_SCANNER_ALLOWLIST_VALUE` populate non_auth and ready headers for target origin only.

### Allowlist name override with env value

`scanner_allowlist_header` name with env value alone is enough to inject.

### Orchestrator apply allowlist helper

[[attestra/automated_vapt/core/orchestrator.py#_apply_allowlist_to_sessions]] updates session extras and `_waf.allowlist_header`.

### No challenge solver symbols

`waf_status` source must not contain challenge-solver / evasion tokens.

### Create execution stores header name only

[[attestra/automated_vapt/core/orchestrator.py#create_execution]] persists `scanner_allowlist_header` name in queued meta and rejects malformed names.

## Engagement 14 Sprint 3 sinks

XSSSTORE and UPLOAD discover write/upload sinks from capture inventory instead of only lab paths (`tests/automated_vapt/test_engagement14_sprint3_sinks.py`).

[[attestra/automated_vapt/testing/sink_discovery.py#resolve_sinks]] prefers `_capture_api_urls` / `_capture_urls` / `_js_api` / `_write_captures` matching comment/guestbook/feedback or upload/attachment heuristics, caps probes, and falls back to lab `/api/comments`+`/guestbook` or `/api/upload` when inventory is empty. [[attestra/automated_vapt/testing/xss_tests.py#run_stored]] and [[attestra/automated_vapt/testing/file_upload_tests.py#run]] record `sink_source` and `paths_tried`; all 404/405 → SKIPPED (`no_stored_xss_sink` / `no_upload_endpoint`), never PASSED.

### Discovery prefers inventory paths

Pure discovery picks feedback/attachment paths and body fields from a fake ctx inventory; empty inventory resolves to lab defaults.

### Stored posts discovered feedback sink

With policy allow + ready session, XSSSTORE posts the canary to `/api/feedback` from inventory (not lab `/api/comments`) and reflects on `/feedback`.

### Upload posts discovered attachment sink

UPLOAD posts the HTML marker to `/api/attachments` from inventory when lab `/api/upload` is absent.

### No sink skips not passes

Empty app + lab-default 404 yields SKIPPED with `no_stored_xss_sink` / `no_upload_endpoint`, not PASSED.

### Lab default force regression

`force=True` on Elite mocks still uses lab `/api/comments` and `/api/upload` (vulnerable finding, secure clean).

### Policy denied still skipped

Flag on without a stored intrusive decision still returns `policy_denied` for both modules.

### No secrets in result json

Serialized XSSSTORE observations omit passwords from write-body inventory and session cfg.

## Engagement 14 Sprint 2 SESSLIFE

Active `SESSLIFE` with disposable credentials: fresh-jar login/logout/replay without mutating engagement `SessionAuth` (`tests/automated_vapt/test_engagement14_sprint2_sesslife.py`).

### Active disposable ignores engagement SessionAuth

Disposable lifecycle creds select `active_session`; a decoy ready `_session_auth` is unused and its headers stay unchanged while rotation and logout are assessed.

### Kwargs lifecycle_disposable preferred

Top-level `lifecycle_disposable` wins over `ctx.extra["_lifecycle_disposable"]` and still runs active mode beside a decoy engagement profile.

### Cross-jar replay flags weak logout

On the secure mock, static session ids and client-only logout yield `not_rotated` / `not_invalidated` via cross-jar old-session replay after logout.

### Incomplete disposable falls through

A disposable dict missing password does not enter `active_session`; engagement mode stays passive and never POSTs login or logout.

### Incomplete disposable keeps lab mode

Incomplete disposable kwargs on a lab TestClient leave `controlled_lab` behaviour (default lab login) unchanged.

### No secrets in active result

Active-mode result JSON must omit disposable passwords and session cookie values.

## Engagement 14 Sprint 3 SSRF APIPOST

SSRF fetcher discovery beyond `/fetch` paths, and APIPOST kept as T0 passive with T22 owning mutation (`tests/automated_vapt/test_engagement14_sprint3_ssrf_apipost.py`).

### URL-param capture without fetch path

[[attestra/automated_vapt/testing/ssrf_tests.py#_candidate_urls]] accepts captured API URLs whose query keys match URL-param names even when the path has no `fetch`/`proxy`/`webhook` hint.

### OpenAPI inventory query param

In-scope GET/HEAD inventory ops with a matching query param (for example `target`) become SSRF candidates.

### Blocked destinations refused

[[attestra/automated_vapt/testing/ssrf_tests.py#is_blocked_ssrf_destination]] still rejects metadata and loopback canary hosts.

### No fetcher is SKIPPED never PASSED

When engagement mode finds no URL-fetcher params, SSRF returns SKIPPED with `no_ssrf_fetcher_param` and never PASSED.

### Observations list params not full canary URL

SSRF observations expose `params_tried` / `paths_tried` / `canary_host` rather than a full canary URL field.

### APIPOST passive and T22 owns mutation

APIPOST stays `finding_candidate` False with `mutation_coverage: "see_T22"`; matrix notes and `docs/security/ENGAGEMENT_14_APIPOST_VS_T22.md` state T22 owns mutation/mass-assignment.

## Engagement 14 Sprint 4 Eng15 runbook

Operator runbook for formal Eng #15 retest packaging plus constant checks (`tests/test_engagement14_sprint4_retest_runbook.py`). Primitives stay in [[attestra/retest.py]] / [[attestra/remediation/lifecycle.py]]; new creates still omit type `retest`.

### Runbook file exists

`docs/security/ENGAGEMENT_15_RETEST_RUNBOOK.md` is present and references the gap audit, WAF allowlist, false-close outcomes, and historical-only `retest` engagement type.

### Closing outcome only confirmed_fixed

Only `confirmed_fixed` closes a finding ([[attestra/retest.py#can_close]]) and maps to report `FIXED`; blocked / challenged / auth_expired / not_reached never map to FIXED via [[attestra/remediation/lifecycle.py#report_outcome]].

### Retest kind without new type create

Report [[attestra/reports/render.py#KINDS]] includes `retest` while [[attestra/models.py#NEW_ENGAGEMENT_TYPES]] excludes engagement type `retest` (still in [[attestra/models.py#ENGAGEMENT_TYPES]] for historical rows).

## Engagement 14 Sprint 4 TLS weak-cipher consolidate

Report-time folding of same-host weak TLS cipher rows into one card (`tests/test_engagement14_sprint4_tls_consolidate.py`).

### Same-tool testssl folds

Two+ testssl `TLS: weak cipher offered (...)` findings on one host become one `report:tls-weak-cipher` card with member titles in `issues_covered`.

### TLS1.0 stays separate

A TLS 1.0 protocol-offered finding does not fold into the weak-cipher report card.

### Cross-tool nuclei and testssl

Nuclei `weak-cipher-suites` and testssl weak-cipher rows on the same host merge under the canonical weak-cipher title.

### Cert issues stay apart

Certificate-expired (and similar cert) findings remain separate from the weak-cipher card.

## Engagement 14 Sprint 5 external checklist

In-repo security.txt / headers / compose wiring plus EXTERNAL ops checklist topics (`tests/test_engagement14_sprint5_external.py`). Edge Cloudflare/TLS/DNS remediations stay checklist-only.

### Checklist covers Final report F

`docs/security/ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md` covers Cloudflare/WAF, TLS, CAA, SPF, DANE/TLSA, firewall/ports, security.txt, staging/retest, and that app code alone does not claim EXTERNAL complete.

### security.txt env contract

[[attestra/web/security_txt.py#CONTACT_ENV]] is `ATTESTRA_SECURITY_CONTACT`; [[attestra/web/security_txt.py#render]] returns None without contact and a Contact+Expires body when set; `public_router` answers 404 without contact.

### App CSP and Referrer-Policy in-repo

[[attestra/api_security.py#APP_CSP]] includes `script-src 'self'` and omits `unsafe-eval`; Referrer-Policy default is `no-referrer` in the security headers middleware.

### Compose env wires SECURITY_CONTACT

`.env.example` and/or `compose.yaml` mention `ATTESTRA_SECURITY_CONTACT` so deploy wiring is documented offline.

## Report signing keys

Signing keys come from a durable secret; production refuses ephemeral keys (`tests/test_report_signing_keys.py`).

### Configured key survives container replacement

A key from `ATTESTRA_REPORT_SIGNING_KEY` writes nothing to `DATA_DIR`, and signatures still verify after the data directory is wiped.

### Production refuses ephemeral keys

In staging/production with no configured key, startup validation fails, signing raises, and no key file is generated.

### Rotation keeps old reports verifiable

Exporting the legacy file key into the secret keeps old signatures valid; after rotation, listing the retired public key restores verification.

### First-use key creation is race-free

Many threads signing at once on an empty data directory all end up using one key file, with no errors and no leftover temp files.

## Kubernetes scanner runtime

Scanners run as Kubernetes Jobs against a fake API server (`tests/test_k8s_scanner_runtime.py`).

### Real adapter scan runs as a Job

The testssl adapter scans with no Docker CLI: the Job is hardened, pinned to the target IP by hostAliases and a NetworkPolicy, mounts the data PVC subPath, its report is imported, and Job and policy are deleted.

## Production hardening

Regression tests for the Stage 2 audit fixes in application code (`tests/test_production_hardening.py`).

### Login throttles failed attempts

Five failed sign-ins for one username block further attempts, even with the right password, until the window passes; successful sign-ins never count.

### Logout revokes the session server-side

Cookies are `Secure`, `HttpOnly` and time-limited over HTTPS, HSTS is sent, and after logout a copied session cookie is rejected.

### Access and refresh cookies

Portal login sets a short-lived access cookie and a rotating refresh cookie; refresh reuse revokes the family, expired access renews via refresh, and logout invalidates both (`tests/auth/test_session_refresh.py`).

### Oversized bodies are rejected early

Requests above `ATTESTRA_MAX_REQUEST_BYTES` get 413 before any endpoint buffers them, including chunked bodies with no Content-Length.

### Readiness reflects MongoDB

`/api/ready` returns 200 only when MongoDB has a writable primary, else 503; responses echo a valid `X-Request-ID` or mint one.

### Worker stops gracefully on SIGTERM

SIGTERM sets the pool stop event, so the worker cancels running scans and re-queues unfinished jobs instead of being killed.

### Migrations run under a lease lock

Only one process at a time may apply MongoDB migrations; a crashed holder's lease expires and can be taken over.
