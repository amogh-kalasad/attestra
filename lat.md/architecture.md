# Architecture

Attestra v0.1 is an **import-and-report** security testing evidence platform. Testers run scanners elsewhere; Attestra imports result files, normalizes findings, maps them to compliance controls, and produces hashed, four-eyes-approved, signed reports.

It does **not** execute scanners, spawn runners, or attack targets. That boundary is intentional (license isolation and legal scope).

## Product thesis

Cut the path from engagement kick-off to a signed, audit-ready report. Every claim in a report should be traceable to raw imported evidence.

See also `docs/ARCHITECTURE.md` and `docs/Security Testing & Compliance Platform — Architecture (v2 PCI, ISO 27001, SOC 2).md`.

## System layers

How the Python package is split: interfaces call shared services; importers, compliance, and reports sit underneath.

| Layer | Role | Code |
| --- | --- | --- |
| Interfaces | REST API, CLI, server-rendered dashboard | [[attestra/api.py]], [[attestra/cli.py]], [[attestra/web/ui.py]] |
| Business rules | Shared write path; every mutation audited | [[attestra/services.py]] |
| Importers | Parse ZAP / Nuclei / Trivy / SARIF into one schema | `attestra/importers` |
| Findings | Fingerprint dedup, risk score, lifecycle | [[attestra/fingerprint.py]], [[attestra/scoring.py]] |
| Compliance | CWE → objective → PCI / ISO / SOC 2 | [[attestra/compliance/engine.py]] |
| Reports | Jinja HTML, four-eyes, HMAC signature | [[attestra/reports/render.py]], [[attestra/reports/signing.py]] |
| Evidence and audit | Content-addressed files; hash-chained log | [[attestra/services.py#_store]], [[attestra/audit.py]] |
| Data | MongoDB only (replica set + GridFS); SQLAlchemy models remain as the MongoSession schema | [[attestra/bootstrap.py#init_persistence]], [[attestra/persistence/mongo/client.py#init_mongo]], [[attestra/db.py]], [[attestra/models.py]], [[attestra/config.py]] |

## Design decisions

Core product rules that shape the v0.1 implementation. Prefer changing these deliberately over silent drift. Details are in the sections below.

## Import do not execute

Attestra never launches scanners; it only parses result files testers already produced.

[[attestra/importers/__init__.py]] documents that Attestra never runs scanners. Supported formats are registered in [[attestra/importers/__init__.py#PARSERS]].

## Hub and spoke compliance mapping

Findings map once to a control objective through CWE; objectives then fan out to frameworks via YAML.

Findings map once to a control **objective** through CWE. Objectives map to each framework. Adding a framework is YAML, not code. Engine: [[attestra/compliance/engine.py]]. Libraries: `attestra/compliance/data/controls.yaml`, `attestra/compliance/data/cwe_map.yaml`.

## Propose then confirm

The engine proposes control status; a named assessor must confirm before it is treated as decided.

[[attestra/compliance/engine.py#evaluate]] proposes control statuses. A named assessor confirms via [[attestra/services.py#confirm_control]]. `no_exceptions` is distinct from `met` so absence of findings is never treated as proof a control is in place.

## PCI CDE scope

PCI evaluation only counts findings on CDE assets (plus unmatched locations, conservatively).

[[attestra/compliance/engine.py#in_framework_scope]] counts PCI findings only on CDE assets (or findings with no matched asset — conservative).

## Evidence integrity

Raw artifacts are masked, hashed write-once; audit is append-only; backups use manifests.

Raw imports and evidence are masked ([[attestra/evidence/mask.py#mask_bytes]]), SHA-256 hashed, and stored write-once via [[attestra/storage/__init__.py#get_storage]] ([[attestra/services.py#_store]]). Non-local puts leave a tiny URI sidecar under DATA_DIR via [[attestra/storage/resolve.py#write_uri_sidecar]] (parent `0777`, in-place write, then temp + `os.replace` / unlink) so EC2 DooD scanners that leave files as uid 1000 do not soft-fail the worker (uid 10001). Readers follow `mongo://` / `s3://` / `local://` via [[attestra/storage/resolve.py#read_path_bytes]] and [[attestra/services.py#read_evidence_bytes]] regardless of the current write backend. With `ATTESTRA_REPORTS_TO_STORAGE=1`, sealed HTML/PDF/DOCX dual-write through [[attestra/storage/report_bytes.py#put_report_object]] into Mongo `html_uri` / `pdf_uri` / `docx_uri` (local full bytes kept; no filesystem URI sidecar) and downloads resolve via [[attestra/storage/report_bytes.py#resolve_report_bytes]]. With `ATTESTRA_RAW_UPLOAD=1`, every durable scanner job (ZAP, Nuclei, testssl, Naabu, webcheck, recon, AASI, …) post-import uploads primary raw plus companions from [[attestra/jobs/durable.py#_raw_upload_companions]] after verify in [[attestra/jobs/durable.py#_maybe_upload_raw_artifact]]; `raw_artifact_uri` stays a filesystem path whose contents become the URI text. Retention and purge live in [[attestra/ops/retention.py#purge_expired]]; backup/restore with sha256 manifests in [[attestra/ops/backup.py#backup]] (Mongo logical export via [[attestra/ops/mongo_backup.py#backup_mongo]]). The audit log is hash-chained and append-only ([[attestra/audit.py]]). Reports carry Ed25519 or HMAC signatures ([[attestra/reports/signing.py]]).

## Schema migrations

Document schema migrations run on Mongo init; SQL/Alembic is archived (migrate-source only).

[[attestra/persistence/mongo/client.py#init_mongo]] applies pending revisions under `attestra/persistence/mongo/migrations` (baseline indexes, identity/webhook indexes, partial unique credit idempotency keys). [[attestra/db.py#init]] / [[attestra/db.py#upgrade]] open Mongo only. Legacy SQL trees and the one-shot SQL→Mongo importer live under `.migration_backups/sql_removal/`.

## MongoDB migration (in progress)

Runtime persistence is MongoDB only; `db.session()` yields a MongoSession.

Bootstrap: [[attestra/bootstrap.py#init_persistence]]. Client: [[attestra/persistence/mongo/client.py#init_mongo]]; repos under `attestra/persistence/mongo/repositories/`; GridFS [[attestra/storage/mongo.py#MongoStorage]]; tenant filters [[attestra/persistence/mongo/tenant.py]]. Session façade: [[attestra/db.py#session]] → MongoSession; the innermost open session is tracked so direct read helpers ([[attestra/persistence/mongo/read_models.py#view_all]], `view_one`) call [[attestra/db.py#autoflush_active]] first (SQLAlchemy autoflush semantics: a list read in the same unit of work sees pending writes). Domain write paths (audit, jobs, credits, reports) hit Mongo repositories. Logical backup: [[attestra/ops/mongo_backup.py#backup_mongo]]. Post-cutover helpers: [[attestra/migration/engine.py#validate]]. Design notes: `docs/mongodb_migration/`.

## Local Docker Compose

Root `compose.yaml` runs migrate, API, two workers and scanner-pull against an external MongoDB Atlas cluster; it contains no MongoDB server.

UI static assets (CSS/JS, fonts, `/static/brand/*` marks and login shield, Lucide SVGs, vendor docs assets, samples) ship inside the api/worker image via setuptools `package-data` in `pyproject.toml`; runtime serving is the allow-list [[attestra/web/ui.py#_STATIC_FILES]] (no host bind-mount of `web/static`). `compose.prod.yaml` uses the same packaging. Rebuild `api` after static changes. The production image pins runtime deps with `requirements.lock` (regenerate via `scripts/lock_requirements.py` after floor bumps in `pyproject.toml`). AASI V5.1 shared env is host-installed and bind-mounted: `ATTESTRA_DOCKER_HOST_SHARED_ENV_DIR` → container `/opt/attestra/runtime` with `ATTESTRA_SHARED_ENV_ROOT` set to that path on `api` / `worker` / `worker-2` (EC2: `/opt/attestra/runtime`; Node `22.x` + Promptfoo `~0.127.x`).

`migrate`, `api`, `worker` and `worker-2` all take `ATTESTRA_MONGODB_URI` from `${ATTESTRA_MONGODB_URI:?…}` (root `.env` or shell; Compose fails when it is missing) and `ATTESTRA_MONGODB_DB` (default `attestra`). The `api` service also passes portal cookie TTLs `ATTESTRA_ACCESS_TOKEN_TTL_S` (default 900) and `ATTESTRA_REFRESH_TOKEN_TTL_S` (default 604800) plus optional `ATTESTRA_COOKIE_SECURE` (empty = auto via [[attestra/auth/session.py#cookie_secure]]). `api`, `worker`, and `worker-2` also pass optional SMTP from root `.env`: `ATTESTRA_SMTP_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_FROM` / `_TLS` / `_STARTTLS` (empty host = mail off; used by [[attestra/users/mailer.py]] for welcome email, invites, and alerts). Engagement 14 v7 / Eng15 retest flags are also passed on `api` / workers as `${VAR:-0}` / empty: `ATTESTRA_AUTH_MIDSCAN_REQUIRED`, `ATTESTRA_SESSLIFE_ACTIVE`, `ATTESTRA_QA_AUTHZ_GAP_BLOCK`, `ATTESTRA_SCANNER_ALLOWLIST_HEADER` / `_VALUE`, and `ATTESTRA_SSRF_CANARY_URL` (documented in `.env.example`; see `docs/security/ENGAGEMENT_15_RETEST_RUNBOOK.md`). Ordering: `migrate` ([[attestra/cli.py#cmd_init]]: migrations, write probe, transaction check) → `api` (healthy only when `/api/health` reports `mongo.ok`, [[attestra/cli.py#cmd_healthcheck]]) → workers (also wait for `scanner-pull`). Create the first admin with `docker compose exec api attestra user add …` ([[attestra/cli.py#cmd_user_add]]). Connection failures log a sanitized hint via [[attestra/persistence/mongo/config.py#classify_connection_error]]; [[scripts/check_mongo_uri.py]] preflights the URI without printing it. Data move and decommissioning: `docs/mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md`.

## EC2 Docker Compose production

Dedicated single-host production uses `compose.yaml` plus overlay `compose.prod.yaml` on one EC2 against Atlas.

Start with `docker compose -f compose.yaml -f compose.prod.yaml up -d --build`. The overlay requires `APP_ENV`, report signing key, pepper, session secret, Fernet key, `ATTESTRA_PUBLIC_URL`, and absolute `ATTESTRA_DOCKER_HOST_DATA_DIR` on migrate/api/workers. On `api` it also sets `ATTESTRA_ACCESS_TOKEN_TTL_S` / `ATTESTRA_REFRESH_TOKEN_TTL_S` (defaults 900 / 604800) and `ATTESTRA_COOKIE_SECURE=1`. The overlay re-passes optional `ATTESTRA_SMTP_*` on `api` / workers from the host `.env` (same keys as [[architecture#Local Docker Compose]]; mail stays off when host is empty). Keep host data paths separate: lab Desktop uses an absolute repo `data/` path in root `.env`; EC2 production uses `/opt/attestra/data` from `.env.production.example` (uid `10001` ownership). Application records (users, engagements, findings, jobs, report metadata) live only in Atlas via `ATTESTRA_MONGODB_URI` with `ATTESTRA_PERSISTENCE=mongo` from `compose.yaml`. `ATTESTRA_STORAGE` is `${ATTESTRA_STORAGE:-mongo}` with optional `ATTESTRA_S3_BUCKET` (e.g. `attestra-prod-s3`) for [[attestra/storage/s3.py#S3Storage]] (instance role / IMDS; no static keys). Compose also passes `ATTESTRA_REPORTS_TO_STORAGE`, `ATTESTRA_RAW_UPLOAD`, and `ATTESTRA_RAW_PRUNE_LOCAL` (all default `0`). Phased cutover: keep `STORAGE=mongo` until dual-read is verified, set the bucket, flip `STORAGE=s3`, then enable report dual-write and raw upload one flag at a time. With `mongo`, evidence/import bytes go to Atlas GridFS; with `s3`, puts use `s3://` and readers follow sidecars via [[attestra/storage/resolve.py#get_uri_bytes]]. `/data` still holds scanner `raw/`, sealed reports under `tenants/<id>/reports/`, Fernet credentials, auth-secrets, scanner-cache, and storage sidecars. Nested scanner `-v` remaps `/data` → host `ATTESTRA_DOCKER_HOST_DATA_DIR` (EC2: `/opt/attestra/data`). Never `compose down -v` on prod (wipes the named volume / bind data). The overlay sets the API to `read_only` with `tmpfs /tmp` and keeps `127.0.0.1:8000` plus worker Docker sockets for scanners. DooD workers use a single `group_add` entry only in `compose.yaml` (`${ATTESTRA_DOCKER_SOCK_GID:-0}`). `compose.prod.yaml` must not re-declare `group_add` (Compose merges sequence fields, so equal GIDs fail validation); it fail-fasts by requiring `ATTESTRA_DOCKER_SOCK_GID` in worker `environment` instead. Set the GID from `stat -c '%g' /var/run/docker.sock` in `.env` (e.g. `109` on AL2023 `root:docker` 660). Operator runbook: `docs/EC2_DOCKER_PRODUCTION.md`. Lab stays on plain `compose.yaml` (`docs/DOCKER_DEPLOYMENT_GUIDE.md`). Multi-tenant path remains EKS/Helm (`docs/AWS_DEPLOYMENT_ARCHITECTURE.md`).

## Engagement flow

End-to-end path for one engagement from create to signed report.

1. Create tenant + engagement ([[attestra/services.py#create_engagement]]; new types from [[attestra/models.py#NEW_ENGAGEMENT_TYPES]] only).
2. Record signed authorization ([[attestra/services.py#add_authorization]]); imports are blocked without a currently valid one.
3. Add in-scope assets ([[attestra/services.py#add_asset]]; planned tests follow engagement-type workflow via [[attestra/models.py#default_tests_for]]).
4. Import scanner results ([[attestra/services.py#import_results]]).
5. Enrich with KEV / EPSS ([[attestra/services.py#enrich]]); triage via [[attestra/services.py#transition]].
6. Evaluate compliance ([[attestra/services.py#compliance]]); assessor confirms controls.
7. Generate, four-eyes approve, and verify reports ([[attestra/reports/render.py#generate_report]]).

## Runner plane (Phase 1)

Scoped scanner dispatch is implemented; Temporal/OPA/SSO remain later phases.

See [[runner]]. Adapters write raw output under [[attestra/config.py#RAW_DIR]] then call [[attestra/services.py#import_results]]. Identity is Bearer/session with RBAC ([[authorization#Identity]]).

## Still deferred

Capabilities intentionally left for later phases (see `docs/GAP_ANALYSIS_CURRENT.md`).

- Temporal workflows as the default orchestrator; OPA policy engine; Postgres RLS (Mongo is the runtime store)
- Full Keycloak UI login flow (OIDC flag and claim validation exist; enable when IdP is provisioned)
- Client portal polish, ticket sync, extra scanners (Phase 7)
- External pentest / GA (Phase 8)

Helm chart and root Docker Compose for api+workers against external MongoDB Atlas are implemented (see [[architecture#Local Docker Compose]], [[architecture#EC2 Docker Compose production]], and `deploy/README.md`).

## World-class security testing audit (Phase 1)

Phase 1 of the world-class VA + PT improvement prompt is an audit-only gap analysis against ENG1 technical report v21; no product code changed in that pass.

Full scorecard, ENG1 issue register (CORS/cdn-cgi, Cloudflare cookies, HSTS evidence contradiction, weak-cipher evidence, XSS-Protection mapping, wrong Permissions-Policy remediation), and prioritized backlog for Phases 2–10 live in `docs/WORLDCLASS_VAPT_PHASE1_AUDIT.md`.

## World-class finding validation (Phase 2)

General classifiers mark scanner and automated-testing observations without treating alerts as confirmed.

[[attestra/finding_validation/classify.py#classify_observation]] returns a validation class plus optional severity/CWE/OWASP/WSTG overrides. CDN/CF helpers live in [[attestra/finding_validation/infrastructure.py]] ([[attestra/finding_validation/infrastructure.py#is_infrastructure_cookie_finding]] requires a cookie title or CF cookie name so CORS ACAO evidence on cdn-cgi is not shadowed); header contradiction helpers in [[attestra/finding_validation/headers.py]] (HSTS, Permissions-Policy, clickjacking/XFO/frame-ancestors). HSTS-missing caps to Low (informational when HTTP→HTTPS / HTTPS-only evidence and no SSL-strip PoC); SPF-without-MX and DANE/TLSA → informational; [[attestra/finding_normalize.py#normalize_severity_for_import]] aligns import defaults. Import apply + post-capture reconcile: [[attestra/services.py#_apply_import_validation]], [[attestra/finding_validation/reconcile.py#reconcile_validation_from_evidence]] / [[attestra/finding_validation/reconcile.py#reconcile_engagement_validation]] (http_pair + evidence notes + cross-finding descriptions). Delivery note: `docs/WORLDCLASS_VAPT_PHASE2_VALIDATION.md`. ENG1 anchors 1–4 re-asserted in Phase 10 (`docs/WORLDCLASS_VAPT_PHASE10_ENG1_V21.md`); Gemini HSTS/SPF/DANE: [[tests#Review corrections (Expect-CT CSP HSTS)]]; v21 HSTS/clickjack gaps: [[tests#v21 review gaps]]. See [[findings#Lifecycle#Validation class vs workflow status]].

## World-class PT coverage honesty (Phase 3)

Security-testing coverage is tracked separately from vulnerability counts; skipped or limited work must not read as passed.

[[attestra/auth_web/checklists.py#update_checklist_item]] refuses `passed` when notes contain incomplete-coverage markers (`not covered`, `not tested`, `not executed`, `skipped`, `limited`, `forms not covered`, `blind`, `deferred`, `blocked:`) via [[attestra/auth_web/checklists.py#notes_imply_incomplete_coverage]], and still requires evidence to leave `blocked`. Auto-apply ([[attestra/auth_web/checklist_auto.py#apply_verdicts]]) never upgrades `blocked`→`passed` without evidence and refuses incomplete notes; [[attestra/auth_web/checklist_auto.py#verdicts_for_automated]] maps SKIPPED/FAILED/DEFERRED real probes and limited T21/INJ/XSS canaries to checklist `blocked`. Snapshot: [[attestra/automated_vapt/coverage/snapshot.py#build_coverage_snapshot]] / [[attestra/services.py#engagement_coverage_snapshot]] (checklist + route + automated case totals). Category→module map: [[attestra/automated_vapt/testing/coverage_matrix.py#PHASE3_COVERAGE]]. Delivery: `docs/WORLDCLASS_VAPT_PHASE3_PT_COVERAGE.md`. Phase 4 deepens the snapshot, ledger, and report/API surfacing; Phase 10 ENG1 anchors 9–11 re-assert this honesty.

## World-class coverage execution engine (Phase 4)

Extends the Phase 3 snapshot with endpoint auth buckets, methods, params, roles, and deferred-case honesty.

[[attestra/automated_vapt/coverage/snapshot.py#build_coverage_snapshot]] / [[attestra/automated_vapt/coverage/models.py#CoverageSnapshot]] add authenticated/unauthenticated endpoint counts (route `authenticated` or non-empty `role_name`), `methods_tested`, parameter and role totals (elements preferred, else ledger/query keys), `automated_cases_blocked` / `test_cases_blocked` (DEFERRED distinct from SKIPPED), `coverage_pct_endpoints` via [[attestra/auth_web/coverage.py#_route_bucket]], `ledger_entry_count` from [[attestra/automated_vapt/coverage/ledger.py#collect_engagement_ledger]], and always `scan_completion_is_not_security_coverage=True`. Vulnerability severity totals stay out of this object. [[attestra/services.py#engagement_coverage_snapshot]] returns that dict and optionally attaches a ledger. Delivery: `docs/WORLDCLASS_VAPT_PHASE4_COVERAGE_ENGINE.md`.

## World-class test execution ledger (Phase 4)

Per-case coverage rows under `AutomatedTestExecution.result_json.coverage_ledger`, separate from vuln counts.

[[attestra/automated_vapt/coverage/ledger.py#CoverageLedgerEntry]] holds test_id, category, target_endpoint, optional http_method, parameters, execution_status, executed_at, auth_context, evidence_refs, short result, limitation, block_or_fail_reason, engagement/execution/asset ids, and ``origin`` (``catalogue`` default or ``aasi``; invalid values normalize via [[attestra/automated_vapt/coverage/ledger.py#normalize_origin]]). AI risk categories ``ai_llm`` / ``ai_agent`` use [[attestra/automated_vapt/coverage/ledger.py#normalize_coverage_category]] / [[attestra/automated_vapt/coverage/ledger.py#is_ai_coverage_category]]. [[attestra/automated_vapt/coverage/ledger.py#entries_from_case_result]] extracts endpoints from observations, evidence pairs, pages, replay endpoints, module probes, and finding_location. [[attestra/automated_vapt/core/orchestrator.py#run_execution]] appends via [[attestra/automated_vapt/coverage/ledger.py#merge_ledger]] after each case (persists mid-run). Merge dedupes by execution/test/endpoint/method/auth plus asset_id, category, and origin (surface × risk). Statuses map PASSED/FINDING/FAILED/SKIPPED/DEFERRED (``NOT_TESTED``→SKIPPED); DEFERRED/SKIPPED always set limitation (not full coverage). Aggregate with [[attestra/automated_vapt/coverage/ledger.py#collect_engagement_ledger]] / [[attestra/automated_vapt/coverage/ledger.py#build_coverage_ledger]]. AASI note: `docs/ai_security/AASI_PHASE2_COVERAGE.md`.

## World-class coverage visibility (Phase 4)

Surfaces security-testing coverage separately from vulnerability counts via API and technical reports.

`GET /api/engagements/{eid}/coverage` ([[attestra/api.py#engagement_coverage]]) requires `engagement.read`, returns [[attestra/services.py#engagement_coverage_snapshot]], and with `?ledger=1` includes the Phase 4 ledger list. Technical report context key `security_testing_coverage` from [[attestra/reports/render.py#_security_testing_coverage_context]] drives the **Security testing coverage** subsection in `technical.html.j2` (endpoints discovered/tested/untested, checklist passed/failed/blocked/not_started, automated successful/failed/skipped, exclusions note). PDF uses the same HTML path. Scan completion must never be presented as 100% security testing coverage; skipped/blocked ≠ passed.

## World-class risk scoring (Phase 5)

Keeps CVSS as technical severity of record and treats priority/`business_risk` as a separate ranking signal.

[[attestra/scoring.py#validate_cvss_vector]] soft-accepts CVSS 3.x and 4.0 vectors; [[attestra/scoring.py#cvss_version_from_vector]] / `Finding.cvss_version` label the version; v4 scores are never invented. [[attestra/scoring.py#explain_risk_modifiers]] documents reproducible modifiers; [[attestra/services.py#rescore]] sets `business_risk`. [[attestra/grade.py#score_from_findings]] skips the HSTS-missing fail when `validation_status` is not_reproducible / informational / validation FP, or when in-memory HTTP evidence shows HSTS with max-age ([[attestra/finding_validation/headers.py#hsts_present_in_evidence]]). Technical risk legend (and PDF/DOCX injections) separates CVSS technical severity from priority / business risk. [[attestra/reports/render.py#_context]] open-vuln KPIs exclude informational and not-reproducible validation classes. See [[findings#Site grade]], [[findings#CVSS vector]], [[findings#Risk score]]. Delivery: \docs/WORLDCLASS_VAPT_PHASE5_RISK_SCORING.md\.

## World-class finding normalization (Phase 6)

Conservative cross-tool consolidation with retained scanner observations and explicit merge/dedup honesty fields.

Import soft-merges only at high confidence via [[attestra/dedup.py#find_best_soft_match]] / [[attestra/dedup.py#MERGE_THRESHOLD]], always writing a [[attestra/models.py#FindingObservation]] under the canonical finding ([[attestra/services.py#import_results]]). Post-import [[attestra/crossmerge.py#recompute]] links related rows with `merged_into_id` / `merge_rationale` and never deletes findings or observations; [[attestra/crossmerge.py#collapse]] annotates Sources for UI and Markdown. [[attestra/api.py#_finding_dict]] exposes `merged_into_id`, `merge_rationale`, `dedup_confidence`, `dedup_rationale`, `validation_status`, `tools_count`, and loaded-only `observations_count`. JSON export adds the same merge/validation keys on each finding; Markdown lists Sources plus merge rationales and folds member observations onto the primary.

Security context guards: [[attestra/finding_normalize.py#security_context_key]] / [[attestra/finding_normalize.py#path_context_bucket]] (`app`, `cdn-cgi`, `challenge`, `static`). Concept and CWE+path merges in [[attestra/crossmerge.py#match_reason]] require the same context; CVE stays host-level. Rationales include `@{bucket}` for concept/CWE links. [[attestra/crossmerge.py#explain_near_misses]] reports same-host+concept pairs that differ in context. Sibling expansions may populate [[attestra/finding_normalize.py#EXTRA_CONCEPT_RULES]]. See [[findings#Deduplication#Cross-tool deduplication]], [[findings#Deduplication#Cross-tool merge]]; doc `docs/WORLDCLASS_VAPT_PHASE6_NORMALIZE_DEDUP.md`.

## World-class remediation packs (Phase 7)

Concept-keyed fix packs so findings get accurate remediation instead of mismatched header text.

[[attestra/remediation/packs.py#REMEDIATION_PACKS]] covers HSTS/CSP/COEP/COOP/CORP/Permissions-Policy/X-Permitted-Cross-Domain-Policies, deprecated X-XSS-Protection, obsolete Expect-CT, CORS, SameSite cookies, weak TLS ciphers, IDOR, SQLi, and reflected XSS. Matching in [[attestra/remediation/match.py#pack_for_finding]] / [[attestra/remediation/match.py#resolve_concepts]] prefers crossmerge concepts and rejects CSP packs for Permissions-Policy, Expect-CT, COEP, COOP, CORP, and XPCD titles. [[attestra/remediation/match.py#remediation_for_finding]] exposes pack fields plus legacy `recommendation_text`. Library/API/report wiring: [[attestra/library/service.py#guidance_for_finding]], [[attestra/library/service.py#finding_api_fix_fields]], [[attestra/services.py#_apply_remediation_recommendation]], [[attestra/reports/render.py#_attach_remediation_packs]]. See [[findings#Remediation packs (Phase 7)]]; doc `docs/WORLDCLASS_VAPT_PHASE7_REMEDIATION.md`.

## World-class review corrections

Post-ENG1 Gemini review fixes for Expect-CT obsolescence, CSP directive consolidation, and related severity/remediation honesty.

[[attestra/finding_validation/classify.py#classify_observation]] marks Expect-CT informational (never Confirmed) with Chrome 107+ deprecation reasons. [[attestra/crossmerge.py#CONCEPT_RULES]] / packs use `header:expect-ct-deprecated` (not CSP). [[attestra/library/fix_snippets.py#rejects_csp_guidance_for_finding]] blocks CSP-only seed text for PP/Expect-CT/COEP/COOP/CORP/XPCD/CORS/HSTS. Import caps via [[attestra/finding_normalize.py#normalize_severity_for_import]] / [[attestra/finding_normalize.py#normalize_cwe_for_import]]. Fragmented CSP directive alerts consolidate under [[attestra/finding_normalize.py#CSP_WEAK_OR_INCOMPLETE]] / [[attestra/finding_normalize.py#CSP_CANONICAL_TITLE]] with checklist remediation (Turnstile/CDN note). Own-header v21 gap: [[findings#Review corrections#Own-header remediation not CSP]]. ZAP **10109** / **10112** notices and cache-family alerts on static Next.js / CDN paths are informational (never open Medium); see [[findings#Review corrections#ZAP notices and static cache]]. Doc `docs/WORLDCLASS_VAPT_REVIEW_CORRECTIONS.md`; tests [[tests#Review corrections (Expect-CT CSP HSTS)]], [[tests#Review corrections (ZAP notices and static cache)]], [[tests#v21 review gaps (header remediation)]].

## World-class report engine sections (Phase 8)

Technical report TOC and body completeness for professional VAPT deliverables.

[[attestra/reports/render.py#_tools_and_versions]] builds `tools_and_versions` from observations, scan runs, imports, and finding tools — recorded `tool_version` only, else “version not recorded” (never invented). [[attestra/reports/render.py#_retest_request_rows]] feeds `#retesting`. [[attestra/reports/render.py#_attach_finding_narrative_fields]] attaches validation label, reproduction steps, and CVSS version onto finding cards. Technical template adds `#tools-and-versions`, honesty `#testing-limitations` / `#assumptions`, explicit DRAFT QA placeholders on `#document-control` / `#sign-off`, and keeps Phase 4 `#security-testing-coverage`. Finding cards show validation, repro, root cause, impact, and remediation when data exists. Doc: `docs/WORLDCLASS_VAPT_PHASE8_REPORT_ENGINE.md`. Automated approval QA is [[architecture#World-class report QA (Phase 9)]]; ENG1 V21 regression is Phase 10.

## World-class report QA (Phase 9)

Automated sealed-report QA that blocks approval when critical data inconsistencies remain.

[[attestra/reports/qa/runner.py#run_report_qa]] / [[attestra/reports/qa/runner.py#assert_qa_allows_approval]] run data-level checks (finding counts, CVSS, evidence hashes, remediation CSP mismatch, coverage honesty, critical `coverage_zero_endpoints` / `all_findings_unvalidated`, checklist incomplete-as-passed, required anchors). Wired into [[attestra/reports/render.py#qa_approve]], [[attestra/reports/render.py#sign_report]], and legacy [[attestra/reports/render.py#approve_report]]; API `GET /api/reports/{rid}/qa`. See [[reports#World-class report QA (Phase 9)]]; doc `docs/WORLDCLASS_VAPT_PHASE9_REPORT_QA.md`. PDF visual QA deferred; ENG1 V21 regression is [[architecture#World-class ENG1 V21 regression (Phase 10)]].

## World-class ENG1 V21 regression (Phase 10)

Final world-class VA + PT phase: regression suite against ENG1 technical report v21 anchors from the master prompt.

Reuses Phases 2–9 classifiers, coverage honesty, grading, remediation packs, report narrative, and report QA — no second platform. Fifteen anchors (HSTS / Permissions-Policy / CORS cdn-cgi / CF cookies / weak cipher / site grade / remediation / informational-as-vuln / auth testing / IDOR-BOLA / limited XSS-SQLi / HTTP evidence / scan timestamps / evidence traceability / DRAFT approval metadata) are asserted in `tests/test_eng1_v21_regression.py` and documented in `docs/WORLDCLASS_VAPT_PHASE10_ENG1_V21.md`. Anchors 9–11 assert skipped/blocked/limited/deferred never become checklist Passed, coverage snapshots keep `scan_completion_is_not_security_coverage=True`, and limited PT probes stay blocked with honesty notes (QA `checklist_passed_incomplete`). Weak-cipher (F-10) depth: [[attestra/finding_validation/classify.py#_has_cipher_suite_evidence]] accepts IANA and OpenSSL suite tokens plus handshake proof (protocol versions alone stay needs_manual); [[attestra/grade.py]] skips `tls_weak_cipher` for informational / needs_manual without suites; [[attestra/importers/testssl.py#_cipher_name]] never invents suite names for TLS summary. Product wording remains security testing / VA + PT. There is no Phase 11 in the world-class prompt.

Three follow-on "make it genuine" gaps from an external critique of an ENG1-style report are closed in code (manual multi-role/state-changing testing itself stays a human task that code can only surface, never substitute): (1) real evidence — [[reports#Real evidence (proof of concept)]] derives reproduction steps from verified `http_pair` evidence instead of always repeating "Navigate to X / Reproduce with <tool> evidence attached", and states plainly when no manual PoC exists instead of implying one was reproduced; (2) missing manual work visibility — [[attestra/reports/qa/checks.py#check_authz_manual_testing_gap]] raises a QA warning (critical when `ATTESTRA_QA_AUTHZ_GAP_BLOCK` is set) whenever T04/T05/T06/T19/T20/T22/ROLEDIFF multi-role IDOR/BOLA or state-changing write probes were skipped/blocked, prompting a reviewer to confirm manual Admin/Standard-User/Tenant-B testing before sign-off; (3) review process — [[attestra/reports/qa/checks.py#check_background_scans_running]] is a critical gate that blocks QA approval/signing while any [[attestra/models.py#AutomatedTestExecution]] is still QUEUED/RUNNING ("let all background scans complete"), on top of the existing draft→submitted→qa_approved→signed four-eyes workflow ([[reports#Workflow]]); and [[attestra/reports/signoff.py#inject]] now also strips the sealed file's static background DRAFT watermark from the live `GET /reports/{rid}` view once actually signed (PDF/DOCX exports already did this; the sealed file on disk is unchanged either way).

## Remaining gaps plan (auth depth)

Follow-on backlog after world-class Phases 0–10: mid-scan auth, T20/T22 harvest reliability, depth catalogue, lab fixtures, and honest report coverage (plan PDF `ATTESTRA_GAP_IMPLEMENTATION_PLAN`).

Phase 0 locks Nov-6 classifiers and remediation matching with pure unit tests only ([[tests#test_finding_validation_classify.py]], [[tests#test_finding_validation_headers.py]], [[tests#test_remediation_match.py]]). Phase 4 adds controlled lab fixtures (WAF challenge, header conflict, session expiry) plus enriched JSON harvest/write/upload/SSRF routes on the vulnerable/secure mocks ([[tests#Lab fixtures and regression]]). Phase 1 mid-scan session guard is live ([[runner#Authenticated scan wiring#Mid-scan session guard]], [[tests#test_session_guard.py]]). Phase 2 shared ID harvest + write-body skip reasons are live ([[tests#Phase 2 ID harvest and write bodies]]). Phases 3a–3c deepen the catalogue: BIZ/ROLEDIFF, SSRF/UPLOAD, XSSDOM/XSSSTORE ([[tests#Phase 3a BIZ and ROLEDIFF]], [[tests#Phase 3b SSRF and upload]], [[tests#Phase 3c DOM stored XSS]]). Phase 5 technical-report deferred/skip/auth-loss section is live ([[attestra/reports/render.py#_automated_coverage_limitations_context]], [[reports#Generation]], [[tests#Phase 5 report coverage limitations]]).

## Observability

Prometheus metrics at `/metrics`, optional OpenTelemetry tracing for FastAPI and SQLAlchemy, and JSON logs for Loki.

[[attestra/observability.py#MetricsMiddleware]] counts requests by route template and records latency into [[attestra/observability.py#REGISTRY]], served by [[attestra/api.py#metrics]]. Anonymous `/metrics` is denied by default; scrapers must send `ATTESTRA_METRICS_TOKEN`, or operators may set `ATTESTRA_METRICS_ALLOW_ANON` for trusted networks, or use an admin session. [[attestra/observability.py#setup_otel]] activates only with `ATTESTRA_OTEL_ENABLED` and the `observability` extra. [[attestra/observability.py#configure_logging]] (API + worker) sets ``attestra`` to ``ATTESTRA_LOG_LEVEL`` so scanner stdout tees reach Docker logs; [[attestra/observability.py#JsonLogFormatter]] / [[attestra/observability.py#configure_json_logging]] activate when `ATTESTRA_LOG_JSON` is set. Grafana, Prometheus and Promtail stubs live in `deploy/observability/`.

## Added modules

Packages added after the core flow. Each one calls the shared services and records audit events.

- [[attestra/users/mongo_service.py]] (prod path) and [[attestra/users/service.py]]: admin invites, roles, password reset (emails `users.email` via branded [[attestra/users/mailer.py#send_link]]), and the `user set-password` CLI.
- [[attestra/library/service.py]]: findings library and tenant report templates; [[attestra/library/service.py#seed_defaults]] and [[attestra/library/service.py#import_template_entries]] (JSON/CSV via [[attestra/library/import_convert.py#convert_library_template]]) cover onboarding.
- [[attestra/proof/replay.py]]: redacted HTTP proof and in-scope replay for retests.
- [[attestra/trust/service.py]]: opt-in trust center for signed reports.
- [[attestra/webhooks/service.py]] and [[attestra/integrations/tickets.py]]: signed outbound webhooks and pluggable ticket sync (Jira, GitHub, ServiceNow, Azure DevOps); closed/done/resolved back-sync to `fixed` also requests a pending retest when none is open.
- [[attestra/alerts/service.py]]: tenant email alerts for new Critical/High findings, security header changes, and missed SLA (SMTP off by default).
- [[attestra/ai_narratives.py]]: AI draft text, off by default, used only after tester approval.
- [[attestra/tuning.py]]: per-tenant risk weights and suppression.
- [[attestra/runner/ownership.py]]: target ownership check by DNS TXT, well-known file, or owner confirmation for a private IP; [[attestra/runner/ownership.py#set_token]] reuses a token from another target.
- [[attestra/integrations/grc.py]]: optional GRC evidence push (Vanta/Drata/Sprinto webhook), off by default.
- [[attestra/reports/signoff.py]]: builds the sign-off banner ([[attestra/reports/signoff.py#banner_html]]) and adds it only to the viewed page ([[attestra/reports/signoff.py#inject]]); the sealed file is never changed.

## AI drafts

Optional narratives with multi-provider support; admin/lead UI settings and Fernet keys in Mongo; env bootstrap when unset.

[[attestra/ai_narratives.py]] and [[attestra/ai_providers.py]] cover ollama, openai, anthropic (Messages API), xai, openrouter, and openai-compatible. Per-tenant settings use [[attestra/ai_settings/service.py]] and `/settings/ai` (`ai.configure`). Pasted API keys are Fernet `api_key_enc` (never echoed). [[attestra/ai_narratives.py#get_provider]] reads live Mongo for a tenant, else env. Keys never appear in drafts, logs, or errors. Tester (or lead/admin) approval is required before any draft reaches a report. The AI drafts UI finding-picker lives in `/static/attestra.js` (`initAiDraftsPage`) because CSP `default-src 'self'` blocks inline classic scripts on `ai_drafts.html`: checkbox list `finding_ids` (not a native multi-select), Select all / Clear / Select needing writeup, and radio mode `per_finding` (one draft each via [[attestra/ai_narratives.py#draft_finding_narratives]]) or `combined` ([[attestra/ai_narratives.py#draft_combined_finding_writeup]], kind `finding_combined`). [[attestra/web/ai_routes.py#ui_drafts]] passes `approved_finding_ids` from [[attestra/ai_narratives.py#approved_for_report]] (`ai_narratives`) so `ai_drafts.html` highlights those rows (`ai-finding-approved`, In report badge, legend) while still allowing re-draft; `data-approved` drives Select needing writeup in JS. Finding writeups use VAPT headings Description / Impact / Likelihood / Recommendation ([[attestra/ai_narratives.py#FINDING_WRITEUP_SECTIONS]], [[attestra/ai_narratives.py#normalize_finding_writeup]]); reports render them via [[attestra/reports/labels.py#_ai_writeup_sections]] on finding cards and [[attestra/reports/labels.py#_ai_combined_writeup_blocks]] for approved combined sections ([[attestra/ai_narratives.py#approved_for_report]] exposes `ai_combined`). [[attestra/ai_providers.py#_anthropic_messages_url]] accepts a base URL with or without a trailing `/v1` so env values like `https://api.anthropic.com/v1` do not become `/v1/v1/messages`. [[attestra/web/ai_routes.py#ui_create]] / [[attestra/web/ai_routes.py#create_draft]] enqueue only (see [[architecture#AI drafts#Async generation runs]]); queue/validation errors flash or return 4xx/502 instead of a 500. [[attestra/ai_providers.py#_http_post]] includes a short upstream response body in HTTP error messages so Settings → AI misconfig (bad model, auth) is visible in the flash. [[attestra/ai_providers.py#AnthropicProvider#complete]] omits `temperature` because newer Claude models (e.g. `claude-sonnet-5`) reject it as deprecated; providers accept optional `max_tokens` and `timeout`. [[attestra/ai_narratives.py#draft_generation_budget]] scales output tokens (up to 16384) and HTTP read timeout (up to 600s) from finding count for combined writeups; single finding defaults to 120s. [[attestra/ai_providers.py#_http_post]] default timeout is 120s and maps read timeouts to a clear [[attestra/ai_providers.py#AIProviderError]]. Operator guide: `docs/AI_NARRATIVES.md` and README **AI Narratives**. Compose passes `ATTESTRA_AI_NARRATIVES` (default off); other `ATTESTRA_AI_*` load via optional `.env` `env_file`. Stock image deps suffice (no openai/anthropic SDKs for drafts).

### Approve all finding drafts

Bulk-approve every pending ``finding`` narrative on an engagement; executive and combined stay untouched.

[[attestra/ai_narratives.py#DraftStore#approve_all_findings]] sets status `approved` with the current text (no bulk edit). UI: **Approve all finding drafts** on the drafts list (`attestra/web/templates/ai_drafts.html`) posts to [[attestra/web/ai_routes.py#ui_approve_all_findings]]; JSON [[attestra/web/ai_routes.py#approve_all_finding_drafts]]. Both refuse with 409 / flash while an active [[architecture#AI drafts#Async generation runs]] run exists. Confirm dialog via `data-confirm`. Audit `ai_draft.approve_all_findings`.

### Async generation runs

Create enqueues an [[attestra/models.py#AiDraftRun]] (Mongo `ai_draft_runs`); a worker generates DraftStore rows so nginx never waits on Anthropic.

[[attestra/web/ai_routes.py#_enqueue]] / [[attestra/web/ai_routes.py#create_draft]] return HTTP **202** with a run payload (UI POST redirects with a queue message). Statuses: `QUEUED` → `RUNNING` → `COMPLETED` | `FAILED` | `CANCELLED` via [[attestra/ai_draft_runs/service.py#transition]]. Workers claim with [[attestra/ai_draft_runs/service.py#claim_queued_run]] and execute [[attestra/ai_draft_runs/runner.py#run_claimed]]; [[attestra/jobs/pool.py]] runs at most one `ai_draft` thread per worker process alongside scans/automated VAPT. Progress lives in `progress_json` (`done`/`total`/`draft_ids`/`errors`); the UI card `#ai_run_card` polls `GET /api/engagements/{eid}/ai-draft-runs` from `initAiDraftRunsPoll` in `/static/attestra.js`. One active (`QUEUED`/`RUNNING`) run per engagement; cancel via [[attestra/ai_draft_runs/service.py#request_cancel]]. Soft cap [[attestra/ai_draft_runs/service.py#MAX_PER_FINDING_IDS]] = 50 for `per_finding` (UI disables Queue and shows a hint when Select-all exceeds it). Stale RUNNING recovery runs in pool housekeeping. Migration `0008_ai_draft_runs`. Approve/reject of DraftStore rows is unchanged and still required before reports.

### AI narratives workflow

Testers create and approve drafts after findings exist; admin or lead configures the provider first.

1. Ensure Fernet key (`ATTESTRA_CREDENTIAL_FERNET_KEY`) so UI-pasted keys encrypt in Mongo.
2. Admin/lead: **More → AI provider** (`/settings/ai`, `ai.configure`) — enable, pick provider/model, paste key.
3. Collect findings (scan or import); false positives stay out of the picker.
4. Engagement **AI drafts** (`/engagements/{id}/ai-drafts`): queue executive summary or finding narratives (checkbox multi-select, per-finding or combined; max 50 per-finding per run); keep a worker up and watch the generation card.
5. Tester/lead/admin approve or reject finished drafts; only approved text reaches executive/technical reports via [[attestra/ai_narratives.py#approved_for_report]].
6. Env-only bootstrap needs recreate of api/worker; UI Mongo saves do not. Image/template/JS changes need `docker compose up -d --build api worker worker-2` so workers pick up the runner.

## GRC evidence push

[[attestra/integrations/grc.py#connector_from_env]] returns None until `ATTESTRA_GRC_BACKEND` is `vanta`, `drata`, `sprinto`, or `webhook` with HTTPS URL and secret. [[attestra/integrations/grc.py#push_signed_report]] POSTs signed report metadata (id, sha256, kind, signed_at, download hint) only; [[attestra/integrations/grc.py#safe_push_grc_report]] catches errors so signing is never broken.

## Authenticated website testing

Optional engagement workflow for authorized, authenticated security testing of in-scope web apps with secret references and coverage evidence.

Off by default (`ATTESTRA_AUTH_WEB_ENABLED` → [[attestra/config.py#AUTH_WEB_ENABLED]]). Caps and pacing: [[attestra/config.py#AUTH_WEB_MAX_ROUTES]], [[attestra/config.py#AUTH_WEB_MAX_DEPTH]], [[attestra/config.py#AUTH_WEB_MAX_DURATION_S]], [[attestra/config.py#AUTH_WEB_RATE_PER_HOST]], [[attestra/config.py#AUTH_WEB_CONCURRENCY]]. Test-account secrets use [[attestra/credentials/store.py]] (Fernet files + opaque `secret_ref`; `ATTESTRA_CREDENTIAL_FERNET_KEY`); [[attestra/models.py#AuthCredentialProfile]] stores metadata only. Profile CRUD/validate is [[attestra/auth_web/profiles.py]] with API [[attestra/auth_web/routes.py]] (`/api/auth-web/...`); [[attestra/auth_web/profiles.py#profile_dict]] never returns plaintext. [[attestra/auth_web/checklists.py#ensure_checklist]] seeds a built-in WSTG/ASVS subset into [[attestra/models.py#AuthChecklistItem]]; [[attestra/auth_web/checklists.py#update_checklist_item]] refuses `passed` when notes imply incomplete coverage (skipped/limited/not covered/blind/not tested) or when leaving `blocked` without evidence. [[attestra/auth_web/coverage.py#coverage_summary]] aggregates route/element/checklist/profile counts (`coverage_pct`, `exclusions_note`, `incomplete`) without treating skipped as passed; Phase 3 adds [[attestra/automated_vapt/coverage/snapshot.py#build_coverage_snapshot]] (see [[architecture#World-class PT coverage honesty (Phase 3)]]). Technical reports include the checklist via [[attestra/reports/render.py#_auth_web_report_context]] when rows exist or [[attestra/config.py#AUTH_WEB_ENABLED]] is on (seeds once if empty); HTML never embeds `secret_ref` or credentials. UI (gated by [[attestra/config.py#AUTH_WEB_ENABLED]]): target page Authentication card (`asset.html` `#authentication`) and `GET /engagements/{eid}/auth-coverage` (`engagement_auth_coverage.html` + `_auth_profiles_section.html` `#auth-profiles`); both POST to [[attestra/web/ui.py#ui_create_auth_profile]] (`secret` once, never echoed). [[attestra/web/ui.py#_auth_url]] / [[attestra/web/ui.py#_auth_anchor]] keep success/error flashes on the form card. Mutations require `auth_profile.manage`. Engagement subnav links when enabled. Crawl inventory uses [[attestra/auth_web/scope.py#CrawlScope]] / [[attestra/auth_web/crawl.py#crawl]] with [[attestra/auth_web/limits.py#CrawlLimits]]; forms via [[attestra/auth_web/forms.py#synthetic_value]]; role diffs via [[attestra/auth_web/roles.py#compare_roles]] (intrusive IDOR plans need an explicit flag gated by the scan gate). Multi-role access-control runs use [[attestra/auth_web/role_scan.py#run_role_comparison]] (feature flag + valid authorization + tenant check; pluggable fetcher or prebuilt snapshots; always `intrusive=False`; meaningful status/redirect/control diffs persist as findings with `tools=["auth_web_roles"]`, CWE-862, severity info/low; secrets via [[attestra/credentials/store.py#get_secret]] never enter finding text). Gated IDOR / request-tampering probes live in [[attestra/auth_web/tamper.py]] (see [[architecture#Phase 7 gated IDOR / request tampering]]). Crawl and form checks stay non-destructive unless the intrusive gate and signed authorization allow more. Screenshot capture uses [[attestra/proof/screenshot_redact.py#prepare_page_for_capture]] then [[attestra/proof/screenshot_redact.py#attach_redacted_screenshot]] (optional Pillow [[attestra/proof/screenshot_redact.py#redact_png_regions]]) before evidence hash/store. Auto-attach for findings with http(s) locations is [[attestra/proof/screenshots.py#capture_finding_screenshot]] (injected/registered `capture_fn` or provided PNG bytes; default registry empty so imports stay network-free). When [[attestra/config.py#AUTO_SCREENSHOT_ENABLED]] is on, the worker registers a Playwright `capture_fn` via [[attestra/proof/playwright_capture.py#try_register_auto_screenshot]] so classic scan/import findings get real screenshots without manual upload; non-http locations record N/A via [[attestra/services.py#record_screenshot_not_applicable]] instead of fabricating images. [[attestra/proof/capture.py#capture_from_import]] runs screenshot capture for any tool when a capture_fn is registered (HTTP pairs remain zap/nuclei/burp only). ZAP authenticated contexts are prepared by [[attestra/auth_web/zap_auth.py]] (form/header/cookie; ``sso_bootstrap`` blocked) and optionally wired into [[attestra/runner/scanners/zap.py#ZapAdapter]] via mounted ``.context`` files when [[attestra/config.py#AUTH_WEB_ENABLED]] is on — secrets never on argv (see [[runner#ZAP authentication]]). Local offline mock and setup notes live in `docs/AUTH_WEB_TESTING.md`.

## Elite local mock applications

Controlled secure and intentionally vulnerable FastAPI apps for Elite automated security-testing fixtures, isolated to local tests.

Phase-6-compatible secure smoke app: [[tests/fixtures/auth_web_mock_app.py#create_app]]. Elite pair: [[tests/automated_vapt/fixtures/mock_secure_app.py#create_secure_app]] and [[tests/automated_vapt/fixtures/mock_vulnerable_app.py#create_vulnerable_app]] with Account A/B, `proj-a`/`proj-b`, and Eng14 lab meetings (`meet-a`/`meet-b`). Both Elite apps expose `GET /__attestra_mock__` (`mode=secure|vulnerable`, `local_only=true`). Eng14 Sprint 1 adds HarmonyPM-shaped lab-only routes (`/api/admin/get-admin-details`, `/api/token/get-meeting-analytic-data/{id}`, `/api/projects/update-stakeholders`) as positive/negative controls — not Attestra product APIs. Gap map: `docs/ELITE_VAPT_GAP_ANALYSIS.md`; Eng14 audit: `docs/security/ENGAGEMENT_14_V7_GAP_AUDIT.md`.

## Elite automated security testing

Engagement-scoped orchestrator for approved automated security-test executions (off by default).

Flag: `ATTESTRA_AUTOMATED_VAPT_ENABLED` → [[attestra/config.py#AUTOMATED_VAPT_ENABLED]]. Rows: [[attestra/models.py#AutomatedTestExecution]] (migration `0034_automated_test_executions`). Statuses QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED via [[attestra/automated_vapt/core/execution_manager.py#transition]]. Create/run/cancel: [[attestra/automated_vapt/core/orchestrator.py#create_execution]], [[attestra/automated_vapt/core/orchestrator.py#run_execution]], [[attestra/automated_vapt/core/orchestrator.py#cancel_execution]]. Scope reuses [[attestra/auth_web/scope.py]] through [[attestra/automated_vapt/core/scope_validator.py#validate_target_url]]. Authorization guard: [[attestra/automated_vapt/core/authorization_guard.py#assert_engagement_ready]]. API under `/api/automated-vapt/...` ([[attestra/automated_vapt/routes.py]]). E3 implements `SCOPE_SMOKE`; other catalogue ids return DEFERRED until later Elite phases.

Upgrade (INT): every case is re-checked for readiness, gated by its response-class validity and the run validity, and intrusive cases are decided from the target asset environment — see [[run-validity-and-policy]]. Safe web/API probes: [[web-api-probes]]. Discovery, tenant strict mode and maintenance: [[attack-surface-and-platform]]. Intel feeds and report validity: [[intel-and-reporting]].

### Scope validation

Elite targets must pass auth_web crawl allowlist and SSRF checks before execution.

### Authorization guard

Feature flag, engagement.write, valid signed authorization, and testing window.

### Execution status

Finite status graph for automated test execution rows.

### Orchestrator

Queue and run approved test-case lists against an engagement asset.

### HTTP capture

HTTPX capture into [[attestra/proof/pair.py#HttpPair]] with redacted report pairs via [[attestra/automated_vapt/capture/http_capture.py#capture_request]]; request/response normalizers in [[attestra/automated_vapt/capture/request_parser.py#parse_request]] and [[attestra/automated_vapt/capture/response_parser.py#parse_response]]. Catalogue case `T01` is wired in the orchestrator.

### Browser capture

Playwright (when installed) or injectable ``capture_fn`` via [[attestra/automated_vapt/capture/browser_capture.py#capture_screenshot]]; DOM prep from [[attestra/proof/screenshot_redact.py#prepare_page_for_capture]]; catalogue case `T02`.

### Authz test modules

Elite authn/authz/session modules (`T03`–`T07`, `SESSION`) with ``finding_candidate`` → FINDING/PASSED.

Modules under [[attestra/automated_vapt/testing/idor_bola_tests.py]] and siblings cover authentication, BOLA/IDOR, roles, tenant isolation, and API disclosure. [[attestra/automated_vapt/testing/authentication_tests.py#run]] adds account-enumeration differentials and post-clear auth-state checks (no spraying). Horizontal/vertical helpers: [[attestra/automated_vapt/testing/privilege_escalation_tests.py#probe_horizontal_privilege]], [[attestra/automated_vapt/testing/privilege_escalation_tests.py#probe_vertical_privilege]]. Session: [[attestra/automated_vapt/testing/session_security_tests.py#run]]. Phase 3 category map: [[attestra/automated_vapt/testing/coverage_matrix.py#PHASE3_COVERAGE]].

### Safe non-destructive probes

World-Class Phase 3 safe canary modules for injection, XSS, and file traversal (catalogue ids `INJ` / `XSS` / `FILE`), plus header/CORS observation and authn/session expansions under [[architecture#Elite automated security testing#Authz test modules]].

[[attestra/automated_vapt/testing/injection_tests.py#run]] sends benign ``ATTSTRA_CANARY_*`` query values and flags only unencoded HTML reflection. [[attestra/automated_vapt/testing/xss_tests.py#run]] uses a quote-break canary with no stored writes. [[attestra/automated_vapt/testing/file_security_tests.py#run]] probes ``....//attestra-probe-not-a-file`` and requires [[attestra/automated_vapt/testing/file_security_tests.py#detect_sensitive_content]] proof. [[attestra/automated_vapt/testing/information_disclosure_tests.py#run]] adds observation-only security-header/CORS snapshots via [[attestra/automated_vapt/testing/information_disclosure_tests.py#observe_security_headers]] / [[attestra/automated_vapt/testing/information_disclosure_tests.py#observe_cors]]. Pure helpers: [[attestra/automated_vapt/testing/_reflection.py#detect_unencoded_reflection]], [[attestra/automated_vapt/testing/_reflection.py#reflected_unencoded_in_html]]. Coverage statuses: [[attestra/automated_vapt/testing/coverage_matrix.py#PHASE3_COVERAGE]]. Related API input replay remains catalogue ``T21``.

### Sink discovery

Shared helper so XSSSTORE and UPLOAD stop hardcoding only lab write paths on real targets.

[[attestra/automated_vapt/testing/sink_discovery.py#resolve_sinks]] reads `_capture_api_urls`, `_capture_urls`, `_js_api.endpoints_list`, and `_write_captures` / `_write_bodies`, matches comment/guestbook/feedback/message/post/review (stored) or upload/multipart/file/attachment (upload), caps at three sinks, and falls back to lab defaults when inventory is empty. Modules skip with `no_stored_xss_sink` / `no_upload_endpoint` when every candidate returns 404/405 — never PASSED. See [[tests#Engagement 14 Sprint 3 sinks]].

### Validation engine

[[attestra/automated_vapt/validation/vulnerability_validator.py#validate_result]] classifies CONFIRMED/POTENTIAL/NOT_VULNERABLE/INCONCLUSIVE/NEEDS_MANUAL_REVIEW without treating HTTP 200 alone as proof. FP heuristics: [[attestra/automated_vapt/validation/false_positive_checker.py#check_false_positive]].

### Evidence visuals

Two-panel HTTP PNG via [[attestra/automated_vapt/evidence/request_response_renderer.py#render_http_pair_png]]; annotation wraps [[attestra/evidence/annotate.py#annotate_png]]; screenshot association via [[attestra/automated_vapt/evidence/screenshot_manager.py#ScreenshotManager]].

### Evidence integrity

Redaction façade [[attestra/automated_vapt/evidence/evidence_redactor.py#redact_http_pair]]; SHA-256 manifest [[attestra/automated_vapt/evidence/evidence_hasher.py#EvidenceManifest]].

### Burp import

[[attestra/automated_vapt/integrations/burp_importer.py#import_burp_bytes]] reuses [[attestra/importers/burp.py]] and proof pair extraction.

### Finding integration

[[attestra/automated_vapt/integrations/attestra_findings.py#create_finding_from_validation]] creates findings for CONFIRMED/POTENTIAL with fingerprint dedup. [[attestra/automated_vapt/validation/false_positive_checker.py#check_false_positive]] must not treat a missing `response_body` as empty, or suppress when `finding_candidate` is set — else FINDING (POTENTIAL) never reaches the Findings tab.

### Finding evidence documents

When Elite documents a CONFIRMED/POTENTIAL finding, [[attestra/automated_vapt/integrations/attestra_findings.py#document_finding_evidence]] attaches `http_pair` evidence and PNG screenshots (browser captures plus two-panel HTTP visuals from [[attestra/automated_vapt/evidence/request_response_renderer.py#render_http_pair_png]]) via [[attestra/proof/store.py#attach_http_pair]] / [[attestra/proof/store.py#attach_screenshot]]. Technical HTML/PDF/DOCX reports embed those kinds automatically ([[reports#Generation]]).

### Subscription credits

[[attestra/automated_vapt/integrations/subscription_adapter.py#ensure_credit_for_execution]] charges one organization credit per Elite execution when `SUBSCRIPTION_SERVICE=ON`.

### Engagement UI

When enabled, the engagement page shows the Automated security testing card (queue, cancel, live history).

Queue form in `attestra/web/templates/engagement.html` posts to [[attestra/automated_vapt/routes.py]] UI create. Catalogue checkboxes include Select all / Clear (`#elite_cases_all` / `#elite_cases_none`) and a selected count. [[attestra/web/static/attestra.js]] shows `#elite_queue_error` and blocks submit when no cases are ticked, no target is chosen, or primary and secondary auth profiles match (avoids a silent `preventDefault` that made Queue look dead). History rows show `skip_reason` under Status and a real Detail from [[attestra/automated_vapt/evidence/run_evidence.py#case_rows]] (rewrites legacy "planner precondition missing" when `skip_reason` is present). When validation is CONFIRMED/POTENTIAL but create was blocked, the row shows `Not in Findings: …` from `finding_create_skipped` (FP gate or create rejected) instead of a silent missing F-link. Each history run has a **Worker log stream** panel (`details.av-live-log`) that live-tails ``DATA_DIR/raw/automated-{id}/live.log`` via [[attestra/web/static/attestra.js]] `initAutomatedLiveLogs` / `bindLiveLogPanel` (SSE preferred, JSON poll fallback) — same lines as ``docker compose logs -f worker`` for that Elite execution ([[runner#Scanner runs#Timeouts and output]]).

## Phase 7 gated IDOR / request tampering

Intrusive-only object-access probes that plan by default and execute only under the scan scope gate.

[[attestra/auth_web/tamper.py#assert_intrusive_allowed]] requires profile `active` or `intrusive`, then reuses [[attestra/runner/gate.py#policy_input]] / [[attestra/runner/policy.py#decide]] so `intrusive_allowed`, signed authorization environment, ownership, window, and rate limit all apply; refusals raise [[attestra/services.py#ServiceError]]. [[attestra/auth_web/tamper.py#plan_and_maybe_execute_probes]] always builds an [[attestra/auth_web/roles.py#IntrusiveProbePlan]] via [[attestra/auth_web/roles.py#plan_object_access_probes]] (`intrusive=True`). With `execute=False` (default) it returns the plan and never calls `fetch_fn`. With `execute=True` it asserts the gate, caps at five object IDs, paces GETs, stays same-origin to the asset, and never sends exploit payloads or state-changing methods. Results are dicts with `expected` / `observed` / `status` / `redacted`; a sensitive marker redacts the body and stops further probes. Optional synthetic [[attestra/models.py#Finding]] rows (CWE-639) carry confidence and remediation when `create_findings=True`.

### assert_intrusive_allowed

Profile and scope-policy gate before any intrusive IDOR execution.

### plan_and_maybe_execute_probes

Plan-always helper with optional bounded read-only GET execution.

