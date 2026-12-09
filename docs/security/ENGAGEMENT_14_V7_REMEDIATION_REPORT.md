# Engagement #14 (v7) Remediation Report

Living implementation summary. Stage A audit + Sprints 1–5 Attestra-side complete; EXTERNAL live validation (edge/DNS/firewall/customer + Eng15) still required.

## Final report B — Implementation summary (Sprint 1)

| Change | Why | How | Reused |
|---|---|---|---|
| Subscription `_perm` / `_ui_admin` denial audit | F-3 platform hardening: admin denials must match `api.require` audit + matrix introspection | `record_denial` before 403; `dep.attestra_permission`; `Depends(_api_principal)` | `attestra.auth.authz_audit.record_denial`, `api.require` pattern |
| Eng14 admin authz regression tests | Prove anonymous / non-admin / admin / forged-role / no metric leak on `/api/admin/plans` | Direct FastAPI TestClient + principal overrides | `tests/security/test_server_authz_dto.py` patterns |
| HarmonyPM-shaped mock routes | Scanner proof for F-3/F-5/SB 4.1–4.2 without adding product APIs | Lab-only routes on vulnerable/secure Elite mocks + MEETINGS fixtures | `mock_vulnerable_app` / `mock_secure_app` / `_common` |
| Target-pattern tests | Offline positive/negative controls + T19/T20 engagement-mode checks | httpx/ASGI + `authorization_tests` / `idor_bola_tests` | Existing Elite authz modules |
| Gap audit document | Stage A required matrix | Source-backed status per finding | Prior ShieldByte/Elite gap docs |

**Not claimed fixed in Attestra product code:** HarmonyPM `get-admin-details`, meeting-analytics IDOR, `update-stakeholders`, `/user?q=` — those endpoints are not Attestra routes (EXTERNAL / customer remediation). Platform analogues (admin `/api/admin/*`, tenant object authz, DTO guards, refresh logout, safe redirect) were already present; Sprint 1 hardened admin denial audit and added regression + scanner fixtures.

## Final report C — File changes (Sprint 1)

### Modified
- `attestra/subscriptions/routes.py`
- `lat.md/architecture.md`
- `lat.md/subscriptions.md`
- `lat.md/tests.md`
- `tests/automated_vapt/fixtures/_common.py`
- `tests/automated_vapt/fixtures/mock_secure_app.py`
- `tests/automated_vapt/fixtures/mock_vulnerable_app.py`

### New
- `docs/security/ENGAGEMENT_14_V7_GAP_AUDIT.md`
- `docs/security/ENGAGEMENT_14_V7_REMEDIATION_REPORT.md` (this file)
- `tests/security/test_engagement14_sprint1_admin_authz.py`
- `tests/automated_vapt/test_engagement14_sprint1_target_patterns.py`

### Deleted
- None

## Final report D — Test results (Sprint 1)

Command:

```text
python -m pytest tests/security/test_engagement14_sprint1_admin_authz.py tests/automated_vapt/test_engagement14_sprint1_target_patterns.py -q --tb=line
```

| Test category | Executed | Passed | Failed | Skipped | Blocked |
|---|---:|---:|---:|---:|---:|
| Eng14 Sprint 1 focused | 22 | 22 | 0 | 0 | 0 |

`lat check`: 20 pre-existing broken-link errors (compose/templates/static/`runner#Scan execution record`); none introduced by Sprint 1.

## Final report E — Gap closure matrix (Sprint 1 slice)

| Item | Status after Sprint 1 |
|---|---|
| F-3 Attestra `/api/admin/*` BFLA | FIXED AND TESTED (audit + introspection harden) |
| F-3 HarmonyPM `get-admin-details` | EXTERNAL INFRASTRUCTURE / customer app; scanner fixture COVERED |
| F-5 Meeting analytics IDOR (product) | NOT APPLICABLE; scanner fixture COVERED |
| SB 4.1/4.2 Stakeholders (product) | NOT APPLICABLE; scanner fixture COVERED |
| SB 4.4 Refresh after logout | FIXED AND TESTED (pre-existing; not reworked) |
| F-4 `/user?q=` | NOT APPLICABLE; open-redirect analogue FIXED AND TESTED (pre-existing) |
| Gaps 1–6 / Phase 5 | Deferred to later sprints |

## Sprint 2 — Authenticated testing

### Implementation summary

| Change | Why | How | Reused |
|---|---|---|---|
| Active SESSLIFE (`MODE_ACTIVE_SESSION`) | Engagement was passive-only; need logout/rotation/replay without killing the scan session | Disposable creds via `_lifecycle_disposable`; fresh jar + cross-jar replay | Lab assess_rotation / assess_logout |
| Orchestrator disposable wire | Profile-driven active lifecycle | `lifecycle_auth_profile_id` or `ATTESTRA_SESSLIFE_ACTIVE`+secondary | profiles + credentials store |
| Mid-scan required (opt-in) | Unguarded sessions could silently continue | `ATTESTRA_AUTH_MIDSCAN_REQUIRED` → NOT_TESTED; `auth_assurance` in public() | ensure_alive / session_guard |
| T06 marker honesty + expected tenants | Eng14 inconclusive without distinguishable tenants | `no_tenant_markers` / expected_tenant_a/b | compare_identities |
| QA authz gap hard block | Sign-off could ignore skipped T06/T19/T20 | `ATTESTRA_QA_AUTHZ_GAP_BLOCK` → critical; T19 in probe set | check_authz_manual_testing_gap |
| T19/T20 Eng14 classification | Admin/meeting/stakeholder paths must be privileged/object-level | classify_function / is_object_level_url / sensitive_write | cross_identity_authz |

### File changes (Sprint 2)

**Modified:** `session_lifecycle.py`, `tenant_isolation_tests.py`, `session_auth.py`, `orchestrator.py`, `cross_identity_authz.py`, `routes.py`, `reports/qa/checks.py`, lat docs.

**New:** `docs/security/ENGAGEMENT_14_T06_TENANT_PROFILES.md`, `tests/automated_vapt/test_engagement14_sprint2_{sesslife,t06,auth_lifecycle}.py`.

### Test results (Sprint 2)

```text
python -m pytest tests/automated_vapt/test_engagement14_sprint2_sesslife.py \
  tests/automated_vapt/test_engagement14_sprint2_t06.py \
  tests/automated_vapt/test_engagement14_sprint2_auth_lifecycle.py \
  tests/automated_vapt/test_session_lifecycle.py -q --tb=line
```

| Test category | Executed | Passed | Failed | Skipped | Blocked |
|---|---:|---:|---:|---:|---:|
| Eng14 Sprint 2 focused (+ session_lifecycle) | 39 | 39 | 0 | 0 | 0 |

### Env flags (Sprint 2)

| Flag | Default | Effect |
|---|---|---|
| `ATTESTRA_AUTH_MIDSCAN_REQUIRED` | off | No mid-scan guard → session-dependent cases NOT_TESTED |
| `ATTESTRA_SESSLIFE_ACTIVE` | off | Secondary profile → SESSLIFE disposable source |
| `ATTESTRA_QA_AUTHZ_GAP_BLOCK` | off | Authz probe gaps → critical (blocks sign-off) |

### Gap closure (Sprint 2 slice)

| Item | Status after Sprint 2 |
|---|---|
| T19/T20 Eng14 path classification | FIXED AND TESTED |
| T06 marker honesty + expected tenants | FIXED AND TESTED (ops still supply profiles) |
| QA authz gap optional hard block | FIXED AND TESTED |
| Mid-scan unguarded silent continue | FIXED AND TESTED (strict opt-in) |
| Active SESSLIFE + multi-jar replay | FIXED AND TESTED when disposable configured |
| Idle/absolute timeout active tests | NOT IMPLEMENTED (needs controlled clock) |
| Gaps 1/2/5/6 / Phase 5 | NOT IMPLEMENTED (Sprints 3–5) |

## Sprint 3 — Safe mutation sinks + WAF

### Implementation summary

| Change | Why | How | Reused |
|---|---|---|---|
| Sink discovery (`sink_discovery.py`) | XSSSTORE/UPLOAD were lab-path-only | Discover from capture/JS/write bodies; lab fallback; no sink → SKIPPED | intrusive_policy, write_body_capture fields |
| SSRF candidate expansion | Missed URL-param fetchers without "fetch" in path | Query-key + inventory discovery; metadata blocklist kept | existing canary + `ATTESTRA_SSRF_CANARY_URL` |
| APIPOST ↔ T22 clarification | Eng14 listed APIPOST under mutation | Keep APIPOST passive; `mutation_coverage: see_T22`; doc | T22 body_mutation |
| `_waf` status object | Planner read never written | `waf_status.merge_case_into_waf` after each case; by_host/by_module | response_classifier classes |
| Scanner allowlist header | Authorized testing without evasion | Extra Headers / env / create field; value never in results; infra doc | SessionAuth non_auth_headers |

### File changes (Sprint 3)

**New:** `sink_discovery.py`, `waf_status.py`, `ENGAGEMENT_14_APIPOST_VS_T22.md`, `ENGAGEMENT_14_WAF_ALLOWLIST.md`, `test_engagement14_sprint3_{sinks,ssrf_apipost,waf}.py`.

**Modified:** `xss_tests.py`, `file_upload_tests.py`, `ssrf_tests.py`, `api_posture_tests.py`, `coverage_matrix.py`, `test_registry.py`, `orchestrator.py`, `routes.py`, lat docs.

### Test results (Sprint 3)

```text
python -m pytest tests/automated_vapt/test_engagement14_sprint3_sinks.py \
  tests/automated_vapt/test_engagement14_sprint3_ssrf_apipost.py \
  tests/automated_vapt/test_engagement14_sprint3_waf.py -q --tb=line
```

| Test category | Executed | Passed | Failed | Skipped | Blocked |
|---|---:|---:|---:|---:|---:|
| Eng14 Sprint 3 focused | 26 | 26 | 0 | 0 | 0 |

### Gap closure (Sprint 3 slice)

| Item | Status after Sprint 3 |
|---|---|
| XSSSTORE/UPLOAD sink discovery | FIXED AND TESTED |
| SSRF fetcher discovery expansion | FIXED AND TESTED |
| APIPOST vs T22 mutation ownership | FIXED AND TESTED (docs + observation) |
| WAF `_waf` populate + per-host/module | FIXED AND TESTED |
| Authorized scanner allowlist header | FIXED AND TESTED (app); edge rules EXTERNAL |
| Challenge auto-solve / evasion | NOT APPLICABLE (deliberately not implemented) |
| Gaps 5–6 / Phase 5 / Eng15 runbook | Deferred to Sprint 4–5 |

## Sprint 4 — Finding quality + Eng15 retest packaging

### Implementation summary

| Change | Why | How | Reused |
|---|---|---|---|
| `report:tls-weak-cipher` consolidate | Multi-cipher testssl rows inflated report cards | Same-tool fold like CSP; preserve `issues_covered` | crossmerge `tls:weak-cipher` |
| Restore `tests/test_caa_merge.py` | R15 regression source missing (pyc-only) | Reconstruct from lat + pyc | fingerprint CAA_VARIANT / legacy adopt |
| Eng15 retest runbook | Phase 9 deliverable; packaged workflow was thin | Operator runbook mapped to `retest.py` OUTCOMES + false-close | existing request/finalize/signoff |
| New-engagement hint | Clarify retest type is historical-only | Hint under type select → finding-level retest + report kind | `new_engagement.html` |

### Test results (Sprint 4)

```text
python -m pytest tests/test_engagement14_sprint4_tls_consolidate.py \
  tests/test_caa_merge.py tests/test_engagement14_sprint4_retest_runbook.py -q --tb=line
```

| Test category | Executed | Passed | Failed | Skipped | Blocked |
|---|---:|---:|---:|---:|---:|
| Eng14 Sprint 4 focused | 10 | 10 | 0 | 0 | 0 |

### Gap closure (Sprint 4 slice)

| Item | Status after Sprint 4 |
|---|---|
| TLS weak-cipher report grouping | FIXED AND TESTED |
| CAA cross-tool merge regression tests | FIXED AND TESTED |
| Eng15 retest runbook | FIXED AND DOCUMENTED |
| Finding validation / dedup / WAF artifact partition | Already verified earlier sprints |
| Phase 5 EXTERNAL TLS/DNS/firewall | Deferred to Sprint 5 checklist (ops still must remediate edge) |

## Sprint 5 — External deployment checklist + security.txt deploy confirmation

### Implementation summary

| Change | Why | How | Reused |
|---|---|---|---|
| Final report F EXTERNAL checklist | Eng14 Phase 5 items need ops ownership, not app-only “fixes” | New operator checklist with ownership columns, verify commands, checkboxes | `SECURITY_GAP_REMEDIATION_OPERATIONS.md` §§7–11; `lat.md/perimeter-and-supply-chain.md` |
| Cloudflare / WAF section | Edge allowlist without challenge evasion | Link + tick boxes → `ENGAGEMENT_14_WAF_ALLOWLIST.md` | Sprint 3 WAF app support |
| TLS / LB / cipher / ports | F-1 / F-6–F-31 class remain EXTERNAL | openssl / testssl examples; no prod firewall change without approval | testssl importer + gap_s5 |
| CAA / SPF / DANE | DNS publishing is owner-gated | Explicit “never invent CAs”; SPF inspect-before-`-all`; DANE optional | webcheck DNS |
| security.txt deploy confirm | In-repo route needs env + proxy | `ATTESTRA_SECURITY_CONTACT` + `/.well-known/` proxy; curl verify | `web/security_txt.py`, compose/env |
| In-repo headers confirm | `APP_CSP` / `Referrer-Policy: no-referrer` already in app | Live curl header checks vs `api_security.py` | `SecurityHeadersMiddleware` |
| Target CSP vs Attestra CSP | HarmonyPM F-2 paths are customer/edge | Document Attestra `APP_CSP` is product-only | Phase 5 audit |
| Eng15 staging pointer | Controlled retest still open | Link `ENGAGEMENT_15_RETEST_RUNBOOK.md` + staging tenant ticks | Sprint 4 runbook |

**Explicit:** Do not claim Cloudflare, LB, DNS, firewall, or customer HarmonyPM remediations completed by writing application code or this checklist alone.

### File changes (Sprint 5)

**New:** `docs/security/ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md`

**Modified:** `docs/security/ENGAGEMENT_14_V7_GAP_AUDIT.md` (Phase 5 + sprint order item 5), `docs/security/ENGAGEMENT_14_V7_REMEDIATION_REPORT.md` (this section).

**Not modified (by design):** product Python, templates, lat.md, Cloudflare/LB/DNS/firewall configs.

### Test results (Sprint 5)

```text
python -m pytest tests/test_engagement14_sprint5_external.py -q --tb=line
```

| Test category | Executed | Passed | Failed | Skipped | Blocked |
|---|---:|---:|---:|---:|---:|
| Eng14 Sprint 5 focused (`test_engagement14_sprint5_external.py`) | 5 | 5 | 0 | 0 | 0 |

Offline perimeter / header regressions remain covered by existing `tests/test_gap_s5_perimeter.py`, `tests/test_vapt_headers.py`, and related suites; they do not prove live EXTERNAL edge changes.

### Gap closure (Sprint 5 slice)

| Item | Status after Sprint 5 |
|---|---|
| EXTERNAL deployment checklist (Final report F) | DOCUMENTED |
| TLS / weak ciphers edge remediate | EXTERNAL INFRASTRUCTURE ACTION REQUIRED (checklist DOCUMENTED; check tooling in-repo) |
| Attestra app CSP / Referrer-Policy | ALREADY IMPLEMENTED AND VERIFIED (app); deploy confirm in checklist |
| Target / HarmonyPM CSP (F-2 class) | EXTERNAL (customer/edge); checklist DOCUMENTED |
| security.txt in-repo | IMPLEMENTED; deploy env+proxy confirmation checklist DOCUMENTED; enablement EXTERNAL until ops ticks |
| CAA / SPF / DANE / ports | EXTERNAL + checklist DOCUMENTED |
| Cloudflare WAF allowlist rules | EXTERNAL (app allowlist path already Sprint 3); checklist links WAF doc |
| Live Eng15 / staging validation | NOT COMPLETE (ops + authorization) |

### Final report F — pointer

Operator EXTERNAL checklist: [`ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md`](ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md).

## Final report G — Readiness decision

**4. READY FOR PRODUCTION REVIEW — EXTERNAL VALIDATION STILL REQUIRED** — Attestra Sprints 1–5 product/docs complete; Cloudflare/DNS/firewall/customer remediations and live authorized Eng15 retest remain open. **Not** production-ready.

Sprints 1–5 closed platform admin audit, authenticated-testing depth, mutation sink discovery, WAF app support, TLS/CAA report accuracy, Eng15 retest packaging, and EXTERNAL operator checklists (including security.txt deploy confirmation steps). Do not declare production-ready or Eng15 complete without ops ticks on the EXTERNAL checklist and authorized retest evidence.

## Unfinished work (next)

No further Attestra product sprints planned for Eng14 v7 unless gaps appear. Remaining work is EXTERNAL / ops:

1. Ops ticks on `ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md` (Cloudflare/WAF, TLS terminator, firewall with approval, owner-approved CAA/SPF, optional DANE, security.txt env+proxy, live header confirm, customer target CSP)
2. Controlled staging tenant + credentials
3. Authorized Engagement #15 retest per `ENGAGEMENT_15_RETEST_RUNBOOK.md`

### Sprint 4 deliverables

| Item | Status |
|---|---|
| `report:tls-weak-cipher` in `consolidate.py` | FIXED AND TESTED |
| `tests/test_caa_merge.py` restored | FIXED AND TESTED |
| `docs/security/ENGAGEMENT_15_RETEST_RUNBOOK.md` | FIXED AND DOCUMENTED |
| New-engagement retest hint | IMPLEMENTED (UI copy) |

### Sprint 5 deliverables

| Item | Status |
|---|---|
| `docs/security/ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md` | DOCUMENTED |
| `tests/test_engagement14_sprint5_external.py` | FIXED AND TESTED (5 passed) |
| Phase 5 gap-audit statuses + Sprint 5 done marker | UPDATED |
| Final report F pointer + readiness G = option 4 | UPDATED |
| Live Cloudflare/DNS/firewall/customer remediations | EXTERNAL — not claimed done |
