# Engagement #14 (v7) Gap Audit

Source-backed Stage A audit of Attestra against Engagement #14 v7 and the ShieldByte comparison. Inspected on branch `attestra-devops` (local tip recorded at audit start). Stage A + Sprints 1–5 Attestra-side complete (see `ENGAGEMENT_14_V7_REMEDIATION_REPORT.md`); EXTERNAL live validation (Cloudflare/DNS/firewall/customer + Eng15) still pending.

## Classification rules

| Status | Meaning |
|---|---|
| ALREADY IMPLEMENTED AND VERIFIED | Code + tests prove the behaviour on the live path |
| IMPLEMENTED BUT NOT FULLY VERIFIED | Present; tests thin or ops-dependent |
| PARTIALLY IMPLEMENTED | Live path exists with material depth/ops gaps |
| MISSING | Not present in product or scanner path |
| EXTERNAL INFRASTRUCTURE ACTION REQUIRED | Needs Cloudflare/LB/DNS/firewall/ops, not app-only |
| NOT APPLICABLE WITH EXPLANATION | Finding targets a non-Attestra product surface |

**Buckets used below**

- **Platform** — Attestra’s own APIs/auth/headers.
- **Scanner** — automated VA+PT modules that assess a customer target.
- **Target-app (HarmonyPM-style)** — endpoints named in Engagement #14 that are not Attestra product routes; customer must remediate; Attestra covers detection via scanners/fixtures.

HarmonyPM-style paths (`/api/admin/get-admin-details`, `/api/token/get-meeting-analytic-data/{id}`, `/api/projects/update-stakeholders`, `/user?q=`) appear only as scanner fixtures/examples under `tests/automated_vapt/`, not as Attestra product routes.

---

## Phase 2–3 — Sprint 1 security items

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| F-3 Admin BFLA (`GET /api/admin/get-admin-details`) | Target: N/A in product. Platform analogue: `attestra/subscriptions/routes.py` `_perm` / `_admin` on `/api/admin/*`; `attestra/auth/roles.py` `subscription.administer` → admin only. Scanner: `cross_identity_authz.run_function_level` (T19) | Platform admin routes use `Depends(_admin)` → 403 for non-admin. Sprint 1: `_perm` / `_ui_admin` call `record_denial` and set `attestra_permission`. Target path is customer-owned. | `tests/security/test_engagement14_sprint1_admin_authz.py`; billing/enforcement lead 403; authz matrix introspection now sees `/api/admin/*` | Target finding remains EXTERNAL (HarmonyPM). | Keep tests green; customer remediates target admin BFLA | P1 done (platform); target EXTERNAL | Platform: ALREADY IMPLEMENTED AND VERIFIED (Sprint 1 harden). Target: EXTERNAL. Scanner: ALREADY IMPLEMENTED AND VERIFIED (+ Eng14 mock fixtures) |
| F-5 Meeting analytics IDOR | No meeting-analytics product route. Platform object authz: `services.assert_engagement_access`, Mongo `require_tenant_access`, data_access getters (foreign → 404). Scanner T20: `idor_bola_tests`, `cross_identity_authz.run_object_level` | Tenant-scoped lookups; no existence leak | `tests/auth/test_tenant_isolation_routes.py`, `tests/security/test_server_authz_dto.py` cross-tenant 404, engagement session authz | No Attestra meeting API to fix | Keep tenant-scoped getters; Eng14 mock IDOR pattern for scanner | — | NOT APPLICABLE (no meeting API). Platform analogue: ALREADY IMPLEMENTED AND VERIFIED. Target: EXTERNAL |
| ShieldByte 4.1 Stakeholder function authz | No `update-stakeholders` product API. Scanner: T19 / body mutation | N/A product | Authz matrix + Elite authz tests | Target-only surface | Mock fixture + scanner proof | — | NOT APPLICABLE (product). Target: EXTERNAL. Scanner: ALREADY IMPLEMENTED AND VERIFIED |
| ShieldByte 4.2 Stakeholder email mass-assignment | `attestra/auth/dto_guard.py` `GuardedModel` / `PROTECTED_FIELDS`; subscription bodies `extra="forbid"` | Undeclared/protected fields dropped or 422 | `tests/security/test_server_authz_dto.py` §2.4 | No stakeholder email field on Attestra | Mock fixture for scanner; keep DTO guards | — | NOT APPLICABLE (product). Mass-assignment: ALREADY IMPLEMENTED AND VERIFIED. Target: EXTERNAL |
| ShieldByte 4.4 Refresh reuse after logout | `attestra/auth/session.py` (`revoke_refresh_token`, `_revoke_family`, `rotate_refresh`); `session_policy.py`; `web/ui.py` logout | Logout revokes access + refresh family in shared Mongo; reuse after rotation kills family | `tests/auth/test_session_refresh.py`, `tests/auth/test_session_lifecycle_security.py` | None material | Keep Mongo-backed sessions in multi-worker deploys | — | ALREADY IMPLEMENTED AND VERIFIED |
| F-4 `/user?q=` injection / redirect | No product `/user?q=`. Open redirect: `attestra/safe_redirect.py#safe_next_path` on login/logout `next` | Same-site relative paths only | `tests/test_vapt_csrf_redirect.py`; scanner `open_redirect_tests.py` | No Attestra `/user?q=` surface | None for product | — | NOT APPLICABLE (`/user?q=` absent). Open-redirect analogue: ALREADY IMPLEMENTED AND VERIFIED. Target: EXTERNAL |

---

## Phase 4 — Gap 1 Mutation testing

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| T22 object mutation | `automated_vapt/core/body_mutation.py`, `mutation_approval.py`, `production_safe_executor.py`, `intrusive_policy.py`; orchestrator `"T22"` | Default mutation off → SKIPPED; never DELETE; production needs four-eyes grant + restore | Strong mutation/approval/confidence suites | Depth needs harvested write templates + secondary role; coverage_matrix notes may be stale | Refresh matrix notes; improve write-body harvest | P2 | PARTIALLY IMPLEMENTED |
| XSSSTORE | `testing/xss_tests.py` `run_stored`; `sink_discovery.py`; flag default off | Sprint 3: discover comment/guestbook sinks from capture/JS/write bodies; lab default fallback; no sink → SKIPPED `no_stored_xss_sink` | `test_engagement14_sprint3_sinks.py`, phase3c | Real-app depth still needs harvested write templates | Keep discovery + cleanup gates | P1 | PARTIALLY IMPLEMENTED → discovery ALREADY IMPLEMENTED AND VERIFIED |
| SSRF | `testing/ssrf_tests.py` | Sprint 3: expand candidates from URL-param keys / inventory; metadata blocklist; `ATTESTRA_SSRF_CANARY_URL` | `test_engagement14_sprint3_ssrf_apipost.py`, phase3b | OOB canary may still be non-routable without operator callback host | Set canary URL for staging | P2 | PARTIALLY IMPLEMENTED → discovery ALREADY IMPLEMENTED AND VERIFIED |
| UPLOAD | `testing/file_upload_tests.py`; `sink_discovery.py` | Sprint 3: discover upload/multipart sinks; lab `/api/upload` fallback; no sink → SKIPPED | sprint3_sinks + phase3b | Marker-only; production still policy-forbidden | Keep marker + cleanup | P1 | PARTIALLY IMPLEMENTED → discovery ALREADY IMPLEMENTED AND VERIFIED |
| APIPOST | `testing/api_posture_tests.py` | Passive rate-limit/version; Sprint 3: `mutation_coverage: see_T22`; doc `ENGAGEMENT_14_APIPOST_VS_T22.md` | sprint3_ssrf_apipost + api_posture | Intentionally not a mutator | Use T22 for state-changing POST | P2 | ALREADY IMPLEMENTED AND VERIFIED (passive; mutation = T22) |

Defaults fail closed; denied mutation is SKIPPED/NOT_TESTED, never PASSED.

---

## Phase 4 — Gap 2 WAF / Cloudflare

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| Challenge detection & honesty | `response_classifier.py`; `waf_status.py`; orchestrator merge; `reports/run_validity.py` | Sprint 3: `_waf` populated from validity_samples (`by_host` / `by_module`); ordinary app 403 ≠ WAF; no challenge solver | `test_engagement14_sprint3_waf.py` + classifier tests | Same-run planner still seeds from prior run when available | Keep continuous merge | P1 | ALREADY IMPLEMENTED AND VERIFIED |
| Scanner allowlisting | `waf_status.py` resolve/apply; profile Extra Headers; create `scanner_allowlist_header`; env `ATTESTRA_SCANNER_ALLOWLIST_*` | Authorized header injection only; value never in result_json; doc `ENGAGEMENT_14_WAF_ALLOWLIST.md` | sprint3_waf | Cloudflare/WAF **rule** changes remain EXTERNAL | Ops configure IP/header allowlist at edge | P1 | ALREADY IMPLEMENTED AND VERIFIED (app); EXTERNAL (edge rules) |

---

## Phase 4 — Gap 3 Session lifecycle

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| WSTG-SESS-03/06/07/10 vs target | `testing/session_lifecycle.py`, `session_security_tests.py`; orchestrator SESSLIFE/SESSION | Lab: active rotation/logout. Sprint 2: `MODE_ACTIVE_SESSION` with disposable creds (`_lifecycle_disposable` / `lifecycle_auth_profile_id` / `ATTESTRA_SESSLIFE_ACTIVE`+secondary); cross-jar replay; primary engagement session untouched. Without disposable → passive INCONCLUSIVE | `test_engagement14_sprint2_sesslife.py`, session_lifecycle + gap_s2 | Idle/absolute timeouts still need controlled clock (always not_tested). Ops must supply disposable profile | Keep disposable profile configured for Eng15 | P1 | PARTIALLY IMPLEMENTED → active path ALREADY IMPLEMENTED AND VERIFIED when disposable configured |

Attestra portal logout revocation is platform Session 4.4 (verified), not customer-target SESSLIFE.

---

## Phase 4 — Gap 4 T06 / auth preconditions

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| T06 tenant isolation | `testing/tenant_isolation_tests.py`; secondary `SessionAuth` from orchestrator | Two profiles; Sprint 2: `no_tenant_markers` / clearer indistinct reasons; optional `expected_tenant_a`/`b`; QA `ATTESTRA_QA_AUTHZ_GAP_BLOCK` critical; T19 in authz gap set; runbook `ENGAGEMENT_14_T06_TENANT_PROFILES.md` | `test_engagement14_sprint2_t06.py`, engagement_session_authz | Ops must still supply Tenant-A/B profiles with markers | Enable QA block flag for Eng15 sign-off when multi-tenant claimed | P1 | PARTIALLY IMPLEMENTED → honesty/QA ALREADY IMPLEMENTED AND VERIFIED; ops-dependent for live PASS |
| Auth header / 401 lifecycle | `session_auth.py`, `response_classifier` AUTH_EXPIRED, `_ensure_session_for_case` | Inject allowlisted headers; mid-scan loss → BLOCKED `auth_lost`. Sprint 2: `auth_assurance` unguarded/midscan; opt-in `ATTESTRA_AUTH_MIDSCAN_REQUIRED` → NOT_TESTED `midscan_guard_required` | `test_engagement14_sprint2_auth_lifecycle.py`, session_guard | Default still allows unguarded continuation (compat); strict mode opt-in | Set `ATTESTRA_AUTH_MIDSCAN_REQUIRED=1` for Eng15 when verify URL available | P1 | ALREADY IMPLEMENTED AND VERIFIED (strict opt-in) |

---

## Phase 4 — Gap 5 Finding validation / dedup / reports

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| Lifecycle / validation | `finding_validation/review.py`, Elite `vulnerability_validator.py`, classify/reconcile | Dual vocab mapped; never CONFIRMED on degraded validity | gap_s3, E7/E11, run_validity | Elite uppercase names are not separate DB enums | Document mapping | P3 | ALREADY IMPLEMENTED AND VERIFIED |
| Cross-scanner dedup | `dedup.py`, `crossmerge.py`, `finding_normalize.py`, `reports/consolidate.py` | Exact + soft merge; context buckets; CSP unify | cross_tool_merge, zap_grouping, gap_s3, review_corrections | Nikto not in repo | Document N/A or add later | P2 | ALREADY IMPLEMENTED (ZAP/Nuclei/webcheck/testssl); Nikto N/A |
| TLS cipher grouping | crossmerge `tls:weak-cipher`; consolidate `report:tls-weak-cipher` | Sprint 4: same-tool fold like CSP; canonical “Weak TLS cipher suites offered”; TLS1.0/cert stay separate; members in `issues_covered` | `test_engagement14_sprint4_tls_consolidate.py` | — | Keep report-time only | P1 | ALREADY IMPLEMENTED AND VERIFIED |
| CAA dedup | `fingerprint.py` CAA_VARIANT / canonicalize | Shared dns-caa fingerprint | Sprint 4: restored `tests/test_caa_merge.py` (3 passed) | — | Keep green | P1 | ALREADY IMPLEMENTED AND VERIFIED |
| WAF/CDN report partition | `infrastructure.py`, `reports/render.py#_partition_infrastructure_findings` | CDN/challenge vs app headers | `test_gap6_infrastructure_report.py` | — | — | ALREADY IMPLEMENTED AND VERIFIED |

---

## Phase 4 — Gap 6 Retest / Engagement #15

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| Retest lifecycle + false-close | `attestra/retest.py`, `remediation/lifecycle.py`, `reports/signoff.py` | Request/finalize/signoff; FIXED only when reached + VALID; not_rediscovered never auto-closes | `test_retest_false_close.py`, outcomes, gap_s4; `test_engagement14_sprint4_retest_runbook.py` | Packaged “Engagement #15” UI/checklist thin | Runbook + thin retest engagement checklist | P2 | ALREADY IMPLEMENTED (primitives); Sprint 4: `docs/security/ENGAGEMENT_15_RETEST_RUNBOOK.md` + new-engagement hint |

---

## Phase 5 — Infrastructure / crypto / headers

Sprint 5 documented the operator EXTERNAL checklist in `docs/security/ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md` (Final report F). Edge/DNS/firewall/customer ticks and live Eng15 remain ops — not closed by app code.

| Report finding/gap | Existing file/module | Existing implementation | Test coverage | Actual deficiency | Required change | Priority | Status |
|---|---|---|---|---|---|---|---|
| TLS 1.0/1.1 / weak ciphers (F-1, F-6–F-31 class) | testssl importer, grade, cert_expiry | Detect/report only | gap_s5 perimeter; Sprint 5 checklist | Edge cipher profile is ops | TLS 1.2+ / remove 3DES/weak CBC at LB/CDN | P1 ops | EXTERNAL INFRASTRUCTURE ACTION REQUIRED (edge remediate); Sprint 5 checklist DOCUMENTED; check tooling in-repo |
| App CSP (F-2 class) | `api_security.py` APP_CSP | `script-src 'self'`; no unsafe-eval/inline scripts | `test_vapt_headers.py`, `test_api_security.py` | Report view keeps style unsafe-inline by design; target/HarmonyPM CSP is customer/edge | Keep app CSP; confirm deploy in checklist; customer remediates target CSP | P3 app / P1 target | ALREADY IMPLEMENTED AND VERIFIED (app); edge/target CSP EXTERNAL + checklist DOCUMENTED |
| security.txt (F-47) | `web/security_txt.py`; webcheck | Serves when `ATTESTRA_SECURITY_CONTACT` set | gap_s5; Sprint 5 checklist | Env + nginx/proxy may be unset in a given deploy | Set contact env; confirm proxy; curl-verify | P1 ops | IMPLEMENTED in-repo; Sprint 5 deploy confirmation checklist DOCUMENTED; enablement still EXTERNAL until ops sets env+proxy |
| Referrer-Policy (F-46) | Middleware `no-referrer`; webcheck grades targets | App hardened | header + perimeter tests | Target findings are customer; live deploy must still match | Confirm deploy headers in checklist | — | ALREADY IMPLEMENTED (app); confirm deploy in checklist |
| CAA / SPF / DANE / ports | webcheck DNS; ops docs | Check / inconclusive on lookup error | DNS/perimeter; Sprint 5 checklist | Publishing records + firewall changes EXTERNAL | Owner-approved CAA/SPF; DANE when DNSSEC feasible; firewall guidance (no unapproved prod change) | P1 ops | EXTERNAL INFRASTRUCTURE ACTION REQUIRED + checklist DOCUMENTED |

---

## Files / areas inspected (Stage A)

- `attestra/auth/` (session, roles, dto_guard, authz_audit, session_policy)
- `attestra/subscriptions/routes.py`, `attestra/api.py`, `attestra/api_security.py`
- `attestra/automated_vapt/testing/*`, `core/{body_mutation,mutation_approval,response_classifier,session_auth,cross_identity_authz}`
- `attestra/retest.py`, `finding_validation/*`, `dedup.py`, `crossmerge.py`, `reports/*`
- `attestra/web/security_txt.py`, `safe_redirect.py`
- Tests under `tests/auth/`, `tests/security/`, `tests/subscriptions/`, `tests/automated_vapt/`
- Prior docs: `docs/ai_security/SHIELDBYTE_GAP_CLOSURE_AUDIT.md`, `docs/ELITE_VAPT_GAP_ANALYSIS.md`, `docs/SECURITY_GAP_REMEDIATION_OPERATIONS.md`

## Baseline git (Phase 0)

- Branch: `attestra-devops` (tracking `origin/attestra-devops`, behind by 1 at audit start)
- Recent tip examples: `934be60`, `7dbd99c`, `cf264b0`
- Working tree: clean of Eng14 docs at audit start (`docs/security/` created for this deliverable)

## Sprint order reminder (post-audit)

1. **Sprint 1 (done):** platform admin `_perm` audit alignment + Eng14 regression + HarmonyPM-pattern mock fixtures.
2. **Sprint 2 (done):** T19/T20 Eng14 classification, T06 markers + QA gate, mid-scan required opt-in, active SESSLIFE disposable + orchestrator wire.
3. **Sprint 3 (done):** XSSSTORE/UPLOAD/SSRF sink discovery, APIPOST↔T22 clarification, WAF `_waf` + allowlist header.
4. **Sprint 4 (done):** TLS cipher report grouping, restore CAA merge tests, Eng15 retest runbook + new-engagement hint.
5. **Sprint 5 (done):** EXTERNAL checklists (TLS/CSP edge/DNS/ports) + confirm in-repo headers/security.txt deploy — `ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md`. Live EXTERNAL validation (ops ticks + Eng15) still pending.

Do not claim HarmonyPM F-3/F-5/4.1/4.2/F-4 fixed in Attestra product code: those endpoints are not Attestra routes.
