# Engagement #15 — Formal retest runbook (Engagement #14 findings)

Operator runbook for verifying remediation of Engagement #14 (v7) findings as a
formal retest cycle (**Engagement #15**), or any equivalent retest of Attestra /
ShieldByte / Elite findings. Use finding-level retest primitives already in the
product; do not invent engagement-type APIs that do not exist.

**Related docs**

- [`ENGAGEMENT_14_V7_GAP_AUDIT.md`](ENGAGEMENT_14_V7_GAP_AUDIT.md) — Stage A matrix (Phase 4 retest gap)
- [`ENGAGEMENT_14_V7_REMEDIATION_REPORT.md`](ENGAGEMENT_14_V7_REMEDIATION_REPORT.md) — what Sprints 1–3 closed
- [`ENGAGEMENT_14_WAF_ALLOWLIST.md`](ENGAGEMENT_14_WAF_ALLOWLIST.md) — authorized scanner allowlist (no challenge evasion)
- [`ENGAGEMENT_14_T06_TENANT_PROFILES.md`](ENGAGEMENT_14_T06_TENANT_PROFILES.md) — two-tenant T06 setup
- [`ENGAGEMENT_14_APIPOST_VS_T22.md`](ENGAGEMENT_14_APIPOST_VS_T22.md) — mutation ownership (T22, not APIPOST)
- Repo: `docs/PROOF_AND_REPLAY.md` — proof attach / replay / confirm API

**Code anchors (do not invent beyond these)**

| Concern | Module / symbol |
|---|---|
| Explicit outcomes + false-close | `attestra/retest.py` (`OUTCOMES`, `decide_outcome`, `can_close`, `request_retest`, `finalize_retest`, `cancel_retest`) |
| Report vocabulary + four-eyes | `attestra/remediation/lifecycle.py` (`REPORT_OUTCOMES`, `report_outcome`, `signoff_retest`, `flag_not_rediscovered_safely`) |
| Engagement types | `attestra/models.py` (`ENGAGEMENT_TYPES`, `NEW_ENGAGEMENT_TYPES`) |
| Report kind `retest` | `attestra/reports/render.py` (`KINDS`), template `retest.html.j2` |
| Client request | `POST /portal/engagements/{eid}/findings/{fid}/retest` → `request_retest` |
| Staff proof path | `POST /api/findings/{fid}/proof/replay` + `POST /api/proof/replays/{rid}/confirm` (`retest.manage`) |
| Sign-off QA gates | `attestra/reports/qa/signoff_gate.py` (`check_gate_retests`) |

---

## 1. Preconditions (before any re-scan)

Complete **all** of the following on the engagement that will hold retest evidence
(usually Engagement #14 in place, or a new VA / PT / VA+PT named for Eng #15 — see §2).

1. **Signed authorization** — Valid `Authorization` row covering the retest window,
   targets, and environment. When `ATTESTRA_SIGNED_AUTHORIZATION_REQUIRED` (or
   equivalent config) is on, scans and proof replay refuse unauthorized hosts.
2. **Ownership** — Assets in scope have ownership verification / confirmation
   (`asset.ownership_verified` / `asset.ownership_confirmed` audit events) where
   policy requires it. Do not retest hosts the client has not proven.
3. **Scope** — Retest assets and URLs match the authorized engagement scope. Proof
   replay pins DNS and refuses out-of-scope URLs.
4. **Disposable / secondary profiles** — For authz and session depth:
   - Secondary tenant profile for T06 (see T06 runbook).
   - Disposable lifecycle profile (`lifecycle_auth_profile_id`) or
     `ATTESTRA_SESSLIFE_ACTIVE=1` with a ready secondary for SESSLIFE active mode.
5. **WAF allowlist** — Edge allowlist + optional app header configured per
   [`ENGAGEMENT_14_WAF_ALLOWLIST.md`](ENGAGEMENT_14_WAF_ALLOWLIST.md). Challenges and
   WAF blocks stay `BLOCKED` / `INCONCLUSIVE`; **never** treat challenge loss as a
   clean fix.
6. **Mutation flags off unless approved** — T22 / intrusive body mutation stay
   disabled by default. Enable only with documented four-eyes grant and restore
   plan (`mutation_approval` / intrusive policy). APIPOST remains passive; state
   change belongs to T22 (see APIPOST vs T22 doc).
7. **Entitlement** — Plan includes `retest.request` (portal + `request_retest`).
   Staff proof replay/confirm needs `retest.manage`.

Do **not** put passwords, allowlist secrets, or session cookies in this runbook,
tickets, or report notes.

---

## 2. Create / bind the retest engagement (how Attestra models this today)

### 2.1 What exists

| Concept | Reality in code |
|---|---|
| `ENGAGEMENT_TYPES` | `va`, `pt`, `vapt`, `retest`, `continuous` |
| **New creates** | Only `NEW_ENGAGEMENT_TYPES`: `va`, `pt`, `vapt`. `POST /api/engagements` with `type=retest` is **rejected** (409). Historical `retest` / `continuous` rows remain **readable**. |
| Finding retest rows | `Retest` linked to a **finding** (and optional `scan_run_id`) on that finding’s engagement |
| Report kind | `kind=retest` in `KINDS` — remediation verification report; does **not** overwrite historical evidence |
| Portal | Client can **request** retest on `validated` / `fixed` findings |
| Staff finalize path (HTTP) | Proof **replay** + **confirm** (creates/finalizes `Retest` via `finalize_retest`) |
| Four-eyes | `lifecycle.signoff_retest` (service; permission `report.approve`; not the same actor as finalizer unless admin) |

There is **no** parent-engagement FK or “create Engagement #15 as type=retest”
API. Packaging “Engagement #15” is an **operator process** on top of these
primitives.

### 2.2 Recommended packaging for Eng #15

**Option A — Retest in place on Engagement #14 (preferred for continuity)**

1. Keep Eng #14 as the system of record for original findings and evidence.
2. Client or staff requests retests on each remediated finding.
3. Run authorized re-scans / proof replays on Eng #14; link `scan_run_id` when
   finalizing.
4. Generate report kind **`retest`** on Eng #14 (title/notes: “Engagement #15
   retest of Engagement #14”).

**Option B — New engagement named for the retest cycle**

1. Create a **new** engagement with type `vapt` (or `pt` / `va`) — **not**
   `retest`.
2. Name / notes clearly: e.g. `Engagement #15 — Retest of Engagement #14 (v7)`.
3. Copy authorized scope, frameworks, auth profiles, and WAF Extra Headers.
4. Re-validate findings that still need verification **on this engagement** only
   if you import/recreate them there; otherwise prefer Option A so original
   finding IDs and evidence stay linked.
5. Generate report kind **`retest`** on the engagement that holds the `Retest`
   rows.

**Do not** claim a new engagement “is type retest” in the UI dropdown — that
type is historical-only.

### 2.3 Request / finalize APIs (actual)

| Step | How |
|---|---|
| Request (client) | Portal form → `POST /portal/.../findings/{fid}/retest` with required note → `retest.request_retest` (status must be `validated` or `fixed`) |
| Request (staff / tickets) | `attestra.retest.request_retest(s, finding_id, …)` (feature `retest.request`); ticket close may auto-ensure an open retest |
| Replay evidence | `POST /api/findings/{fid}/proof/replay` (`retest.manage`) |
| Finalize via confirm | `POST /api/proof/replays/{rid}/confirm` with `fixed` \| `still_open` \| `inconclusive` → `finalize_retest` |
| Finalize / cancel (service) | `finalize_retest` / `cancel_retest` (tests, internal callers, CLI-adjacent flows) |
| Four-eyes sign-off | `lifecycle.signoff_retest(s, retest_id, actor=…, role=…)` — finalized, not cancelled; reviewer ≠ finalizer unless admin |

Legacy confirm results map: `fixed` → `confirmed_fixed`, `still_open` →
`still_present`, `inconclusive` → `inconclusive`. Explicit outcomes in
`OUTCOMES` are also accepted by `finalize_retest`.

---

## 3. Per-finding flow

For each Eng #14 finding in scope for retest:

1. **Preserve original** — Do not delete or overwrite historical evidence,
   imports, or the original finding record. Retest evidence is additive.
2. **Remediation recorded** — Finding moved to `fixed` (or remains `validated`
   with a fix claim) with ticket/assignment notes. Client may upload
   `client_upload` evidence via the portal.
3. **Schedule / request retest** — Open a `Retest` row (`request_retest` or
   portal). Status must be `validated` or `fixed`.
4. **Authorized re-scan** — Elite / tool scan or proof replay against the
   affected asset under valid authorization, ownership, and WAF allowlist.
   Prefer linking the retest to the `ScanRun` that targeted that asset.
5. **New evidence** — Attach HTTP proof / screenshots / replay response pairs
   as new evidence (redacted). Compare against original proof where available.
6. **Compare → outcome** — Confirm replay or call `finalize_retest` with the
   honest outcome. False-close guards apply (§4).
7. **Four-eyes sign-off** — A different authorized reviewer (`report.approve`:
   admin / lead / reviewer) calls `signoff_retest`. QA gate
   `gate_retest_signoff_missing` flags finalized retests without sign-off.

Lifecycle stages (derived, not invented): `detected` → `reviewed` →
`confirmed_or_rejected` → `remediation_assigned` → `remediation_completed` →
`retest_scheduled` → `retest_executed` → `evidence_compared` →
`retest_outcome_recorded` → `reviewer_signed_off`
(`lifecycle.lifecycle_stages`).

---

## 4. Outcomes table (code ↔ report ↔ operator meaning)

### 4.1 Explicit outcomes (`attestra.retest.OUTCOMES`)

| Outcome | Legacy `Retest.result` | Closes finding? | When to use |
|---|---|---|---|
| `confirmed_fixed` | `fixed` | **Yes** → `fixed` / `retest_passed` | Asset **reached** and run validity `VALID` or not computed (`NOT_COMPUTED` / empty). Only closing outcome (`can_close`). |
| `still_present` | `still_open` | No; reopens `fixed` → `validated` | Issue positively observed again |
| `partially_fixed` | `still_open` | No; can reopen | Some aspects fixed, residual risk remains |
| `regression` | `still_open` | No; reopens | Reappeared after a prior fix (`regression_link`) |
| `not_reached` | `inconclusive` | **Never** | Scan/replay did not hit the finding’s asset/URL |
| `blocked` | `inconclusive` | **Never** | Run validity `PARTIALLY_BLOCKED` / `RATE_LIMITED` (or requested blocked) |
| `challenged` | `inconclusive` | **Never** | `CHALLENGE_DETECTED` (WAF / bot challenge) |
| `auth_expired` | `inconclusive` | **Never** | `AUTH_EXPIRED` mid-scan / session loss |
| `environment_changed` | `inconclusive` | **Never** | Target/env no longer comparable |
| `inconclusive` | `inconclusive` | **Never** | Cannot prove fixed or still open |

**False-close guards (mandatory)**

- Never close on WAF / challenge / rate-limit / auth loss / asset not reached.
- `decide_outcome` downgrades requested `confirmed_fixed` when
  `asset_reached` is false or run validity is degraded.
- Scanner / import **non-rediscovery** only **flags** candidates
  (`flag_not_rediscovered_safely` → audit `finding.not_rediscovered`);
  **status is never changed**. Empty imports do not even flag.

### 4.2 Report vocabulary (`lifecycle.REPORT_OUTCOMES`)

| Report label | Mapped from explicit outcome |
|---|---|
| `FIXED` | `confirmed_fixed` only |
| `NOT_FIXED` | `still_present` |
| `PARTIALLY_FIXED` | `partially_fixed` |
| `REGRESSION` | `regression` |
| `INCONCLUSIVE` | `inconclusive`, `blocked`, `challenged`, `auth_expired`, `environment_changed` |
| `NOT_TESTED` | Unfinalized, cancelled, or `not_reached` |

Operator synonyms: FIXED ≈ confirmed_fixed; NOT_FIXED ≈ still_present;
blocked/challenged/auth_expired stay INCONCLUSIVE in reports — never FIXED.

---

## 5. What the retest report must distinguish

When generating report kind **`retest`** (and in executive/technical summaries),
call out each bucket explicitly. Do not collapse them into a single “closed”
count.

| Bucket | How to recognize |
|---|---|
| Fixed **and** retested | Status `retest_passed` (or `fixed` with finalized `confirmed_fixed` + sign-off) |
| Fixed but **not** retested | Status `fixed` with no clean finalized retest — QA `gate_retest_incomplete` / `fixed_not_retested` |
| Not fixed | Report `NOT_FIXED` / outcome `still_present` |
| Partial | `PARTIALLY_FIXED` |
| Inconclusive | Blocked, challenged, auth expired, environment changed, or inconclusive |
| Not tested | No finalized retest, cancelled, or `not_reached` |
| Accepted risk | Status `risk_accepted` with active `RiskAcceptance` (expiry + rationale) — **not** a retest pass |
| EXTERNAL infra pending | TLS/DNS/WAF **edge rules**, HarmonyPM-only product routes, Cloudflare allowlist **rules** — remain EXTERNAL; app support alone is not closure |

Unresolved-risk sections on the retest template must list still-open /
inconclusive items. Historical Eng #14 evidence stays intact.

---

## 6. Explicit non-claims (integrity rules)

1. **Do not claim ShieldByte / Attestra / Eng #14 findings closed without retest
   evidence** — a status of `fixed` without `confirmed_fixed` (reached + valid)
   and reviewer sign-off is incomplete.
2. **Do not auto-close on scanner non-rediscovery** — “tool did not report it
   again” is only an audit flag and a retest *candidate*.
3. **Do not treat WAF challenge, allowlist failure, or auth expiry as FIXED.**
4. **Do not claim HarmonyPM target endpoints fixed in Attestra product code** —
   those remain EXTERNAL / customer remediation (gap audit).
5. **Do not enable mutation / intrusive probes** on production retests without
   approved grant; default remains off → SKIPPED / NOT_TESTED, never PASSED by
   denial.

---

## 7. Engagement #15 readiness checklist (Sprint 2–3 flags)

Use before the authorized re-scan window.

### Authorization & profiles

- [ ] Signed authorization valid for Eng15 window and all retest hosts
- [ ] Ownership confirmed / verified for in-scope assets
- [ ] Primary auth profile `ready`
- [ ] T06: secondary tenant profile selected; non-overlapping tenant markers
      ([`ENGAGEMENT_14_T06_TENANT_PROFILES.md`](ENGAGEMENT_14_T06_TENANT_PROFILES.md))
- [ ] SESSLIFE: `lifecycle_auth_profile_id` **or** `ATTESTRA_SESSLIFE_ACTIVE=1` +
      secondary disposable credentials
- [ ] Optional strict mid-scan: `ATTESTRA_AUTH_MIDSCAN_REQUIRED=1` when a verify
      URL exists (default remains off for compat)
- [ ] Optional hard QA: `ATTESTRA_QA_AUTHZ_GAP_BLOCK=1` so skipped/blocked
      T06/T19/T20/T22 authz gaps block report sign-off

### WAF & mutation

- [ ] Edge allowlist + Extra Headers / env per
      [`ENGAGEMENT_14_WAF_ALLOWLIST.md`](ENGAGEMENT_14_WAF_ALLOWLIST.md)
- [ ] Confirm one probe returns application responses (not challenge pages)
- [ ] Mutation / T22 flags **off** unless written approval is attached
- [ ] Operators understand APIPOST ≠ mutation coverage

### Process

- [ ] Finding list for Eng15 scoped from Eng #14 (exclude EXTERNAL-only items
      from “product closed” claims; track them separately)
- [ ] Open `Retest` rows for each `validated`/`fixed` item under verification
- [ ] Plan for proof replay or asset-targeted ScanRun per finding
- [ ] Named reviewer for four-eyes `signoff_retest` (≠ finalizer)
- [ ] Report plan: generate kind `retest`; distinguish §5 buckets

### Env flag reference (defaults fail closed / opt-in strict)

| Flag | Default | Eng15 use |
|---|---|---|
| `ATTESTRA_AUTH_MIDSCAN_REQUIRED` | off | Prefer **on** for strict retest authenticity |
| `ATTESTRA_SESSLIFE_ACTIVE` | off | On if no dedicated lifecycle profile id |
| `ATTESTRA_QA_AUTHZ_GAP_BLOCK` | off | On when authz gaps must block sign-off |
| `ATTESTRA_SCANNER_ALLOWLIST_HEADER` / `_VALUE` | unset | Staging alternative to profile Extra Headers |
| Mutation / intrusive | off | Leave off unless approved |

Do **not** change the default of `ATTESTRA_AUTH_MIDSCAN_ENABLED` for this runbook.

---

## 8. Quick operator sequence (Eng #14 → Eng #15)

1. Freeze Eng #14 finding set for retest (export / filter as needed).
2. Satisfy §1 preconditions and §7 checklist.
3. Package per §2 (in place or new `vapt` engagement named Eng #15).
4. For each finding: request → re-scan/replay → finalize outcome → sign-off (§3–4).
5. Generate report kind `retest`; verify §5 distinctions and QA gates
   (`gate_retest_incomplete`, `gate_retest_signoff_missing`).
6. Leave EXTERNAL infra and HarmonyPM-only items explicitly open / pending —
   never as Attestra product FIXED.

---

## 9. Sprint 4 delivery note

This runbook is the Phase 9 / Sprint 4 packaged workflow deliverable for Gap 6
(Engagement #15). Retest **primitives** (request, finalize, false-close,
sign-off, not-rediscovered flagging, report kind `retest`) were already
implemented; this document binds them into an actionable Eng15 procedure.
