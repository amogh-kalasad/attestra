# Engagement #14 — T06 tenant profiles (operator runbook)

Configure two distinct tenant test identities so Elite case **T06** can honestly prove
cross-tenant isolation (or report a real finding). Without a secondary profile or
without distinguishable tenant/owner markers, T06 stays **SKIPPED** / **INCONCLUSIVE**
and never reports a false PASS.

## What T06 needs

1. **Primary auth profile** — Tenant A login used for the engagement scan session.
2. **Secondary auth profile** — Tenant B login (`secondary_auth_profile_id` on the
   Elite execution / engagement scan form). Same target origin; different tenant.
3. **Non-overlapping data** — API responses for the two identities must expose
   different tenant/owner identity values (for example `tenant_id`, `org_id`,
   `owner`, `user_id`) on the same probe URLs. Shared catalogue-only bodies with no
   identity keys are not enough.
4. **Optional expected markers** — When you know the tenant labels in advance, set
   `expected_tenant_a` / `expected_tenant_b` (execution `extra` / kwargs). T06 then
   verifies the primary sees A markers, the secondary sees B markers, and that
   neither identity returns the other tenant’s markers. If markers are configured
   but not observed, the case is **INCONCLUSIVE** (not PASSED).

Do not put passwords, tokens, or session cookies in this document or in report
notes; configure them only through engagement auth profiles.

## Honesty outcomes (engagement session path)

| Situation | Status | Typical `skip_reason` |
|---|---|---|
| No secondary profile | SKIPPED | `no_second_role` |
| WAF / challenge / rate-limit | BLOCKED | classifier reason |
| Bodies have no tenant/owner keys | INCONCLUSIVE | `no_tenant_markers` |
| Markers present but not A-only vs B-only | INCONCLUSIVE | `identities_not_distinguishable` |
| Expected markers configured but missing | INCONCLUSIVE | `expected_tenant_a_not_observed` / `expected_tenant_b_not_observed` |
| Distinct tenants; other identity sees foreign markers | FINDING | — |
| Distinct tenants; no cross access | PASSED | — |

Forged-tenant request rewriting is **not applicable** when probe bodies lack tenant
markers; fix the lab data or markers first.

## QA gate (optional hard block)

Report QA check `check_authz_manual_testing_gap` surfaces skipped/blocked authz
probes (T04/T05/T06/T19/T20/T22/ROLEDIFF) as a **warning** by default.

To **hard-block** sign-off when those probes are incomplete:

```text
ATTESTRA_QA_AUTHZ_GAP_BLOCK=1
```

Accepted truthy values: `1`, `true`, `yes`, `on` (case-insensitive). When T06 is
among the gaps, the QA message reminds operators to configure two tenant profiles
with non-overlapping markers (this runbook).

## Checklist before Eng14-style multi-tenant depth

- [ ] Tenant A and Tenant B auth profiles are both `ready` on the engagement.
- [ ] Secondary profile is selected (`secondary_auth_profile_id`).
- [ ] Probe APIs return tenant/owner fields that differ between A and B.
- [ ] (Optional) `expected_tenant_a` / `expected_tenant_b` match those labels.
- [ ] (Optional) Set `ATTESTRA_QA_AUTHZ_GAP_BLOCK=1` in environments that must refuse
      sign-off when T06/T19/T20 authz probes were skipped or blocked.
