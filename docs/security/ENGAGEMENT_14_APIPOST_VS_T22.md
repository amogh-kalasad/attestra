# Engagement #14 — APIPOST vs T22 (mutation ownership)

Short clarification for Engagement #14 V7: **APIPOST is not a mutating POST fuzzer.**

## APIPOST (catalogue id `APIPOST`)

- Safety tier **T0**, passive only.
- Observes rate-limit headers and API version inventory from traffic already captured (optional bounded GETs when `ATTESTRA_PROBES_WEB_SAFE=1`).
- Never bursts, never triggers rate limits, never sends state-changing bodies.
- Does **not** test mass-assignment.
- Results set `finding_candidate` False and `observations.mutation_coverage = "see_T22"`.

## T22 (catalogue id `T22`)

- Owns Eng14 “APIPOST mutation” / state-changing write intent.
- Gated body-level object-id swap on captured **POST / PUT / PATCH** (never DELETE).
- Requires mutation flag + intrusive (FND-02) policy; dry-run / SKIPPED when disabled.
- Mass-assignment / BOLA write coverage lives here (and related authz probes), not under APIPOST.

## Coverage honesty

Reports and the Phase 3 coverage matrix must not imply that an APIPOST pass means mutation or mass-assignment was tested. See `coverage_matrix` notes for `api_rate_limit_headers`, `graphql_oauth_mass_assignment_rate_limit`, and `api_object_mutation_bola_write`.
