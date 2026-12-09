# Security gap remediation: operations guide

Operational reference for the controls added by the "Master security gap remediation and
production hardening" work (docx section 8, PHASE 7). It sits beside, and links to, the
existing guides instead of repeating them:
[ENVIRONMENT_CONFIGURATION.md](ENVIRONMENT_CONFIGURATION.md),
[PRODUCTION_OPERATIONS.md](PRODUCTION_OPERATIONS.md),
[EC2_DOCKER_PRODUCTION.md](EC2_DOCKER_PRODUCTION.md),
[AUTH_WEB_TESTING.md](AUTH_WEB_TESTING.md) and [PROOF_AND_REPLAY.md](PROOF_AND_REPLAY.md).
The knowledge-graph view is in `lat.md/` (start at `lat.md/perimeter-and-supply-chain.md`
for TLS / DNS / headers / dependencies).

Status note: the remediation was implemented in parallel sprints on branch
`attestra-devops`. Sections 1-6 describe behaviour from the Sprint 1-4 modules named in
each section; check each sprint's report for its final test results before relying on a
section in production. No example below contains a real secret: replace every
`<placeholder>`.

## 1. T19 / T20 authorization tests and the second-role credential

- Module: `attestra/automated_vapt/core/cross_identity_authz.py` (T19 function-level
  `run_function_level`, T20 object-level `run_object_level`).
- Setup: on the engagement, create **two** auth-web login profiles for two different
  accounts in the target application: the primary (higher privilege) and a
  **secondary** (lower privilege role, or a second tenant / customer). Profile creation
  is described in [AUTH_WEB_TESTING.md](AUTH_WEB_TESTING.md) and
  `docs/AUTH_PROFILE_CREATION_RUNBOOK.txt`. Use dedicated test accounts, never real
  customer credentials.
- Without a ready secondary profile, or when both profiles resolve to the same identity,
  T19/T20 report **NOT_TESTED** with a reason (`no_second_role`,
  `secondary_same_identity`), never Passed.
- Safety: GET only, capped and paced, inside the engagement scope. Object ids are taken
  from each identity's own responses; nothing is guessed unless
  `ATTESTRA_T20_NEIGHBOUR_IDS=1` (lab fixtures only).
- Flags: `ATTESTRA_CROSS_IDENTITY_AUTHZ` (default `1`; `0` disables both checks),
  `ATTESTRA_T20_NEIGHBOUR_IDS` (default `0`).
- Server-side (Attestra itself): authorization denials are audited by
  `attestra/auth/authz_audit.py` (`ATTESTRA_AUTHZ_DENIAL_AUDIT`, default `1`;
  `ATTESTRA_AUTHZ_DENIAL_THROTTLE_S`, default `60`). Mass-assignment protection is
  `attestra/auth/dto_guard.py` (`ATTESTRA_DTO_STRICT=1` rejects protected fields with 422
  instead of dropping them).

## 2. Session lifecycle test requirements

- Attestra's own portal sessions (`attestra/auth/session_policy.py`):
  `ATTESTRA_SESSION_IDLE_TIMEOUT_S` (default 8 h), `ATTESTRA_SESSION_ABSOLUTE_TTL_S`
  (default = refresh TTL, 7 days), `ATTESTRA_SESSION_UA_BINDING` (`off` | `log` default |
  `enforce`), `ATTESTRA_SESSION_MAX_CONCURRENT` (default `0` = unlimited),
  `ATTESTRA_ACCESS_TOKEN_TTL_S` (access cookie, default 900 s). Login rotates the session;
  logout revokes it server-side.
- Scanning a target's session lifecycle (`attestra/automated_vapt/testing/session_lifecycle.py`)
  needs a working login profile whose account may be logged in and out repeatedly.
  Rotation, logout revocation and replay checks need the login and logout URLs in scope.
  Without a usable session the checks are NOT_TESTED, not Passed.
- Never point session tests at accounts whose forced logout would disrupt real users.

## 3. Safe testing modes

- Every active check runs only inside the signed authorization and engagement scope,
  through the DNS-pinned safe HTTP client (`attestra/runner/http_safe.py`). Exclusions and
  rate limits on the engagement apply to all modules.
- Profiles: `baseline` (passive / non-destructive; testssl without `-U`, ZAP baseline) and
  the fuller profiles chosen per engagement. Webcheck (headers, security.txt, DNS, frontend
  inventory) is always passive: it makes one GET of `/`, one of
  `/.well-known/security.txt` and one plain-HTTP probe, plus DNS lookups.
- Production targets: no destructive tests, no account / email / password changes, no
  SSRF, upload or stored-XSS payloads unless the client explicitly authorized them in
  writing for that target.

## 4. Scanner failure and retry behaviour

- `attestra/runner/scan_execution.py` writes `scan-execution.json` beside each scanner's
  raw output with one state: `NOT_STARTED`, `RUNNING`, `COMPLETED`, `PARTIAL`, `SKIPPED`,
  `FAILED`, `BLOCKED`, `INCONCLUSIVE`.
- ZAP: recoverable failures (for example exit code 3 with no report from the AJAX spider)
  are retried at most `ATTESTRA_ZAP_MAX_RETRIES` times (default 1, capped at 2). AJAX
  spider tuning: `ATTESTRA_ZAP_AJAX_BROWSERS` (default 1), `ATTESTRA_ZAP_AJAX_BROWSER_ID`,
  `ATTESTRA_ZAP_AJAX_EVENT_WAIT_MS`, `ATTESTRA_ZAP_AJAX_RELOAD_WAIT_MS`.
- A crashed scanner is never reported as a clean pass: it is FAILED (no usable report) or
  PARTIAL (report usable, coverage incomplete).

## 5. Scan completeness states

- `COMPLETED` means a usable report and no known coverage gap. `PARTIAL` lists what is
  missing (browser crawl failed, start URLs skipped, session lost). `INCONCLUSIVE` means
  the run finished but reached no in-scope URL. Reports must show these states next to
  the findings count; zero findings from a PARTIAL or FAILED module is not "secure".
- Check rows (`attestra/checks.py`) use `passed` / `failed` / `skipped`. `skipped` always
  carries evidence saying why (not in scope, tool missing, lookup error, no advisory
  data).

## 6. Evidence storage and redaction, finding validation, retest and sign-off

- Evidence: raw imports and evidence are masked (`attestra/evidence/mask.py`), SHA-256
  hashed and stored write-once through `attestra/storage/` (local, Mongo or S3; see
  `lat.md/architecture.md` and [PROOF_AND_REPLAY.md](PROOF_AND_REPLAY.md)). Size cap:
  `ATTESTRA_EVIDENCE_MAX_BYTES`. Session tokens, passwords, API keys and cookie values
  must never appear in findings, screenshots or reports; webcheck masks cookie values in
  its own evidence (`name=<redacted>`).
- Finding validation (`attestra/finding_validation/`): scanner alerts arrive
  `unvalidated`. A person with `finding.write` records a review with a validation class
  and a mandatory rationale (`attestra/finding_validation/review.py`); later imports do
  not overwrite a human decision. Lifecycle: scanner_detected -> evidence_collected ->
  validation_pending -> confirmed / false_positive / accepted_risk; confirmed ->
  retest_required (status `fixed`) -> remediated (status `retest_passed`).
- Retest workflow: re-run the scan on the same engagement. Matching findings get a new
  observation and a fresh "last seen"; findings not seen again are **not** closed
  automatically. Mark them fixed, then record the retest outcome so the result links to
  the original finding.
- Report sign-off: reports are sealed and signed (Ed25519 or HMAC,
  `attestra/reports/signing.py`; keys via `ATTESTRA_REPORT_SIGNING_KEY` /
  `ATTESTRA_REPORT_SIGNING_KEY_FILE` / `ATTESTRA_REPORT_SIGNING_HMAC_KEY`,
  `ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS` for rotation). The sign-off gate and its
  review conditions belong to the Sprint 4 work; confirm its final settings in that
  sprint's report.

## 7. TLS and DNS configuration

What Attestra checks (it never changes a customer's load balancer, CDN or proxy):

| Area | Check | Result rules |
| --- | --- | --- |
| TLS protocols | testssl `SSLv2`..`TLS1_3` | SSLv2/3 High, TLS 1.0/1.1 Medium; one High when TLS 1.2 **and** 1.3 are both reported not offered; TLS 1.3-only passes |
| Ciphers / FS | `cipher*`, `FS` | weak cipher families flagged; FS not offered = Medium |
| Certificate | chain, `cert_trust`, expiry | chain failure High; hostname mismatch High; expiry bands from `attestra/cert_expiry.py` |
| DNS | CAA, AAAA, SPF, TLSA, DMARC, DKIM, MTA-STS, TLS-RPT, DNSSEC | AAAA / TLSA / SPF-without-MX are Info hardening advice; a lookup error is `skipped` (inconclusive), never "missing" |
| security.txt | `/.well-known/security.txt` | needs `Contact:` and a future `Expires:` (RFC 9116); a failed request is inconclusive |
| Headers | CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags | HSTS `max-age=0` = missing; max-age under 15552000 = Info `hsts-weak`; one finding per underlying issue (ZAP / nuclei / webcheck merge by concept) |
| Frontend libraries | `<script>` / stylesheet URLs with a full version | inventory only unless advisory data is configured; see section 8 |

Attestra's own deployment (attestra.anthive.tech). EXTERNAL INFRASTRUCTURE ACTION
REQUIRED; these are not code changes:

- nginx: hide the version (`server_tokens off;`), keep TLS 1.2/1.3 only with ECDHE suites,
  and drop SHA-1 / SHA-224 signature algorithms where the OpenSSL build allows it. Make
  sure `/.well-known/security.txt` is proxied to the app (or served by nginx).
- DNS (Route 53 or the current DNS host): add CAA records for the issuing CA (for example
  `0 issue "letsencrypt.org"` and an `iodef` contact); add AAAA only if IPv6 is served
  end to end; DNSSEC and TLSA/DANE are optional.
- AWS: WAF / CloudFront in front of the instance if wanted; restrict port 22 to admin
  IPs in the security group.

## 8. Frontend dependencies and supply chain

- Webcheck records libraries whose URL carries a full `x.y.z` version (for example
  `jquery-3.4.1.min.js`, `/npm/bootstrap@5.3.2/`). No version, no claim.
- Advisory matching is offline: set `ATTESTRA_FRONTEND_ADVISORY_FILE` to a JSON file
  `{"vulns": [<OSV records>], "latest": {"jquery": "3.7.1"}}` (an OSV querybatch
  `results` document also works). Refresh it from OSV on a schedule outside the app.
- Statuses: `vulnerable` (version listed in the advisory), `likely_vulnerable` (inside an
  affected range; confirm), `unverified_match` (no finding), `outdated` (Info, not a
  vulnerability), `no_known_vulnerability`, `not_assessed` (no advisory file). Findings
  carry package, version, advisory ids / CVEs, fixed version and provenance (detector,
  method, source URL, advisory source).
- Attestra's own vendored assets (`attestra/web/static/vendor/`, Swagger UI
  `swagger-ui-dist` 5.36.0) are pinned by sha256 in
  `attestra/supply_chain/vendored_assets.json`; `tests/test_gap_s5_perimeter.py` fails if
  a file changes without the manifest being updated. To upgrade: download the new
  `swagger-ui-dist` from npm, replace the files, update `attestra/web/api_docs.py` and the
  manifest, then check `/docs` loads under the CSP. The favicon's origin is not recorded
  in the repo; confirm it before release.
- Server-side Python and container dependencies keep using Trivy / CycloneDX imports
  with OSV correlation (`attestra/intel/osv.py`).

## 9. Required environment variables (added by this remediation)

| Variable | Default | Purpose |
| --- | --- | --- |
| `ATTESTRA_SECURITY_CONTACT` | unset (route returns 404) | Enables `/.well-known/security.txt`; comma-separated `mailto:` / `https:` / `tel:` |
| `ATTESTRA_SECURITY_TXT_EXPIRES` | rolling +180 days | Fixed RFC 3339 `Expires:` |
| `ATTESTRA_SECURITY_POLICY_URL` | unset | Optional `Policy:` https URL |
| `ATTESTRA_SECURITY_TXT_LANGUAGES` | `en` | `Preferred-Languages:` |
| `ATTESTRA_FRONTEND_ADVISORY_FILE` | unset (inventory only) | Offline OSV advisory file for frontend libraries |
| `ATTESTRA_CROSS_IDENTITY_AUTHZ` | `1` | T19/T20 kill switch |
| `ATTESTRA_T20_NEIGHBOUR_IDS` | `0` | Lab-only id guessing |
| `ATTESTRA_AUTHZ_DENIAL_AUDIT` / `ATTESTRA_AUTHZ_DENIAL_THROTTLE_S` | `1` / `60` | Denial audit trail |
| `ATTESTRA_DTO_STRICT` | `0` | Reject protected fields with 422 |
| `ATTESTRA_SESSION_IDLE_TIMEOUT_S`, `ATTESTRA_SESSION_ABSOLUTE_TTL_S`, `ATTESTRA_SESSION_UA_BINDING`, `ATTESTRA_SESSION_MAX_CONCURRENT` | see section 2 | Portal session policy |
| `ATTESTRA_ZAP_MAX_RETRIES`, `ATTESTRA_ZAP_AJAX_*` | see section 4 | ZAP retry and AJAX spider |

Existing variables (CSRF, cookies, storage, signing) are documented in
[ENVIRONMENT_CONFIGURATION.md](ENVIRONMENT_CONFIGURATION.md).

## 10. Operational limitations

- Automated results are not a manual penetration test. A missing finding is evidence of
  "not detected by this module", not proof of absence, and only for modules whose state is
  COMPLETED.
- Frontend dependency detection sees only libraries named with a version in the page
  URL; bundled code (webpack chunks) is not identified. No advisory file means no
  vulnerability verdict.
- DNS results depend on the resolver the worker uses; lookup errors are reported as
  inconclusive and should be re-run.
- testssl classifications depend on the rows testssl emits; a protocol row testssl did
  not report is shown as "—", never as "not offered".
- T19/T20 and session tests need dedicated test accounts on the target.

## 11. Deployment prerequisites

1. Merge branch `attestra-devops` after the user's full regression run (unit tests were
   run per sprint only).
2. Rebuild and restart the containers (operator action; nothing in this work restarts
   services).
3. Set `ATTESTRA_SECURITY_CONTACT` (and optionally the other security.txt variables) in
   the production environment, then confirm
   `curl -s https://attestra.anthive.tech/.well-known/security.txt` returns the file.
4. Optional: provision `ATTESTRA_FRONTEND_ADVISORY_FILE` on the worker host.
5. Apply the EXTERNAL INFRASTRUCTURE items in section 7.
6. Re-run the passive scan (webcheck + testssl + ZAP baseline) on a new engagement and
   compare with the previous report.
