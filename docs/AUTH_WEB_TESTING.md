# Authenticated website testing (Phase 6)

Optional security-testing workflow for authorized, authenticated crawling of in-scope web applications. **Off by default.**

## Feature flags

| Variable | Default | Meaning |
|---|---|---|
| `ATTESTRA_AUTH_WEB_ENABLED` | off | Enable authenticated website testing (`1` / `true` / `yes`) |
| `ATTESTRA_AUTH_WEB_MAX_ROUTES` | `100` | Cap on discovered/visited routes per run |
| `ATTESTRA_AUTH_WEB_MAX_DEPTH` | `5` | Max crawl depth from the start URL |
| `ATTESTRA_AUTH_WEB_MAX_DURATION_S` | `600` | Soft time budget for an auth-web run (seconds) |
| `ATTESTRA_AUTH_WEB_RATE_PER_HOST` | `2` | Requests per second per host |
| `ATTESTRA_AUTH_WEB_CONCURRENCY` | `2` | Parallel request workers |

## Credential encryption

Test-account passwords and similar secrets are stored outside normal DB columns via the engagement credential store (`attestra.credentials.store`). Rows keep only an opaque `secret_ref`.

| Variable | Default | Meaning |
|---|---|---|
| `ATTESTRA_CREDENTIAL_FERNET_KEY` | unset | URL-safe base64 32-byte Fernet key (required in production) |
| `ATTESTRA_CREDENTIAL_ALLOW_EPHEMERAL` | off | Dev/tests only: generate a process-local key when the Fernet key is unset |

Generate and write a key into `.env` (preferred; idempotent — do not commit `.env`):

```bash
python scripts/ensure_env_secrets.py
```

Or print a key once to paste yourself:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Compose and local install wrappers (`scripts/compose_up.*`, `scripts/install_local.*`) call the ensure script so API and worker share the same key.

## Local mock website

`tests/fixtures/auth_web_mock_app.py` is a synthetic FastAPI app for offline smoke tests (no external network):

- `GET /` — public
- `GET` / `POST /login` — form login; sets session cookies
- `GET /app`, `GET /app/settings` — require an authenticated session (unauthenticated callers get 302 to `/login`)
- `GET /admin` — requires role `admin` (403 otherwise)
- `GET /logout` — clears session cookies

Synthetic users (not real credentials): `viewer` / `viewer-pass`, `admin` / `admin-pass`.

Run the smoke suite:

```bash
pytest tests/test_phase6_auth_mock_smoke.py -q
```

## Elite secure / vulnerable mocks

For Elite automated security-testing fixtures (Account A/B, `proj-a`/`proj-b`, intentional BOLA and exposure cases), use:

- `tests/automated_vapt/fixtures/mock_secure_app.py` — negative control
- `tests/automated_vapt/fixtures/mock_vulnerable_app.py` — positive control (local-only)

Both expose `GET /__attestra_mock__` with `mode` and `local_only`. See `docs/ELITE_VAPT_GAP_ANALYSIS.md`.

```bash
pytest tests/automated_vapt/test_e2_mock_apps.py -q
```

## Cross-identity authorization (T19 / T20, gap remediation Phase 1)

**T19** now has two parts: the existing unauthenticated replay (broken authentication) and a
**function-level authorization** comparison between two authenticated roles
(`attestra/automated_vapt/core/cross_identity_authz.py`). **T20** compares **object-level**
access between two identities.

Setup:

- Add two login profiles to the engagement and pick one as primary and the other as
  **secondary** (second role). Use two separate test accounts, never real customer accounts.
- Set **Role name** on both profiles (for example `admin` and `viewer`). T19 uses it to tell
  which identity is less privileged. If the role names are missing, both roles reaching a
  sensitive function is reported as INCONCLUSIVE (manual review), not as a finding.
- Routes come from the configured `_authz_routes` list, the imported OpenAPI / Swagger /
  Postman / HAR inventory (replay-safe GETs), T01 crawl captures and capture-safe JS endpoints.
  Paths with state-changing words (logout, delete, revoke, reset, ...) are never replayed.

Outcomes (per route / object and per case):

| Outcome | Meaning |
| --- | --- |
| NOT_TESTED | Secondary profile missing / not ready / same account / same role, no routes, or no identity-owned objects. Never PASSED. |
| FINDING | The lower role (T19) or the other identity (T20) got substantive data shaped like the owner's while the unauthenticated request was denied. |
| PASSED | Role or ownership enforced (403/401/404 for the other identity), a public resource, or a shared non-sensitive function. |
| BLOCKED | A WAF, challenge or rate limit answered. A WAF block never counts as proof of backend authorization. |
| INCONCLUSIVE | Expired session, server error, or no comparable data. |

T20 only uses object ids found in each identity's own collection responses and swaps them
between the two identities. It never guesses ids. The old neighbour-id guessing
(`ATTESTRA_T20_NEIGHBOUR_IDS=1`) is now opt-in and meant for controlled lab fixtures only.
Explicit controlled fixtures can be listed in `_authz_fixture_objects`
(`{"url": ..., "owner": "primary"|"secondary"}`). Checks are GET only. State-changing
object tests stay with T22 and its mutation approval gates.

Evidence pairs are redacted with both profiles' secret values, and response bodies are cut to 4 KB.

Flags: `ATTESTRA_CROSS_IDENTITY_AUTHZ` (default `1`, kill switch for both cross-identity
checks) and `ATTESTRA_T20_NEIGHBOUR_IDS` (default `0`).

### Server-side authorization and DTO whitelisting (Attestra's own API)

- Every `require(<permission>)` denial writes a value-free `authz.denied` audit event
  (actor, role, permission, method, path; no body, query or token). It is throttled per
  actor, permission and path (`ATTESTRA_AUTHZ_DENIAL_THROTTLE_S`, default 60). Set
  `ATTESTRA_AUTHZ_DENIAL_AUDIT=0` to keep only the log line.
- Engagement, asset, invite, role, invite-accept, password-reset and registration request
  models inherit `attestra.auth.dto_guard.GuardedModel`. Undeclared protected fields (ids,
  tenant or owner, role or privilege flags, account status, plan, subscription or billing,
  registration ids, system metadata) are dropped before the service layer and logged by name
  only. `ATTESTRA_DTO_STRICT=1` rejects them with HTTP 422 instead.

### WAF and perimeter (docx section 2.5)

The repository has no WAF rule set. The Helm chart has only a commented-out
`alb.ingress.kubernetes.io/wafv2-acl-arn`, and the EC2 deployment's nginx and AWS layers live
outside the repo. Application authorization stays the main control. Scanner modules classify
WAF, challenge and rate-limit answers as BLOCKED and never as proof that authorization is
enforced. **EXTERNAL INFRASTRUCTURE ACTION REQUIRED:** if a WAF is added, use managed
injection and bad-input rules in count mode first. Allowlist the scanner egress IPs only for
the authorized engagement windows, and do not add rules that hide 401 or 403 answers from
authorized testing.
