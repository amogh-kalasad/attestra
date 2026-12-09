# Engagement #14 — WAF status and authorized scanner allowlist

Infra-admin guide for Cloudflare (or similar) allowlisting of Attestra Elite
automated probes, and how the app surfaces WAF / challenge status.

**The application never solves, bypasses, or conceals CDN challenges.** Challenges
and WAF blocks remain `BLOCKED` / `INCONCLUSIVE` via the response classifier. Any
Cloudflare / WAF rule change is **EXTERNAL** to Attestra; the app only sends an
agreed header when you configure it.

## What the app does

1. **Populate `_waf`** during a run from each case’s `validity_samples`
   (`waf_block`, `challenge`, `rate_limited`). Ordinary application `403`
   (`app_auth_denied`) does **not** mark WAF detected.
2. Persist a value-free `_waf` summary on `result_json` (`detected`,
   `classes_seen`, `by_host`, `by_module`, `allowlist_header` **name** only).
3. Optionally send an **authorized** scanner allowlist header on target / API
   origins (same origin rules as profile Extra Headers).

What the app does **not** do: challenge solving, captcha automation, cookie
forgery, TLS fingerprint spoofing, or concealing WAF evidence.

## Preferred path — profile Extra Headers

Configure the pre-shared header on the engagement **AuthCredentialProfile**
Extra Headers (non-auth). Those headers are already injected via
`SessionAuth.non_auth_headers` / `extra_headers_for` for target and allowed API
origins, including unauthenticated probes.

Example Extra Headers line:

```text
X-Attestra-Scan: <pre-shared-secret>
```

Use the same header name and value your Cloudflare (or other WAF) custom rule
expects. Do not put the secret in tickets, screenshots, or report notes.

## Staging / controlled env vars

When Extra Headers are inconvenient (CI staging):

```text
ATTESTRA_SCANNER_ALLOWLIST_HEADER=X-Attestra-Scan
ATTESTRA_SCANNER_ALLOWLIST_VALUE=<pre-shared-secret>
```

Both must be set for env-based injection. The value is held in memory only and
added to session redaction; it is never written to `result_json`, logs, or
evidence.

## Execution create field (name only)

API / UI may pass `scanner_allowlist_header` (header **name** only) when
queueing an Elite execution. The secret value still comes from Extra Headers or
`ATTESTRA_SCANNER_ALLOWLIST_VALUE`. Queued `result_json` stores the name only.

In-process lab / unit tests may set:

```python
ctx.extra["scanner_allowlist"] = {"header": "X-Attestra-Scan", "value": "..."}
```

Never persist that value in the database.

## Cloudflare / WAF rule changes (EXTERNAL)

On the edge (example: Cloudflare):

1. Create a custom WAF / firewall rule that **skips** bot fight / managed
   challenge when the request carries the agreed header (and optionally comes
   from the scanner egress IP allowlist).
2. Prefer IP allowlist **and** header match for defense in depth.
3. Rotate the pre-shared value periodically; update Extra Headers / env together
   with the edge rule.
4. Confirm with a single authenticated probe that the edge returns application
   responses, not `Just a moment…` / block pages.

Attestra operators do not change customer Cloudflare accounts from inside the
product.

## Planner / rate profile note

When the planner is enabled (`PLANNER_ENABLED`), `cdn_detected` reads
`ctx.extra["_waf"].detected`. Same-run planning usually happens **before** cases
execute, so it uses:

- a seeded prior `_waf` / previous `run_validity` state when present on the
  queued execution metadata, or
- live `_waf` updates for mid-run persistence and the final `result_json`.

A first run against a challenging edge may still start on the default rate
profile; subsequent runs (or seeded prior validity) pick the conservative
`low_rate_cdn` profile.

## Honesty checklist

- [ ] Edge allowlist / skip rule is configured **outside** Attestra.
- [ ] Header is configured via Extra Headers and/or env (value not in tickets).
- [ ] Elite run `_waf.detected` / `classes_seen` match what you expect.
- [ ] Challenge responses still gate cases to BLOCKED — no auto-evasion.
- [ ] Public summaries show header **name** only, never the secret value.
