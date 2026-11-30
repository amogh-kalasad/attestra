# Webhook operations

Endpoint: `POST /api/billing/webhooks/stripe`. It returns 404 unless `ATTESTRA_BILLING_PROVIDER=stripe`. The request body limit is 512 KiB.

## Responses

| HTTP | Meaning | Stripe behavior |
|---|---|---|
| 200 `processed` | State applied | Done |
| 200 `ignored` | Unused event type, or livemode mismatch | Done |
| 200 `duplicate: true` | Event id already stored with a final outcome | Done |
| 200 `dead_letter` | Permanent problem (unmapped customer, tenant mismatch, repeated provider rejection) | Done; **an admin must review it** |
| 400 | Invalid, missing, or stale signature, or malformed body (nothing stored, audited `billing.webhook_rejected`) | Stripe retries; check the secret |
| 500 `failed` | Transient error (provider or database). Stored and retried with backoff by reconciliation | Stripe retries for up to ~3 days |
| 503 | Billing not configured | Stripe retries |

## Event states (`billing_events`)

`received` → `processing` (leased for 2 minutes, so concurrent deliveries never double-process) → `processed`, `ignored`, `failed`, or `dead_letter`. An event becomes `dead_letter` after 8 transient failures or 3 provider rejections.

## Recovery

- **Admin UI**: `/admin/billing/events`. Filter by status, **Retry** failed or dead-lettered events, or **Run reconciliation now**.
- **API**: `POST /api/admin/billing/events/{id}/retry` and `POST /api/admin/billing/reconcile`.
- **CLI**: `attestra billing reconcile` (JSON report).
- **Missed events during an outage**: reconciliation re-syncs every live subscription whose period ended or whose last sync is older than `ATTESTRA_BILLING_STALE_SYNC_HOURS` (default 24). You can also list undelivered events in Stripe (`GET /v1/events?delivery_success=false`) and resend them from the Dashboard. Duplicates are harmless.

## Alerts

Reconciliation logs the structured warning `billing_reconcile_alert` when any of the following happen:

- 5 or more failed or dead-lettered events in 24 hours;
- any reconciliation error;
- any discrepancy corrected during a pass.

Route that log message to your alerting system. Audit events worth monitoring: `billing.webhook_rejected`, `billing.webhook_dead_letter`, `billing.reconcile_discrepancy`, `billing.plan_mapping_error`, `billing.webhook_mode_mismatch`.

## Secret rotation

Roll the endpoint secret in Stripe and choose a 24-hour overlap. During the overlap Stripe signs with both secrets; any matching `v1` signature is accepted. Update `STRIPE_WEBHOOK_SECRET`, restart the API, and confirm new deliveries return 200.
