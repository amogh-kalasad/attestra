# Production deployment: subscriptions and billing

## Environments

| Mode | Settings | Payments |
|---|---|---|
| Development | `APP_ENV=development`, `ATTESTRA_BILLING_PROVIDER=none` or `stripe` + `ATTESTRA_BILLING_MODE=test` | Stripe test mode only |
| Automated tests | `APP_ENV=test`; the provider is replaced by an in-memory test-mode double | None |
| Staging | `APP_ENV=staging`, Stripe **test** mode, https URLs | Stripe test mode only (`live` is refused) |
| Production | `APP_ENV=production`; `ATTESTRA_BILLING_PROVIDER=none` until go-live, then `stripe` + `ATTESTRA_BILLING_MODE=live` + live key | Live, only after the go-live checklist |

Startup (`config.validate_runtime_config`) refuses each of the following:

- disabling entitlement enforcement outside local, test, or development;
- live mode outside production;
- a provider in production without live mode;
- test keys in live mode, or live keys in test mode;
- missing secrets;
- non-https billing URLs in staging or production.

Deploying the code does not enable live payments.

## Deployment checklist

1. **Back up** MongoDB (`attestra backup`, or `mongodump` of the database) before upgrading.
2. Deploy the release. On startup, migration `0007_subscriptions` runs automatically (additive and idempotent). It creates the subscription collections and indexes, seeds the plan catalogue, and classifies existing organizations.
3. Review the classifications: `attestra billing status --review-only` (see `ADMINISTRATION_GUIDE.md`).
4. Configure and publish plans after **commercial approval** of prices, features, and limits. Until then, customers keep Basic access and the pricing page says paid plans are not yet available.
5. Billing go-live (external prerequisites): Stripe account activation, live Products and Prices, a live webhook endpoint with its secret, secrets in your secret manager, and one real low-value transaction and refund verified.
6. Schedule reconciliation. Either enable the maintenance tick (`ATTESTRA_MAINTENANCE_ENABLED=1` on one worker; the task `billing_reconcile` runs every `ATTESTRA_BILLING_RECONCILE_INTERVAL_S`, default 900 s), or add a cron/systemd timer that runs `attestra billing reconcile` every 15 minutes. A Mongo lease prevents overlapping runs.
7. Set up monitoring and alerts: the `billing_reconcile_alert` log message, dead-lettered events, and webhook 4xx/5xx rates.

## HTTPS and network

- Stripe requires an HTTPS webhook endpoint with a valid certificate (TLS 1.2+).
- Optionally allowlist Stripe's webhook IP ranges at the edge, in addition to signature checks.
- Keep `/api/billing/webhooks/stripe` reachable without authentication; it authenticates by signature.

## Rollback

The migration is additive. It adds new collections and `account_type`/classification fields on tenants and never removes or rewrites legacy data. To roll back:

1. Redeploy the previous release. Older code ignores the new collections and fields.
2. Optionally restore the pre-upgrade backup if you need the data exactly as it was. This loses subscription records created after the upgrade, so export `subscriptions`, `billing_events`, and `subscription_history` first.
3. Re-upgrading later is safe: the migration skips tenants that are already classified and plans that already exist.

## API summary

Customer endpoints (organization derived from the caller; unknown body fields are rejected):

- `GET /api/plans`, `GET /api/plans/{id}`
- `GET /api/subscription`, `/api/subscription/entitlements`, `/usage`, `/history`, `/invoices`
- `POST /api/subscription/checkout` `{plan_id, interval}`, `/portal`, `/cancel` `{at_period_end, confirm}`, `/resume`, `/change-plan` `{plan_id, interval}`

Admin endpoints:

- `GET/POST /api/admin/plans`, `GET/PATCH /api/admin/plans/{id}`, `POST …/publish`, `POST …/archive`
- `GET /api/admin/subscriptions`, `GET /api/admin/subscriptions/{id}`, `GET /api/admin/tenants/{id}/subscription`
- `POST /api/admin/tenants/{id}/subscription/{grant|suspend|resume|cancel|reconcile}`, `POST /api/admin/tenants/{id}/account-type`
- `GET /api/admin/billing/events`, `POST /api/admin/billing/events/{id}/retry`, `POST /api/admin/billing/reconcile`

Provider endpoint: `POST /api/billing/webhooks/stripe`.

## Security notes

- Secrets are read from the environment on demand and are never logged or rendered. No publishable key is needed for hosted Checkout.
- No card data is handled by Attestra.
- Client-supplied prices, customer ids, subscription ids, and tenant ids are rejected (strict request schemas). The organization always comes from the authenticated session.
- Billing form POSTs add a same-origin check on top of `SameSite=Lax` session cookies.
- Existing rate limiting (`RateLimitMiddleware`) applies to every route.
