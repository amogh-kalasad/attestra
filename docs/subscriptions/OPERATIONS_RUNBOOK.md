# Subscription operations runbook

## "I paid but features are still locked"

1. Open `/admin/tenants/{id}/subscription` and check the status, provider ids, and *Last synced*.
2. Open `/admin/billing/events`. Is there a `checkout.session.completed` event for the customer?
   - **None**: Stripe has not delivered it. Check the webhook endpoint in the Stripe Dashboard (URL, enabled events, failures). Resend it from Stripe, or click **Reconcile with provider** on the organization.
   - **failed**: transient error. Click **Retry**.
   - **dead_letter**: read the error.
     - *Customer is not mapped*: the subscription was created outside Attestra checkout. Link it only after verifying ownership, or have the customer subscribe through `/pricing`.
     - *Livemode mismatch*: a test event reached a live deployment, or the reverse.
   - **processed** but still Basic: look for `plan_mapping_error`. The Stripe price is not mapped to any plan version; add it to the plan and publish, then reconcile.
3. Never grant manually to "fix" a payment problem unless you have confirmed in Stripe that the payment succeeded. If you do, record the reason.

## Payment failed / past due

- With the default policy (grace 0), paid features pause immediately. The customer sees *Payment action required* and has one email queued. Stripe Smart Retries continue. When `invoice.paid` arrives, access returns automatically.
- To give customers time, set `ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS` (a business decision; restart required).

## Provider outage

- No customer is downgraded because of an API failure. Access keeps following the stored period end.
- Customer billing actions show *payment provider temporarily unavailable*; nothing is charged.
- Webhooks return 500 and are retried by Stripe and by reconciliation. After recovery, run `attestra billing reconcile` and confirm `errors: 0`.

## Subscription expiry without a webhook

Decisions compare against the stored `current_period_end`, so access ends on time regardless. Reconciliation then re-syncs the real status from Stripe: renewed, past_due, or cancelled.

## Emails not arriving

- Check `notification_outbox`: `pending`, `sent`, `skipped` (no recipient, or SMTP not configured), or `failed` after 6 attempts.
- The recipient is the organization's contact email. Delivery happens in reconciliation and `attestra billing notify`, never inside webhook handling.

## Suspected abuse

Use **Suspend paid access** with a reason. This takes effect immediately for all paid operations and survives provider syncs. Cancel in Stripe separately if billing should stop.

## Queued work after revocation

Queued scans are refused by the worker before they start, and their admission credit is refunded. Queued automated-VAPT executions are marked failed. Running assessments finish normally (safe stop).

## Useful commands

```
attestra billing status                 # organization, type, status, access
attestra billing status --review-only   # migrated organizations awaiting review
attestra billing reconcile              # one full reconciliation pass (JSON report)
attestra billing notify                 # deliver queued emails only
attestra verify-audit                   # audit chain integrity
```

## Backup and restore

The subscription collections live in the main MongoDB database and are included in `attestra backup` / `mongodump`. After a restore:

1. Run `attestra billing reconcile` so subscriptions match Stripe again (changes made after the backup are re-applied from provider state).
2. Use the Stripe Dashboard to resend any events newer than the backup.
