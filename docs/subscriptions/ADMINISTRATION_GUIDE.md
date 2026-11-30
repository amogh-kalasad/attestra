# Subscription administration guide

Only platform admins (role `admin`, permission `subscription.administer`) can use these tools. Every action is written to the hash-chained audit log, and every change to an organization's subscription requires a reason.

## Pages

| Page | Purpose |
|---|---|
| `/admin/plans` | Plan catalogue: versions, states, prices, publish problems |
| `/admin/plans/{id}` and `/admin/plans/new` | Edit features, limits, pricing, and provider mapping; publish; archive; version history |
| `/admin/subscriptions` | Every organization with its account type, access, status, source, period end, and review/sync flags |
| `/admin/tenants/{id}/subscription` | Detail, provider ids, history, and actions |
| `/admin/billing/events` | Webhook ledger, retries, and manual reconciliation |

The matching JSON APIs are under `/api/admin/...` (see `PRODUCTION_DEPLOYMENT.md` → API).

## Actions on an organization

- **Grant subscription manually**: pick a published paid plan, an optional start and expiry, and a reason. This creates an administrator-granted subscription (`source=manual`), separate from provider-paid ones. **It does not create a payment or invoice.** Use it for offline contracts, pilots, or support exceptions. It is refused while the organization has a live provider subscription.
- **Suspend paid access**: an administrative hold that turns paid features off immediately. Provider billing is **not** changed; cancel separately if needed. The hold survives provider syncs.
- **Lift suspension**: restores the previous state and re-syncs provider subscriptions.
- **Cancel subscription**: at period end by default; tick *Immediately* to end it now. Provider subscriptions are cancelled through Stripe; manual grants end locally.
- **Reconcile with provider**: re-reads the subscription from Stripe and applies it.
- **Account type**: `customer` (subscription-governed) or `managed` (operator-run, internal managed plan). Confirming the type clears the migration review flag.

## Reviewing migrated organizations

Migration `0007` marks every pre-existing organization without self-registration evidence as `managed` with **review required**. This preserves their current access. For each one, do one of the following:

- Confirm **managed** if Attestra staff run its engagements under an off-platform contract.
- Switch it to **customer**, and optionally **grant** the plan it is entitled to under its existing commercial agreement.

The CLI command `attestra billing status --review-only` lists the organizations still awaiting review.

## Plan changes

Editing a published plan creates a new draft version; customers see it only after you publish. Existing subscribers keep their version's terms. Archiving stops new purchases only.

## Credits

Included plan credits are granted automatically once per billing period. Ad-hoc allocations still use `/credits` (the existing ledger and renewal requests).
