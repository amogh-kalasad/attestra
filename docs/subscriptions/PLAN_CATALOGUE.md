# Plan catalogue

Plans are data in the `subscription_plans` collection, managed by platform admins at `/admin/plans` or `/api/admin/plans`. Prices and limits are never hardcoded in Python or templates.

## Seeded plans (migration 0007)

| Plan id | State | Purpose |
|---|---|---|
| `basic` | published, public | Default read-only access for every customer organization. It must keep every Basic feature. |
| `starter` | **draft** | Proposed feature package. **No prices, no limits.** |
| `professional` | **draft** | Proposed feature package. **No prices, no limits.** |
| `enterprise` | **draft**, contact sales | All features. **No prices, no limits.** |
| `managed` | published, private | Operator-managed organizations. Not purchasable and never shown on pricing. |

Draft packages are proposals for commercial review. Customers see no paid plans until an admin configures and publishes them.

## Plan fields

- `plan_id` is stable and immutable. The other identity fields are `name`, `description`, `visibility` (public/private), and `state`. States are draft → published → superseded, or archived.
- `currency` is an ISO 4217 code. `prices.month` and `prices.year` each hold `amount_minor` (display amount in minor units) and `stripe_price_id`.
- `provider_product_ids.stripe` stores the Stripe product id for reference.
- `features` is a map from feature id to boolean. Unknown ids are rejected.
- `limits` holds `users` (seats) and `engagements` (active engagements). An empty value means the plan imposes no limit; credits are still enforced.
- `included_credits_per_period` is granted once per billing period through the existing credit ledger.
- `purchasable` enables self-service checkout. `contact_sales` sends customers to `ATTESTRA_BILLING_CONTACT_SALES_URL` when it is set.
- `rank` determines upgrade versus downgrade. `downgrade_timing` is `period_end` (default) or `immediate`.
- `trial_grants_features` lets a provider-side trial unlock features. Attestra never creates trials.
- `display_order`, `version`, the created/updated/published timestamps, and the acting admins are also recorded.

## Versioning rules

- Editing a **draft** changes it in place.
- Editing a **published** plan creates draft version *n+1*. Customers keep seeing version *n* until the draft is published.
- Publishing marks the previous published version `superseded`. A unique index allows only one published version per plan.
- Subscriptions store `(plan_id, plan_version)` and keep resolving **their** version's features and limits. Republishing a plan never silently changes existing subscribers' terms. To move subscribers, they change plan, or an admin re-grants.
- Archiving stops offering a plan. Existing subscriptions keep their version. System plans (`basic`, `managed`) cannot be archived.

## Publish checks

A paid plan can be published only when all of the following hold:

- it is purchasable (with a currency, at least one priced interval, and a Stripe price id for each priced interval) or contact-sales;
- it grants at least one paid feature.

## Pricing display

`/pricing` and `/api/plans` show published, public plans only. An interval without a configured price shows "Not offered with … billing". Unconfigured prices are never shown as zero, and Basic shows "Included". The displayed amount must match the Stripe Price; **the charge always uses the mapped Stripe Price**.

## Feature ids

See `attestra/subscriptions/features.py`.

- Basic: `portal.*`, `engagement.read`, `asset.read`, `scan.read`, `vapt.view`, `aasi.view`, `schedule.view`, `finding.read`, `finding.comment`, `report.read`, `team.view`.
- Paid: `engagement.create/update`, `asset.create/update/delete`, `authorization.manage`, `scan.run`, `finding.import`, `vapt.run`, `aasi.run`, `schedule.manage`, `finding.update`, `retest.request`, `report.generate/export/advanced`, `team.invite/manage`, `api.access`, `advanced.compliance`, `advanced.analytics`.
