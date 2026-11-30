# Subscription architecture

Attestra's SaaS subscription system is organization-owned and enforced in the backend. This document describes what is implemented in `attestra/subscriptions/`.

## Customer journey

1. A customer registers at `/register`. This creates a **customer** organization, a `lead` user, a membership, and the existing initial credit allocation. A welcome email is sent best-effort.
2. The organization starts with **Basic** access: dashboard, organization profile, subscription and billing pages, and read access to existing engagements, findings, reports, and evidence.
3. The customer compares plans at `/pricing` (published, public plans only).
4. The organization's billing administrator (`lead`) starts a **Stripe-hosted Checkout** session. The backend chooses the price from the plan catalogue; the browser never supplies a price.
5. Stripe processes the payment and sends a signed webhook. Attestra verifies the signature over the raw body, stores the event once, retrieves the subscription from Stripe, and updates the organization.
6. Paid features unlock as soon as the provider confirms the subscription. The browser return page only shows status.
7. The customer manages invoices, payment methods, and cancellation through the Stripe billing portal and `/account/subscription`.
8. When a subscription expires, is suspended, or is unpaid beyond the configured grace, the organization returns to Basic automatically. Existing data stays readable; new paid work is blocked.

## Four access-control layers

| Layer | Question | Implementation |
|---|---|---|
| 1. Authentication | Who is calling? | Existing API keys, OIDC, and session cookies (`attestra/api.py#get_principal`) |
| 2. RBAC + tenant | May this user do this in this organization? | `attestra/auth/roles.py`, `services.tenant_ids_for`, `services.customer_tenant_for` |
| 3. Entitlement | Has the organization got this feature? | `subscriptions/entitlements.py` |
| 4. Usage | Is there allowance left? | Plan limits (`subscriptions/usage.py`) and the existing credit ledger (`credits/service.py`) |

All applicable layers must pass, and none overrides another:

- A subscription never grants a permission the role lacks: subscribed but role-denied returns **403**.
- A role never grants a feature the plan lacks: role-allowed but unsubscribed returns **402**.
- Credits never unlock a feature. The entitlement check runs before any credit check or debit.
- A platform admin is not a bypass. Entitlements are evaluated for the target organization. Exceptions go through an audited manual grant or reclassification.

`SUBSCRIPTION_SERVICE` still controls **credit** enforcement only. Feature enforcement is `ATTESTRA_SUBSCRIPTIONS_ENABLED` (on by default; it can only be turned off in local, test, or development).

## Organization classification

Each tenant has an `account_type`:

- **customer**: created by self-registration and governed by subscriptions (Basic until paid).
- **managed**: an operator-run organization, created by staff engagement provisioning or the CLI. It uses the private published `managed` plan. Its engagements are run and billed outside self-service checkout.

A missing value is treated as `customer` (fail closed). Only platform admins can reclassify an organization, a reason is required, and the change is audited.

## Where enforcement happens

Entitlements are checked inside the service operation, so the API, UI, CLI, schedules, and workers all share the same check. See `ENTITLEMENT_ENFORCEMENT.md` for the full map.

## Tenant ownership fix

Before this change, `services.create_engagement` looked up the organization by the submitted name, and `ensure_tenant_membership` then **granted** the caller membership. Any tenant-scoped user could attach themselves to another organization by naming it, or create new organizations.

Now:

- Customer (tenant-scoped) principals act only on their own organization, derived from the authenticated identity.
- A non-matching name is refused (403) and audited as `engagement.create_denied`.
- No tenant or membership is ever created on that path.
- Platform operators keep the tenant-by-name provisioning workflow.

## Components

| Module | Responsibility |
|---|---|
| `features.py` | Stable feature ids, the Basic subset, and the feature-to-RBAC mapping |
| `catalogue.py` | Versioned plan definitions, seeding, create/edit/publish/archive |
| `lifecycle.py` | Normalized statuses and the paid-access rules table |
| `entitlements.py` | Resolution, decisions, guards, structured errors, and the UI cache |
| `usage.py` | Plan quotas and per-period included credits on the existing ledger |
| `service.py` | Lifecycle transitions, provider sync, checkout, portal, and admin actions |
| `billing/base.py`, `billing/stripe.py` | Provider interface and the Stripe adapter |
| `billing/webhooks.py` | Verified, deduplicated, order-safe event processing |
| `notifications.py` | Idempotent email outbox |
| `reconcile.py` | Scheduled sync, retries, expiry, and alerts |
| `routes.py` | Customer, admin, and webhook APIs and pages |

Persistence uses the existing MongoDB database. The new collections are `subscription_plans`, `subscriptions`, `subscription_history`, `billing_accounts`, `billing_events`, `checkout_sessions`, and `notification_outbox`. Their indexes are created by migration `0007_subscriptions`.

## Status rules

| State | Basic | Paid features |
|---|---|---|
| none / incomplete / incomplete_expired | yes | no |
| active | yes | until `current_period_end` (+ optional leeway, default 0) |
| trialing | yes | only if the plan sets `trial_grants_features` (Attestra never creates trials) |
| past_due | yes | only within `ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS` (default 0) |
| unpaid / expired / suspended | yes | no |
| cancel_at_period_end | yes | until the paid-through period end |
| cancelled | yes | only while a paid-through period remains |
| manual grant (admin) | yes | while active and before the optional `expires_at` |

Paid access is computed at decision time against stored period end dates. Expiry therefore takes effect even when a webhook is delayed or lost.
