# Subscriptions

Organization-owned SaaS subscriptions: plan catalogue, feature entitlements, usage/quotas on the existing credit ledger, Stripe Billing, verified webhooks, reconciliation, and administration.

Subscriptions belong to the organization (tenant), never to a user. Every member is governed by the organization's entitlements while RBAC still decides what each person may do. Package entry: [[attestra/subscriptions/__init__.py]]. A plain-language overview (draft → publish → per-organization subscription → day-to-day checks) lives in `README.md` under "Subscriptions, pricing, and billing". Operator docs live in `docs/subscriptions/`.

## Access-control layers

Four independent layers must all allow a protected operation; none overrides another.

1. Authentication — the existing API key / OIDC / session principal ([[attestra/api.py#get_principal]]).
2. RBAC + tenant authorization — [[attestra/auth/roles.py#has_permission]] and [[attestra/services.py#tenant_ids_for]].
3. Subscription entitlement — [[attestra/subscriptions/entitlements.py#check_tenant_feature]].
4. Usage/quotas — plan limits in [[attestra/subscriptions/usage.py#require_quota]] and test-run credits in [[attestra/credits/service.py#consume_for_scan_admit]].

[[attestra/subscriptions/entitlements.py#authorize_feature]] combines layers 1–3 for a principal. A platform admin is not a bypass: entitlements are evaluated for the *target* organization; exceptions go through audited manual grants or reclassification.

`SUBSCRIPTION_SERVICE` keeps meaning credit enforcement only ([[attestra/config.py#subscription_enforcement_enabled]]); entitlement enforcement is the separate `ATTESTRA_SUBSCRIPTIONS_ENABLED` ([[attestra/subscriptions/settings.py#entitlements_enforced]]).

## Organization classification

Tenants carry `account_type`: `customer` (subscription-governed) or `managed` (operator-run).

Public registration creates `customer` tenants ([[attestra/users/registration.py#register_customer]]); operator paths (CLI, staff engagement provisioning via [[attestra/services.py#get_or_create_tenant]]) create `managed` tenants whose features come from the private published `managed` plan. A missing value resolves to `customer` (fail closed) in [[attestra/subscriptions/entitlements.py#account_type]]. Reclassification is admin-only and audited ([[attestra/subscriptions/service.py#set_account_type]]).

## Feature catalogue

Stable feature ids with a Basic subset; unknown ids fail closed.

[[attestra/subscriptions/features.py#FEATURES]] lists every id (portal, engagements, targets, testing, findings, reports, team, platform). [[attestra/subscriptions/features.py#BASIC_FEATURES]] is the read-only portal surface every organization keeps. [[attestra/subscriptions/features.py#FEATURE_PERMISSIONS]] maps features to the RBAC permission the user must also hold.

## Plan catalogue

Administrator-configurable, versioned plans stored as data, never Python conditionals.

[[attestra/subscriptions/catalogue.py]] seeds Basic (published), Managed (private) and Starter/Professional/Enterprise as **drafts without prices or limits** ([[attestra/subscriptions/catalogue.py#seed_catalogue]]). [[attestra/subscriptions/catalogue.py#update_plan]] edits a draft in place or opens a new draft version of a published plan; [[attestra/subscriptions/catalogue.py#publish_plan]] supersedes the old version after [[attestra/subscriptions/catalogue.py#publish_problems]] passes; [[attestra/subscriptions/catalogue.py#archive_plan]] stops offering a plan. Subscriptions keep the exact `(plan_id, version)` they bought, so edits never change existing commercial terms. Prices map to provider price ids per interval; unconfigured prices display as "Not configured", never zero ([[attestra/subscriptions/catalogue.py#format_money]]).

## Lifecycle and paid-access rules

Normalized internal states and the rules table that decides paid access at decision time.

[[attestra/subscriptions/lifecycle.py#paid_access]] implements: none/incomplete/unpaid/expired/suspended → Basic; active → until `current_period_end` (+ optional sync leeway, default 0); cancel-at-period-end and cancelled → until the paid-through end; trialing → only when the plan sets `trial_grants_features`; past_due → only within the configured grace (default 0 days); manual grants → active until optional `expires_at`. Because the period end is checked on every decision, expiry is enforced even when a webhook is late or lost.

## Entitlement decisions

Central guards used by services, routes, workers, and templates.

[[attestra/subscriptions/entitlements.py#resolve]] reads authoritative state from MongoDB. [[attestra/subscriptions/entitlements.py#require_tenant_feature]] and [[attestra/subscriptions/entitlements.py#require_engagement_feature]] raise [[attestra/subscriptions/entitlements.py#EntitlementDenied]] (a [[attestra/services.py#ServiceError]]) with a structured [[attestra/subscriptions/entitlements.py#Decision]] and write a `subscription.feature_denied` audit event. Payment/plan reasons map to HTTP 402, authorization reasons to 403/404, unavailable state to 503 ([[attestra/subscriptions/entitlements.py#entitlement_http_exception]]). Protected operations never use the cache; [[attestra/subscriptions/entitlements.py#cached]] only feeds UI rendering, is bounded by `ATTESTRA_ENTITLEMENT_CACHE_TTL` (≤300 s) and never outlives the entitlement's own expiry.

### Enforcement points

Where the guard runs; routes are never the only check.

- Engagements: [[attestra/services.py#create_engagement]] (plus engagement quota), [[attestra/services.py#update_engagement]].
- Targets/scope: [[attestra/services.py#add_asset]], [[attestra/services.py#remove_asset]], ownership verification, scope rules, [[attestra/services.py#add_authorization]].
- Testing: [[attestra/services.py#request_scan]] before any credit debit; [[attestra/runner/gate.py#check]] at admission *and* immediately before worker execution; automated VAPT create/run in [[attestra/automated_vapt/core/orchestrator.py#create_execution]] / [[attestra/automated_vapt/core/orchestrator.py#run_execution]]; AASI run start; schedules; result imports.
- Findings/reports: [[attestra/services.py#transition]], risk acceptance, [[attestra/reports/render.py#generate_report]], every data export route (`report.export`).
- Compliance workflows (ISO SoA/NC/sampling, PCI ASV/segmentation, control confirmation): `advanced.compliance`.
- Team: invites require `team.invite` and respect the seat limit ([[attestra/users/mongo_service.py#create_invite]]).
- Retests: [[attestra/retest.py#request_retest]] requires `retest.request`; share links ([[attestra/share/service.py#create_share]]) and AI drafts require `report.advanced`.
- Reserved, not yet gating: `api.access`, `team.manage`, `advanced.analytics`.

### Safe-stop policy

What happens to queued and running work when access is revoked.

A job queued before revocation is refused by the gate before it starts and its admission credit is refunded under the pre-start policy ([[attestra/jobs/durable.py#_refund_unstarted]], [[attestra/credits/service.py#refund_unstarted_run]]); a queued automated-VAPT execution is marked failed before running. Already-running assessments are not interrupted, so evidence and target state stay consistent.

## Tenant ownership for customer operations

Customer principals act only on their own organization; names and ids from requests are not authorization sources.

[[attestra/services.py#customer_tenant_for]] derives the tenant from the authenticated principal (home tenant or sole membership); a non-matching tenant name is refused with [[attestra/services.py#TenantScopeError]] and audited as `engagement.create_denied`. [[attestra/services.py#ensure_tenant_membership]] now refuses instead of granting membership, closing the former path where any tenant-scoped user could attach themselves to another organization by naming it. Unrestricted operators keep the tenant-by-name provisioning workflow.

## Usage and quotas

Plan limits and included credits, kept separate from feature entitlements.

[[attestra/subscriptions/usage.py#require_quota]] enforces `engagements` (active engagements) and `users` (seats, pending invites counted) limits. [[attestra/subscriptions/usage.py#grant_period_credits]] grants `included_credits_per_period` through [[attestra/persistence/mongo/repositories/ops.py#CreditRepository#allocate]] with an idempotency key bound to the subscription and period start, so duplicate webhooks or reconciliation passes never double-grant. Unused balances are not reset. The credit check in [[attestra/services.py#request_scan]] runs after the entitlement check, so credits cannot unlock a feature and a subscription cannot bypass an exhausted balance.

## Persistence

MongoDB collections and indexes for subscriptions (no second database).

Collections in [[attestra/persistence/mongo/collections.py#SUBSCRIPTION_COLLECTIONS]]; indexes in [[attestra/persistence/mongo/indexes.py#ensure_subscription_indexes]] (one published version per plan, one subscription per tenant, unique provider subscription/customer/event/session ids, unique outbox dedup key). Repositories in [[attestra/subscriptions/repository.py]]; subscription writes use compare-and-set on `rev` ([[attestra/subscriptions/repository.py#SubscriptionRepository#update_if_rev]]) so concurrent webhook/admin/reconciler writers never lose updates.

### Migration 0007

Additive, idempotent migration that introduces subscriptions and classifies existing organizations.

[[attestra/persistence/mongo/migrations/__init__.py#_m0007_subscriptions]] creates collections and indexes, seeds the catalogue, and classifies tenants lacking `account_type`: self-registration evidence in the audit log → `customer`; everything else → `managed` with `classification_review_required` for administrator review. It never converts the legacy `plan` string into a subscription and leaves credits, ledger rows, engagements, and reports untouched.

## Subscription service

Lifecycle transitions, checkout, provider sync, and administrator actions.

[[attestra/subscriptions/service.py#apply_provider_state]] is the only path from provider state to Attestra state: it verifies livemode, resolves the organization from the stored customer mapping (metadata must agree, else [[attestra/subscriptions/service.py#TenantMismatch]]), keeps the stored plan version while its price still matches, defers period-end downgrades, and preserves administrative holds. [[attestra/subscriptions/service.py#start_checkout]] creates or reuses a hosted session for a published, public, purchasable plan; [[attestra/subscriptions/service.py#confirm_checkout_return]] only displays status (a redirect is never proof of payment). [[attestra/subscriptions/service.py#change_plan]] prorates upgrades (switching only once paid) and schedules downgrades for period end. Admin actions — [[attestra/subscriptions/service.py#assign_manual]], [[attestra/subscriptions/service.py#suspend]], [[attestra/subscriptions/service.py#resume_hold]], [[attestra/subscriptions/service.py#admin_cancel]] — require a reason, are audited, and never fabricate a payment.

## Billing provider

Replaceable provider interface; Stripe Billing is the first adapter.

[[attestra/subscriptions/billing/base.py#BillingProvider]] defines checkout, portal, retrieve/cancel/resume/change, invoices, and webhook verification over normalized objects ([[attestra/subscriptions/billing/base.py#ProviderSubscription]], [[attestra/subscriptions/billing/base.py#NormalizedEvent]]). Transient failures raise [[attestra/subscriptions/billing/base.py#ProviderUnavailable]] and are never treated as downgrades.

### Stripe adapter

REST calls with a pinned API version, idempotency keys, and raw-body signature verification.

[[attestra/subscriptions/billing/stripe.py#StripeProvider]] maps Stripe statuses with [[attestra/subscriptions/billing/stripe.py#normalize_status]], reads billing periods from subscription items (API `2025-03-31.basil`+) with a legacy fallback in [[attestra/subscriptions/billing/stripe.py#parse_subscription]], and verifies `Stripe-Signature` `v1` HMACs with a timestamp tolerance in [[attestra/subscriptions/billing/stripe.py#verify_signature]].

## Webhooks

Durable, deduplicated, order-safe processing of verified provider events.

[[attestra/subscriptions/billing/webhooks.py#receive]] verifies the signature, stores the event once per provider event id, and leases it for [[attestra/subscriptions/billing/webhooks.py#process]], which re-retrieves the authoritative subscription (so out-of-order deliveries converge on provider truth). Outcomes: `processed`, `ignored` (unused type or livemode mismatch), `failed` (transient, retried with backoff), `dead_letter` (unmapped customer, tenant mismatch, repeated rejection). [[attestra/subscriptions/billing/webhooks.py#requeue]] lets admins recover failed events.

## Notifications outbox

Idempotent subscription emails delivered off the webhook path.

[[attestra/subscriptions/notifications.py#enqueue]] writes one outbox row per dedup key derived from the provider event; [[attestra/subscriptions/notifications.py#deliver_pending]] sends through the existing mailer with retry/backoff so slow SMTP never blocks payment processing.

## Reconciliation

Scheduled re-sync with the provider; never grants access on failure.

[[attestra/subscriptions/reconcile.py#run]] (maintenance tick or `attestra billing reconcile`) retries failed events, re-syncs subscriptions whose period ended, whose sync is stale, or that are flagged, expires manual grants, delivers notifications, records discrepancies, and raises alert signals. A Mongo lease prevents overlapping runs; on provider errors stored state is left unchanged and flagged for retry.

## Routes

Customer, admin, and webhook endpoints plus server-rendered pages.

[[attestra/subscriptions/routes.py]] serves `/api/plans`, `/api/subscription*` (status, usage, history, invoices, checkout, portal, cancel, resume, change-plan), `/api/admin/*` (plans, subscriptions, tenant grant/suspend/resume/cancel/reconcile/account-type, billing events, reconcile), `/api/billing/webhooks/stripe`, and pages `/pricing`, `/account/subscription`, `/subscription/required`, `/admin/plans`, `/admin/subscriptions`, `/admin/tenants/{id}/subscription`, `/admin/billing/events`. API permission gates use [[attestra/subscriptions/routes.py#_perm]] (same denial audit and `attestra_permission` introspection as [[attestra/api.py#require]]); admin HTML pages use [[attestra/subscriptions/routes.py#_ui_admin]]. Request bodies forbid unknown fields, so client-supplied prices, customer ids, or tenant ids are rejected. Billing form POSTs add a same-origin check on top of `SameSite=Lax` cookies. Uncaught denials render the upgrade page for browsers and structured JSON for API clients ([[attestra/subscriptions/routes.py#entitlement_denied_handler]]).

## Configuration

Environment settings validated at startup by [[attestra/subscriptions/settings.py#validate]] (called from [[attestra/config.py#validate_runtime_config]]).

`ATTESTRA_SUBSCRIPTIONS_ENABLED` (default on; off only in local/test/development), `ATTESTRA_BILLING_PROVIDER` (`none`|`stripe`), `ATTESTRA_BILLING_MODE` (`test`|`live`; live requires `APP_ENV=production` and live keys; production with a provider requires live), `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_API_VERSION`, `ATTESTRA_PUBLIC_URL` / `ATTESTRA_BILLING_RETURN_URL` / `ATTESTRA_BILLING_CANCEL_URL` (https in staging/production), `ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS` (default 0), `ATTESTRA_BILLING_PERIOD_LEEWAY_MINUTES` (default 0), `ATTESTRA_ENTITLEMENT_CACHE_TTL`, `ATTESTRA_BILLING_RECONCILIATION_ENABLED`, `ATTESTRA_BILLING_RECONCILE_INTERVAL_S`, `ATTESTRA_BILLING_CONTACT_SALES_URL`.
