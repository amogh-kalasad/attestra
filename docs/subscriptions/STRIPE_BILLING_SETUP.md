# Stripe Billing setup

Attestra uses Stripe Billing through its REST API (`attestra/subscriptions/billing/stripe.py`, over `httpx`) with the pinned version `STRIPE_API_VERSION` (default `2025-03-31.basil`). Payment details are collected only on Stripe-hosted pages. Attestra never sees or stores card numbers or CVVs.

## 1. Test mode first

1. In the Stripe Dashboard, switch to **Test mode**.
2. **Products & Prices**: create one Product per paid plan. Add a recurring **monthly** and/or **annual** Price in the plan's currency. Note the `price_…` ids and the `prod_…` id.
3. **Billing portal** (Settings → Billing → Customer portal): enable invoice history, payment-method updates, and cancellation (at period end). Optionally enable plan switching between the same Prices.
4. **API key**: create a restricted key (`rk_test_…`) with write access to Customers, Checkout Sessions, Subscriptions, and Billing Portal sessions, and read access to Invoices and Prices. A standard `sk_test_…` key also works.
5. **Webhook endpoint**: `https://<your-host>/api/billing/webhooks/stripe`. Pin the endpoint API version to `STRIPE_API_VERSION` and select these events:
   - `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, `checkout.session.expired`
   - `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `customer.subscription.paused`, `customer.subscription.resumed`
   - `invoice.paid`, `invoice.payment_succeeded`, `invoice.payment_failed`, `invoice.payment_action_required`

   Copy the signing secret (`whsec_…`). For local development, `stripe listen --forward-to localhost:8000/api/billing/webhooks/stripe` prints a CLI-specific secret.
6. Configure Attestra:
   ```
   APP_ENV=development
   ATTESTRA_BILLING_PROVIDER=stripe
   ATTESTRA_BILLING_MODE=test
   STRIPE_SECRET_KEY=rk_test_...
   STRIPE_WEBHOOK_SECRET=whsec_...
   ATTESTRA_PUBLIC_URL=http://127.0.0.1:8000
   ```
7. As a platform admin, open **/admin/plans → Professional**. Set the currency, the monthly/annual display amounts, and the Stripe price ids, then review the features and limits and **Publish**.
8. Run an end-to-end test-mode purchase with card `4242 4242 4242 4242` (any future expiry and any CVC). Failure paths use Stripe's documented test cards, such as `4000 0000 0000 0341` (attaches, then fails) for payment-failure flows.

## 2. What Attestra sends

- **Customer**: created once per organization (idempotency key `attestra-customer-<tenant>`) with metadata `attestra_tenant_id`. The mapping is stored in `billing_accounts`; the browser never supplies a customer id.
- **Checkout Session**: `mode=subscription` with one line item, the catalogue's price id for the selected interval. It also carries `client_reference_id` and `metadata` / `subscription_data.metadata` (tenant, plan id, plan version, interval), plus success and cancel URLs. Repeated clicks reuse the open session.
- **Plan change**: an upgrade sets `proration_behavior=always_invoice`, `payment_behavior=pending_if_incomplete` (the price switches only after payment). A downgrade sets `proration_behavior=none`, and Attestra keeps current access until the period ends.
- **Cancel**: `cancel_at_period_end=true` by default. Immediate cancellation (`DELETE /v1/subscriptions/{id}`) requires explicit confirmation.

## 3. How events are trusted

1. The `Stripe-Signature` `v1` HMAC-SHA256 over `"{t}.{raw body}"` is verified in constant time, with a timestamp tolerance (`ATTESTRA_BILLING_WEBHOOK_TOLERANCE_S`, default 300 s).
2. The event is stored once (unique provider event id); duplicates return the stored outcome.
3. Attestra **retrieves the subscription from Stripe** instead of trusting the payload, so out-of-order events converge on provider truth.
4. The organization is resolved from the stored customer mapping. The metadata tenant must match; otherwise the event is dead-lettered.
5. The event's `livemode` must match `ATTESTRA_BILLING_MODE`. Test events are ignored by live deployments.
6. The price must map to a plan version. An unknown price records a `plan_mapping_error` and grants nothing.

## 4. Going live (external prerequisite)

Live payments stay disabled until all of the following are true:

- Stripe account activation (merchant onboarding) is complete.
- Live Products and Prices exist and are mapped into published plans. Live price ids differ from test ids, so publish a new plan version with the live ids.
- A live webhook endpoint (HTTPS) and its `whsec_` secret are configured.
- `APP_ENV=production`, `ATTESTRA_BILLING_MODE=live`, and a live key are set. Startup refuses mismatched combinations.
- A real low-value live transaction and refund have been verified end to end.

**Status of this repository**: the adapter and flows are covered by automated tests against a Stripe test-mode double. Verification against real Stripe test-mode and live credentials has **not** been performed here and is an external deployment prerequisite.
