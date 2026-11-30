"""Organization subscriptions, plan catalogue, feature entitlements, and billing.

Submodules are imported lazily by callers to avoid import cycles with
[[attestra/services.py]]:

* ``features`` — stable feature ids (fail-closed catalogue)
* ``catalogue`` — versioned plan definitions (admin-configurable)
* ``lifecycle`` — normalized statuses and the paid-access rules
* ``entitlements`` — centralized Layer-3 decisions and guards
* ``usage`` — plan quotas + included credits on the existing ledger
* ``service`` — lifecycle, checkout, provider sync, admin actions
* ``billing`` — provider interface, Stripe adapter, verified webhooks
* ``reconcile`` / ``notifications`` — scheduled sync and the email outbox
"""
# @lat: [[subscriptions]]
