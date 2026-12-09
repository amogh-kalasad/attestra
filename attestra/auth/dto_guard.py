"""Server-side DTO field whitelisting / mass-assignment guard (docx Phase 1 §2.4).

Request models that inherit :class:`GuardedModel` accept only their declared fields.
Undeclared *protected* fields (identity, tenant, ownership, role, privilege, account
status, subscription / billing, registration ids and system metadata) are dropped before
validation and the attempt is logged (field *names* only, never values). Other unknown
fields keep Pydantic's default behaviour (ignored), so legitimate existing clients keep
working.

``ATTESTRA_DTO_STRICT=1`` rejects such requests with HTTP 422 instead of ignoring the
fields. A model that legitimately takes one of these names (e.g. ``InviteIn.role``)
declares it, and the service layer authorizes the value (assignable roles, tenant scope).
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, model_validator

log = logging.getLogger("attestra.authz")


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


#: Never client-settable unless the model declares the field explicitly.
PROTECTED_FIELDS: frozenset[str] = frozenset(
    _norm(n)
    for n in (
        # identity / actor
        "id", "_id", "uid", "user_id", "userId", "actor", "actor_id", "username_owner", "principal",
        "created_by", "updated_by", "approved_by", "signed_by", "submitted_by", "deleted_by", "recorded_by",
        # tenant / organization ownership
        "tenant_id", "tenantId", "tenant_ids", "org_id", "organization_id", "organisation_id", "owner_id",
        "owner_user_id", "owned_by", "account_id", "workspace_id", "membership", "memberships",
        # roles / privileges
        "role", "roles", "role_id", "is_admin", "admin", "is_superuser", "superuser", "is_staff", "staff",
        "permissions", "scopes", "privileges", "groups", "is_platform_admin",
        # account status
        "active", "is_active", "disabled", "status_locked", "account_status", "verified", "email_verified",
        "mfa_enabled", "password_hash", "api_key_hash", "token_hash", "failed_logins", "locked_until",
        # subscription / billing
        "plan", "plan_id", "subscription", "subscription_id", "subscription_status", "billing_owner",
        "billing_owner_id", "stripe_customer_id", "customer_id", "credits", "credit_balance", "balance",
        "entitlements", "trial_ends_at", "paid_until",
        # registration / system metadata
        "registration_id", "invite_id", "created_at", "updated_at", "deleted_at", "version", "hash",
        "prev_hash", "seal", "sealed_at", "signature",
    )
)


def strict_mode() -> bool:
    return (os.environ.get("ATTESTRA_DTO_STRICT", "0") or "").strip().lower() in ("1", "true", "yes", "on")


def protected_extras(model: type[BaseModel], data: dict[str, Any]) -> list[str]:
    """Protected field names in ``data`` that ``model`` does not declare (names only)."""
    declared: set[str] = set()
    for name, info in model.model_fields.items():
        declared.add(name)
        if info.alias:
            declared.add(info.alias)
    return sorted(
        k for k in data if isinstance(k, str) and k not in declared and _norm(k) in PROTECTED_FIELDS
    )


class GuardedModel(BaseModel):
    """Base for request DTOs: undeclared protected fields never reach the service layer."""

    model_config = ConfigDict(extra="ignore")

    @model_validator(mode="before")
    @classmethod
    def _drop_protected_fields(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        hits = protected_extras(cls, data)
        if not hits:
            return data
        log.warning("mass-assignment attempt model=%s fields=%s", cls.__name__, ",".join(hits[:20]))
        if strict_mode():
            raise ValueError(f"field(s) not allowed: {', '.join(hits[:20])}")
        return {k: v for k, v in data.items() if k not in hits}


__all__ = ["PROTECTED_FIELDS", "GuardedModel", "protected_extras", "strict_mode"]
