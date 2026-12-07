"""API routes for engagement auth credential profiles."""
# @lat: [[interfaces#Auth-web credential profiles]]

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from attestra import db, services
from attestra.auth.roles import has_permission
from attestra.auth_web import profiles as svc

api_router = APIRouter(prefix="/api/auth-web", tags=["auth-web"])


def _principal(request: Request):
    from attestra.api import get_principal

    return get_principal(request)


def _err(e: Exception) -> HTTPException:
    if isinstance(e, LookupError):
        return HTTPException(404, str(e).strip("'\""))
    msg = str(e)
    return HTTPException(403 if "not allowed" in msg else 400, msg)


class ProfileCreateIn(BaseModel):
    label: str = Field(..., min_length=1, max_length=200)
    role_name: str = ""
    purpose: str = ""
    method: str = "form"
    login_url: str = ""
    username: str | None = Field(default=None, description="Form-login account username; stored in config, not the secret")
    username_field: str | None = Field(default=None, description="HTML form field name for username")
    password_field: str | None = Field(default=None, description="HTML form field name for password")
    username_selector: str = ""
    password_selector: str = ""
    submit_selector: str = ""
    success_url_contains: str = ""
    verify_url: str | None = Field(default=None, description="Logged-in page used for pre-scan session check")
    secret: str | None = Field(default=None, description="Accepted once; never echoed")
    secret_ref: str | None = None
    asset_id: int | None = None
    config: dict | None = None
    extra_headers: str | None = Field(default=None, description="Non-secret 'Name: value' lines")
    extra_cookies: str | None = Field(
        default=None, description="Encrypted 'name=value; name2=value2' cookies; accepted once, never echoed"
    )
    refresh_cookie_secret: str | None = Field(
        default=None,
        description="Refresh cookie value (or name=value); stored encrypted in extra cookies, never echoed",
    )
    # Optional form-login token pickup (token apps such as Juice Shop); stored in config.
    login_body_format: str | None = Field(default=None, description="form (default) or json")
    json_username_field: str | None = Field(default=None, description="JSON key for the username (default email)")
    json_password_field: str | None = Field(default=None, description="JSON key for the password (default password)")
    token_json_path: str | None = Field(default=None, description="Token path in the login JSON reply; blank = auto-detect")
    token_header_name: str | None = Field(default=None, description="Header carrying the token (default Authorization)")
    token_prefix: str | None = Field(default=None, description="Token value prefix (default 'Bearer ')")


_LOGIN_CONFIG_FIELDS = (
    "username",
    "username_field",
    "password_field",
    "verify_url",
    "login_body_format",
    "json_username_field",
    "json_password_field",
    "token_json_path",
    "token_header_name",
    "token_prefix",
)


def _config_with_login_token_fields(body: ProfileCreateIn) -> dict | None:
    cfg = dict(body.config or {}) if body.config is not None else None
    for key in _LOGIN_CONFIG_FIELDS:
        val = getattr(body, key, None)
        if val is None:
            continue
        text = str(val).strip() if isinstance(val, str) else val
        if text == "" or text is None:
            continue
        if cfg is None:
            cfg = {}
        cfg[key] = text
    return cfg


class RotateIn(BaseModel):
    secret: str = Field(..., min_length=1, description="New secret; never echoed")


@api_router.get("/engagements/{eid}/auth-profiles")
def list_auth_profiles(eid: int, principal=Depends(_principal)):
    if not has_permission(principal.role, "engagement.read"):
        raise HTTPException(403, "permission denied: engagement.read")
    try:
        with db.session() as s:
            rows = svc.list_profiles(s, eid, principal)
            return [svc.profile_dict(r) for r in rows]
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e


@api_router.post("/engagements/{eid}/auth-profiles", status_code=201)
def create_auth_profile(eid: int, body: ProfileCreateIn, principal=Depends(_principal)):
    if not has_permission(principal.role, "auth_profile.manage"):
        raise HTTPException(403, "permission denied: auth_profile.manage")
    try:
        with db.session() as s:
            row = svc.create_profile(
                s,
                eid,
                label=body.label,
                role_name=body.role_name,
                purpose=body.purpose,
                method=body.method,
                login_url=body.login_url,
                username_selector=body.username_selector,
                password_selector=body.password_selector,
                submit_selector=body.submit_selector,
                success_url_contains=body.success_url_contains,
                secret_value=body.secret,
                secret_ref=body.secret_ref,
                asset_id=body.asset_id,
                config_json=_config_with_login_token_fields(body),
                extra_headers=body.extra_headers,
                extra_cookies=body.extra_cookies,
                refresh_cookie_secret=body.refresh_cookie_secret,
                actor=principal.actor,
                principal=principal,
            )
            return svc.profile_dict(row)
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e
    except Exception as e:  # noqa: BLE001 - store failures become 400 instead of opaque 500
        from attestra.credentials import SecretsError

        if isinstance(e, SecretsError):
            raise HTTPException(400, str(e) or "could not store secret") from e
        raise



class RefreshConfigIn(BaseModel):
    refresh_url: str | None = None
    refresh_method: str | None = None
    refresh_body: dict | str | None = None
    refresh_content_type: str | None = None
    refresh_cookies: list[str] | str | None = None
    refresh_headers: dict | str | None = None
    refresh_token_json_path: str | None = None
    refresh_apply_as: str | None = None
    refresh_cookie_secret: str | None = Field(
        default=None, description="Refresh cookie value; stored encrypted, never echoed"
    )


@api_router.post("/engagements/{eid}/auth-profiles/{pid}/refresh-config")
def update_auth_profile_refresh_config(eid: int, pid: int, body: RefreshConfigIn, principal=Depends(_principal)):
    if not has_permission(principal.role, "auth_profile.manage"):
        raise HTTPException(403, "permission denied: auth_profile.manage")
    dump = body.model_dump if hasattr(body, "model_dump") else body.dict
    updates = dump(exclude={"refresh_cookie_secret"}, exclude_unset=True)
    try:
        with db.session() as s:
            row = svc.update_refresh_config(
                s,
                eid,
                pid,
                config_updates=updates,
                refresh_cookie_secret=body.refresh_cookie_secret,
                principal=principal,
                actor=principal.actor,
            )
            return svc.profile_dict(row)
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e


@api_router.post("/engagements/{eid}/auth-profiles/{pid}/validate")
def validate_auth_profile(eid: int, pid: int, principal=Depends(_principal)):
    if not has_permission(principal.role, "auth_profile.manage"):
        raise HTTPException(403, "permission denied: auth_profile.manage")
    try:
        with db.session() as s:
            row = svc.validate_profile(s, eid, pid, principal=principal, actor=principal.actor)
            return svc.profile_dict(row)
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e


@api_router.post("/engagements/{eid}/auth-profiles/{pid}/rotate")
def rotate_auth_profile(eid: int, pid: int, body: RotateIn, principal=Depends(_principal)):
    if not has_permission(principal.role, "auth_profile.manage"):
        raise HTTPException(403, "permission denied: auth_profile.manage")
    try:
        with db.session() as s:
            row = svc.rotate_secret(
                s,
                eid,
                pid,
                secret_value=body.secret,
                principal=principal,
                actor=principal.actor,
            )
            return svc.profile_dict(row)
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e


@api_router.post("/engagements/{eid}/auth-profiles/{pid}/revoke")
def revoke_auth_profile(eid: int, pid: int, principal=Depends(_principal)):
    if not has_permission(principal.role, "auth_profile.manage"):
        raise HTTPException(403, "permission denied: auth_profile.manage")
    try:
        with db.session() as s:
            row = svc.revoke_profile(s, eid, pid, principal=principal, actor=principal.actor)
            return svc.profile_dict(row)
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e


@api_router.delete("/engagements/{eid}/auth-profiles/{pid}", status_code=204)
def delete_auth_profile(eid: int, pid: int, principal=Depends(_principal)):
    if not has_permission(principal.role, "auth_profile.manage"):
        raise HTTPException(403, "permission denied: auth_profile.manage")
    try:
        with db.session() as s:
            svc.delete_profile(s, eid, pid, principal=principal, actor=principal.actor)
    except (LookupError, services.ServiceError) as e:
        raise _err(e) from e
