"""RFC 9116 ``/.well-known/security.txt`` served by the app (gap-remediation 6.2).

Off unless ``ATTESTRA_SECURITY_CONTACT`` is set: without a real contact the route
answers 404 rather than publish a made-up address.

Environment:

* ``ATTESTRA_SECURITY_CONTACT`` (required to enable) - comma-separated ``mailto:``,
  ``https:`` or ``tel:`` URIs; a bare e-mail address gets ``mailto:``.
* ``ATTESTRA_SECURITY_TXT_EXPIRES`` - fixed RFC 3339 date; default is a rolling
  date 180 days ahead (RFC 9116 asks for less than a year).
* ``ATTESTRA_SECURITY_POLICY_URL`` - optional ``Policy:`` (https URL).
* ``ATTESTRA_SECURITY_TXT_LANGUAGES`` - ``Preferred-Languages`` (default ``en``).
* ``ATTESTRA_PUBLIC_URL`` - when https, adds ``Canonical:``.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse

public_router = APIRouter(include_in_schema=False)

CONTACT_ENV = "ATTESTRA_SECURITY_CONTACT"
EXPIRES_ENV = "ATTESTRA_SECURITY_TXT_EXPIRES"
POLICY_ENV = "ATTESTRA_SECURITY_POLICY_URL"
LANG_ENV = "ATTESTRA_SECURITY_TXT_LANGUAGES"
DEFAULT_LIFETIME_DAYS = 180

_EMAIL_RE = re.compile(r"^[^@\s:/]+@[^@\s:/]+\.[^@\s:/]+$")
_URI_RE = re.compile(r"^(?:mailto:[^\s]+@[^\s]+|https://[^\s]+|tel:\+?[0-9 ()-]+)$", re.IGNORECASE)
_LANG_RE = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$")


def _clean(value: str) -> str:
    """Single line, no field injection via CR/LF."""
    return re.sub(r"[\r\n]+", " ", value or "").strip()


def contacts() -> list[str]:
    out: list[str] = []
    for part in (os.environ.get(CONTACT_ENV) or "").split(","):
        item = _clean(part)
        if not item:
            continue
        if _EMAIL_RE.match(item):
            item = f"mailto:{item}"
        if _URI_RE.match(item):
            out.append(item)
    return out


def _expires(now: datetime | None = None) -> str:
    fixed = _clean(os.environ.get(EXPIRES_ENV) or "")
    if fixed:
        try:
            dt = datetime.fromisoformat(fixed[:-1] + "+00:00" if fixed.endswith(("Z", "z")) else fixed)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass  # fall back to the rolling date rather than publish a bad field
    base = (now or datetime.now(UTC)).astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    return (base + timedelta(days=DEFAULT_LIFETIME_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")


def render(now: datetime | None = None) -> str | None:
    """security.txt body, or None when no valid contact is configured."""
    found = contacts()
    if not found:
        return None
    lines = [f"Contact: {c}" for c in found]
    lines.append(f"Expires: {_expires(now)}")
    langs = [x.strip() for x in _clean(os.environ.get(LANG_ENV) or "en").split(",") if _LANG_RE.match(x.strip())]
    if langs:
        lines.append(f"Preferred-Languages: {', '.join(langs)}")
    policy = _clean(os.environ.get(POLICY_ENV) or "")
    if policy.lower().startswith("https://") and " " not in policy:
        lines.append(f"Policy: {policy}")
    public = _clean(os.environ.get("ATTESTRA_PUBLIC_URL") or "").rstrip("/")
    if public.lower().startswith("https://") and " " not in public:
        lines.append(f"Canonical: {public}/.well-known/security.txt")
    return "\n".join(lines) + "\n"


@public_router.get("/.well-known/security.txt")
def security_txt() -> PlainTextResponse:
    body = render()
    if body is None:
        return PlainTextResponse("Not Found\n", status_code=404)
    return PlainTextResponse(body, media_type="text/plain; charset=utf-8")
