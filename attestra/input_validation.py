"""Schema-style server-side input validation for user-editable text (gap remediation S2, docx 3.1).

Applied at the service layer (``services.create_engagement`` / ``update_engagement`` /
``get_or_create_tenant`` / ``add_asset`` / ``transition`` / ``confirm_control``) and in
self-service registration, so the REST API, the server-rendered UI, the CLI and the
discovery/crawl importers all pass through the same rules.

Design (deliberately NOT a global character blacklist):

* explicit type (``str`` only: dicts/lists are rejected, which also blocks Mongo operator
  injection such as ``{"$ne": ""}`` reaching a query through a text field);
* Unicode NFC normalisation and trimming; legitimate Unicode (accents, CJK, RTL text,
  ``&``, ``'``, ``<``) is preserved and stored verbatim;
* minimum / maximum length;
* C0/C1 control characters and NUL rejected (tab/newline allowed only in multi-line
  fields); bidi override/isolate controls rejected in single-line identifiers (spoofing);
* format checks for emails;
* error messages name the field and the rule, never echo the submitted value.

Output encoding stays where it belongs: Jinja autoescape for HTML pages and reports
(``web.ui.templates`` and ``reports.render``), JSON encoding for the API. Stored HTML
such as ``<script>`` is therefore inert when rendered; this module does not try to
"sanitize" it away (that would corrupt business data such as finding titles).
"""
# @lat: [[interfaces#Configuration#Production hardening controls]]

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

# Field length limits (characters). Aligned with the SQL column widths in models.py where
# they exist (String(200) names / contacts, String(500) asset identifier is enforced by
# the backends; 2048 here keeps long crawl URLs from failing validation outright).
NAME_MAX = 200
SHORT_MAX = 100
EMAIL_MAX = 254
IDENTIFIER_MAX = 2048
NOTE_MAX = 10_000
LIST_MAX_ITEMS = 100

_C0_C1 = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_C0_C1_SINGLE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_BIDI_CTRL = re.compile("[\u202a-\u202e\u2066-\u2069]")
_EMAIL = re.compile(r"^[^@\s<>()\[\]\\,;:\"]{1,64}@[^@\s<>()\[\]\\,;:\"]+\.[^@\s<>()\[\]\\,;:\"]{2,}$")


class InputValidationError(ValueError):
    """Invalid user input. ``str(exc)`` is safe to show (never contains the submitted value)."""

    def __init__(self, field: str, rule: str):
        self.field = field
        self.rule = rule
        super().__init__(f"{field}: {rule}")


def clean_text(
    value,
    *,
    field: str,
    max_len: int = NAME_MAX,
    min_len: int = 0,
    multiline: bool = False,
    required: bool = False,
    exc: type[Exception] | None = None,
) -> str:
    """Validate and normalise one text field. Returns the cleaned string ('' when empty)."""
    try:
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise InputValidationError(field, "must be text")
        text = unicodedata.normalize("NFC", value)
        if multiline:
            text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
            if _C0_C1.search(text):
                raise InputValidationError(field, "contains control characters")
        else:
            text = text.strip()
            if _C0_C1_SINGLE.search(text):
                raise InputValidationError(field, "contains control characters or line breaks")
            if _BIDI_CTRL.search(text):
                raise InputValidationError(field, "contains bidirectional override characters")
        if required and not text:
            raise InputValidationError(field, "is required")
        if text and len(text) < min_len:
            raise InputValidationError(field, f"must be at least {min_len} characters")
        if len(text) > max_len:
            raise InputValidationError(field, f"must be at most {max_len} characters")
        return text
    except InputValidationError as e:
        if exc is not None:
            raise exc(str(e)) from e
        raise


def clean_email(value, *, field: str = "email", required: bool = False, exc: type[Exception] | None = None) -> str:
    """Single-line, <= 254 chars, ``local@domain.tld``; domain lower-cased; IDN letters allowed."""
    text = clean_text(value, field=field, max_len=EMAIL_MAX, required=required, exc=exc)
    if not text:
        return ""
    if not _EMAIL.match(text):
        err = InputValidationError(field, "is not a valid email address")
        if exc is not None:
            raise exc(str(err)) from err
        raise err
    local, _, domain = text.rpartition("@")
    return f"{local}@{domain.lower()}"


def clean_list(
    values: Iterable | None,
    *,
    field: str,
    item_max_len: int = SHORT_MAX,
    max_items: int = LIST_MAX_ITEMS,
    exc: type[Exception] | None = None,
) -> list[str]:
    """List of single-line strings: each item validated, blanks dropped, order kept, de-duplicated."""
    if values is None:
        return []
    if isinstance(values, (str, bytes, dict)):
        err = InputValidationError(field, "must be a list")
        if exc is not None:
            raise exc(str(err)) from err
        raise err
    out: list[str] = []
    for v in values:
        item = clean_text(v, field=field, max_len=item_max_len, exc=exc)
        if item and item not in out:
            out.append(item)
    if len(out) > max_items:
        err = InputValidationError(field, f"must have at most {max_items} items")
        if exc is not None:
            raise exc(str(err)) from err
        raise err
    return out


def safe_validation_errors(errors: Iterable[dict]) -> list[dict]:
    """Strip submitted values (``input``), ``ctx`` and doc URLs from pydantic/FastAPI 422 detail.

    Keeps ``loc`` / ``msg`` / ``type`` so existing API clients still get field-level errors,
    without the response reflecting a password or other sensitive input back.
    """
    out: list[dict] = []
    for err in errors or []:
        try:
            row = {"loc": list(err.get("loc") or ()), "msg": str(err.get("msg") or "invalid value"),
                   "type": str(err.get("type") or "value_error")}
        except AttributeError:
            row = {"loc": [], "msg": "invalid value", "type": "value_error"}
        out.append(row)
    return out
