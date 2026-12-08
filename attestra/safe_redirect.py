"""VAPT F-22: validate user-controlled redirect targets (``next`` and friends).

Only a same-site *relative path* is accepted: a single leading ``/`` (never ``//``), no scheme or
host, no backslash, no control characters / whitespace (browsers strip tabs and newlines inside
URLs, which turns ``/<TAB>/evil.com`` into ``//evil.com``), and no percent-encoded slash or
backslash as the first path character. Anything else falls back to the default (``/``).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_MAX_LEN = 2048
_BAD_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
_ENCODED_SLASH_START = re.compile(r"^/(?:%2f|%5c|%09|%0a|%0d|%00)", re.I)


def safe_next_path(target: object, default: str = "/") -> str:
    """Return ``target`` when it is a safe relative path, otherwise ``default``."""
    if not isinstance(target, str) or not target or len(target) > _MAX_LEN:
        return default
    if not target.startswith("/") or target.startswith("//"):
        return default
    if _BAD_CHARS.search(target) or _ENCODED_SLASH_START.match(target):
        return default
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return default
    return target