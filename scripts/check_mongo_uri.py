#!/usr/bin/env python3
"""Preflight for Docker Compose: ATTESTRA_MONGODB_URI must point at external MongoDB (Atlas).

Reads the value Compose will interpolate (shell environment first, then the root ``.env``) and
prints only a classification - never the URI, user name or password.

Exit codes: 0 = ok, 1 = missing/empty or unusable inside containers, 2 = suspicious (warning,
only fatal with --strict).

    python scripts/check_mongo_uri.py [--env-file .env] [--strict]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

KEY = "ATTESTRA_MONGODB_URI"


def _read_env_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    value = None
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, val = stripped.partition("=")
        name = name.strip()
        if name.startswith("export "):
            name = name[len("export "):].strip()
        if name == KEY:
            value = val.strip().strip('"').strip("'")
    return value


def classify(uri: str | None) -> tuple[int, str]:
    if uri is None:
        return 1, f"{KEY} is not set (shell or .env). Compose will refuse to start."
    if not uri.strip():
        return 1, f"{KEY} is empty. Compose will refuse to start."
    try:
        parts = urlsplit(uri.strip())
    except ValueError:
        return 1, f"{KEY} is not a parseable URI."
    host_part = parts.netloc.rsplit("@", 1)[-1].lower()
    query = {k.lower(): v for k, v in parse_qs(parts.query).items()}
    if parts.scheme not in ("mongodb", "mongodb+srv"):
        return 1, f"{KEY} must start with mongodb+srv:// (Atlas) or mongodb://."
    if any(h in host_part for h in ("127.0.0.1", "localhost", "[::1]")):
        return 1, (
            f"{KEY} points at localhost. Inside Docker containers that is the container itself, "
            "and Compose no longer runs MongoDB. Set the MongoDB Atlas URI."
        )
    if host_part.split(",")[0].split(":")[0] == "mongo":
        return 1, f"{KEY} points at the removed Compose 'mongo' service. Set the MongoDB Atlas URI."
    if parts.scheme == "mongodb+srv" and query.get("directconnection", [""])[0].lower() == "true":
        return 1, "directConnection=true is not valid with mongodb+srv (Atlas). Remove it."
    if "@" not in parts.netloc:
        return 2, f"{KEY} has no credentials; Atlas requires a database user."
    if any(t in query.get("tls", []) + query.get("ssl", []) for t in ("false", "False")):
        return 2, f"{KEY} disables TLS; Atlas requires TLS."
    kind = "Atlas SRV (mongodb+srv)" if parts.scheme == "mongodb+srv" else "standard mongodb:// seed list"
    return 0, f"{KEY} is set: {kind}, host {host_part.split(',')[0]} (credentials present, not shown)."


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--env-file", default=".env")
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    args = ap.parse_args(argv)
    uri = os.environ.get(KEY)
    source = "shell environment"
    if uri is None:
        uri = _read_env_file(Path(args.env_file))
        source = args.env_file
    code, message = classify(uri)
    label = {0: "OK", 1: "ERROR", 2: "WARNING"}[code]
    print(f"[{label}] ({source}) {message}", file=sys.stderr if code else sys.stdout)
    if code == 2 and not args.strict:
        return 0
    return code


if __name__ == "__main__":
    sys.exit(main())
