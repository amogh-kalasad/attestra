#!/usr/bin/env bash
# Optional host-side API liveness helper.
# Compose and the image HEALTHCHECK use attestra healthcheck --role api instead.
# This file is not copied into the image (docker/ is in .dockerignore).
set -euo pipefail

URL="${1:-http://127.0.0.1:8000/api/health}"

python -c "
import json, sys, urllib.request
url = sys.argv[1]
with urllib.request.urlopen(url, timeout=4) as resp:
    raw = resp.read()
    if resp.status != 200:
        raise SystemExit(1)
    try:
        body = json.loads(raw or b'{}')
    except ValueError:
        body = {}
mongo = body.get('mongo') if isinstance(body, dict) else None
if isinstance(mongo, dict) and mongo.get('ok') is False:
    err = mongo.get('error', 'unknown')
    print('api health check failed (mongo unavailable: %s)' % err, file=sys.stderr)
    raise SystemExit(1)
print('ok')
" "$URL"
