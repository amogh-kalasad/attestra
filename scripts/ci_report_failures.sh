#!/usr/bin/env bash
# Publish pytest failures as GitHub annotations (job logs need a login to read; annotations do not).
# GitHub shows at most 10 annotations per step, so every failing test id goes into ONE message.
# Usage: scripts/ci_report_failures.sh pytest.log
set -u
log="${1:-pytest.log}"

# Encode a multi-line string for a workflow command (%, CR and LF must be escaped).
encode() { python3 -c 'import sys; print(sys.stdin.read().replace("%","%25").replace("\r","").replace("\n","%0A"), end="")'; }

n=$(grep -cE '^(FAILED|ERROR) ' "$log" || true)
if [ "${n:-0}" != "0" ]; then
  list=$(grep -E '^(FAILED|ERROR) ' "$log" | cut -c1-170 | head -150 | encode)
  echo "::error title=pytest failures ($n)::$list"
fi
tail -n 15 "$log" | cut -c1-200 | encode | { read -r body; echo "::notice title=pytest tail::$body"; }
echo "mongo: $(docker inspect -f 'status={{.State.Status}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}}' mongo 2>&1)"
docker logs mongo --tail 25 2>&1 | cut -c1-250 | encode | { read -r body; echo "::warning title=mongo log tail::$body"; }
