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
  # FAILED lines (real assertion failures) first, in full; ERROR lines are often one root cause.
  list=$( { grep -E '^FAILED ' "$log" | cut -c1-600; grep -E '^ERROR ' "$log" | cut -c1-170 | head -40; } | encode)
  echo "::error title=pytest failures ($n)::$list"
fi
tail -n 8 "$log" | cut -c1-200 | encode | { read -r body; echo "::notice title=pytest tail::$body"; }
echo "mongo: $(docker inspect -f 'status={{.State.Status}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}}' mongo 2>&1)"
# A crash backtrace is thousands of "Frame" lines; the reason is in the few lines around it.
docker logs mongo 2>&1 | grep -v '"msg":"Frame"' > /tmp/mongo-nonframe.log || true
grep -iE '"s":"(F|E)"|fatal|invariant|out of memory|got signal|assert' /tmp/mongo-nonframe.log | head -8 | cut -c1-400 | encode \
  | { read -r body; echo "::warning title=mongo fatal lines::$body"; }
tail -n 6 /tmp/mongo-nonframe.log | cut -c1-300 | encode | { read -r body; echo "::warning title=mongo last non-backtrace lines::$body"; }
