#!/usr/bin/env bash
# Planted-bug demo: proves the pipeline would have caught a real crash.
# Runs the SAME scripts as the real campaigns on a deliberately buggy harness:
#   build.sh -> campaign.py (90 s) -> triage.py (dedupe + afl-tmin + ASan report)
# Usage (inside the container): scripts/demo_planted_bug.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
T=demo_planted_bug

mkdir -p corpora/$T/baseline
printf '5\r\nhello' > corpora/$T/baseline/small_chunk   # valid, no crash

echo "== 1. build (same flags as every real target)"
scripts/build.sh $T | tail -1

echo "== 2. fuzz for 90 s with campaign.py"
rm -rf results/campaigns/demo results/triage/demo
scripts/campaign.py --name demo --mode baseline --targets $T --hours 0.025 --jobs 1 | grep -E 'start|done|FAIL'

echo "== 3. triage: deduplicate, minimize, ASan report"
scripts/triage.py --name demo | tail -2
cat results/triage/demo/TRIAGE.md | sed -n '1,12p'
d=$(ls -d results/triage/demo/${T}-* | head -1)
echo "== minimized input (od -c):"; od -c "$d/input.min" | head -3
echo "== ASan says:"; grep -m3 -E 'ERROR: AddressSanitizer|WRITE of size|#1 ' "$d/report.txt"
