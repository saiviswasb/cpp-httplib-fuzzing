#!/usr/bin/env bash
# Prints what is on this machine but not yet on GitHub, and whether the lab
# environment is ready. Run on the lab PC (NOT in Docker):
#   bash httplib-fuzz-lab/scripts/status_check.sh > ~/status.txt 2>&1
cd "$(dirname "$0")/../.." || exit 1
L=httplib-fuzz-lab
sec() { echo; echo "===== $* ====="; }

sec "git branch and last commits"
git branch --show-current; git log --oneline -5
sec "fetch from GitHub"
git fetch -q origin 2>&1 | tail -2; git status -sb | head -1
sec "uncommitted changes to tracked files (should be empty)"
git status --short | grep -v '^??' | head -40
sec "untracked files (first 60, raw AFL folders are ignored)"
git status --short | grep '^??' | head -60
sec "exp-02 runs per arm on this disk (A/B should be 5)"
for t in server_fuzzer multipart_parser_fuzzer; do for a in A B C Bminus; do
  n=$(ls -d $L/results/campaigns/exp-02/$t/$a/run*/default/fuzzer_stats 2>/dev/null | wc -l)
  echo "$t/$a: $n runs"; done; done
sec "final coverage-gap run (started 2026-11-21)"
ls -la $L/results/coverage-gap-final 2>&1 | head -15
for r in $L/docs/COVERAGE_GAP_REPORT*.md; do [[ -f $r ]] && { echo "--- $r"; grep -E 'Union of all' "$r"; }; done
sec "analyze_coverage_gaps.py first line (should be #!/usr/bin/env python3)"
head -1 $L/scripts/analyze_coverage_gaps.py
sec "docker image"
sudo -n docker images 2>/dev/null | grep -E 'REPOSITORY|httplib' || docker images 2>/dev/null | grep -E 'REPOSITORY|httplib' || echo "run with sudo to see docker images"
sec "built binaries in out/afl"
ls $L/out/afl 2>&1
sec "CPU governor (performance is best for fuzzing; resets after reboot)"
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>&1
sec "core_pattern (AFL++ wants: core)"
cat /proc/sys/kernel/core_pattern
sec "tmux sessions"
tmux ls 2>&1
sec "disk space"
df -h . | tail -1
