#!/usr/bin/env bash
# Short CI fuzzing run for ONE target, used by .github/workflows/fuzz.yml.
#
# Uses libFuzzer (plain clang, -fsanitize=fuzzer) instead of AFL++: the
# harnesses use the standard LLVMFuzzerTestOneInput interface, so the same
# source works with both, and libFuzzer needs no extra build in CI (AFL++
# would take minutes to compile on every pull request).
#
# Usage: scripts/ci_fuzz.sh <target> [seconds]
# Exit code != 0 when the fuzzer finds a crash, sanitizer error or leak.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/versions.env"
T="${1:?usage: ci_fuzz.sh <target> [seconds]}"
SECS="${2:-60}"
CXX="${CXX:-clang++-$LLVM_VERSION}"
command -v "$CXX" >/dev/null || CXX=clang++

HTTPLIB="$ROOT/third_party/cpp-httplib"
UP="$HTTPLIB/test/fuzzing"
SRC="$ROOT/harness/$T.cc"; [[ -f "$SRC" ]] || SRC="$UP/$T.cc"
OUT="$ROOT/out/ci"; mkdir -p "$OUT"

# Seeds: our own for custom targets, upstream's corpus for upstream targets.
SEEDS="$ROOT/corpora/$T/baseline"
[[ -d "$SEEDS" ]] && compgen -G "$SEEDS/*" >/dev/null || SEEDS="$UP/corpus"
DICT=()
[[ "$T" == server_fuzzer || "$T" == client_fuzzer ]] && DICT=(-dict="$UP/server_fuzzer.dict")
[[ -f "$ROOT/dicts/$T/baseline.dict" ]] && DICT=(-dict="$ROOT/dicts/$T/baseline.dict")

echo "[ci] build $T <- ${SRC#$ROOT/}"
"$CXX" -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=all -fno-omit-frame-pointer \
  -I"$HTTPLIB" -I"$UP" -DCPPHTTPLIB_ZLIB_SUPPORT \
  "$SRC" -o "$OUT/$T" -lz -pthread

# libFuzzer writes new inputs into the FIRST corpus directory, so give it an
# empty working directory first and the committed seeds second (read-only use).
WORK="$OUT/$T-corpus"; rm -rf "$WORK"; mkdir -p "$WORK"
ART="$OUT/$T-artifacts"; rm -rf "$ART"; mkdir -p "$ART"

echo "[ci] fuzz $T for ${SECS}s with seeds from ${SEEDS#$ROOT/}"
"$OUT/$T" "$WORK" "$SEEDS" "${DICT[@]}" \
  -max_total_time="$SECS" -timeout=10 -rss_limit_mb=2048 \
  -artifact_prefix="$ART/" -print_final_stats=1 2>&1 | tail -n 25
echo "[ci] $T: no crashes in ${SECS}s"
