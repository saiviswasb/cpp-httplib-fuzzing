# Coverage-Guided Fuzzing and LLM-Assisted Test Generation for cpp-httplib

[![fuzz-smoke](https://github.com/saiviswasb/cpp-httplib-fuzzing/actions/workflows/fuzz.yml/badge.svg)](https://github.com/saiviswasb/cpp-httplib-fuzzing/actions/workflows/fuzz.yml)

Software Testing final project, **Group 17** (NYCU): Sai Viswas Basetti (314561003),
Brendon Pedro (314540048), Enock Isack (314540053).

We fuzz the HTTP parsers of [cpp-httplib](https://github.com/yhirose/cpp-httplib)
with AFL++, AddressSanitizer and UndefinedBehaviorSanitizer, and measure whether seed
inputs written by an LLM (Claude Code) reach more code than hand-written ones.

## Results

| Question | Result |
|---|---|
| **RQ1:** Do new in-memory harnesses reach code the 5 upstream fuzzers miss? | Union coverage of `httplib.h`: lines **26.4% → 29.0%** (+264), branches **44.8% → 50.6%** (+178), with `websocket_frame_fuzzer` and `chunked_decoder_fuzzer` ([before](httplib-fuzz-lab/docs/COVERAGE_GAP_REPORT_BEFORE.md), [after](httplib-fuzz-lab/docs/COVERAGE_GAP_REPORT_AFTER.md)) |
| **RQ2:** Do LLM-generated seeds beat hand-written ones? | Yes, in all 25 run pairings: **+10.9% lines** (server) and **+20.6% lines** (multipart), A12 = 1.0, exact Mann-Whitney p = 0.008, 5 runs x 2 h per arm ([analysis](httplib-fuzz-lab/results/analysis/exp-02/SUMMARY.md)) |
| Ablation | Removing B's 3 "gate" seeds (gzip, trailers, filename\*) costs only ~1.5% on server and nothing on multipart: the lead comes from the broader seed set and targeted dictionary |
| Crashes | **1.34 billion** inputs in 85 CPU-hours: 0 crashes, 0 hangs. A [planted-bug demo](httplib-fuzz-lab/scripts/demo_planted_bug.sh) shows the same pipeline finds, deduplicates and minimizes a real overflow in under 2 minutes |
| Upstream | Our gap analysis (11 Nov) flagged WebSocket frame parsing; upstream added a WebSocket fuzzer on 12 Nov. Our PR [yhirose/cpp-httplib#2706](https://github.com/yhirose/cpp-httplib/pull/2706) adds `chunked_decoder_fuzzer` and a seed corpus for `multipart_parser_fuzzer` (coverage 836 → 1650 in 2 min) |

## Repository layout

| Path | Contents |
|---|---|
| [`httplib-fuzz-lab/`](httplib-fuzz-lab/) | Everything: Docker image, harnesses, scripts, seeds, results, docs ([details](httplib-fuzz-lab/README.md)) |
| [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml) | CI: every pull request builds all 7 harnesses with ASan + UBSan and fuzzes each for 60 s |
| [`httplib-fuzz-lab/docs/ai-process-log.md`](httplib-fuzz-lab/docs/ai-process-log.md) | AI process statement: every AI prompt, what went wrong, how we checked it |

## Reproduce (Linux)

```bash
git clone https://github.com/saiviswasb/cpp-httplib-fuzzing.git
cd cpp-httplib-fuzzing/httplib-fuzz-lab
docker build -t httplib-fuzz -f docker/Dockerfile .
echo core | sudo tee /proc/sys/kernel/core_pattern        # once per boot
docker run --rm -it -v "$PWD":/work -w /work httplib-fuzz

# inside the container
scripts/fetch.sh                     # cpp-httplib at the pinned commit
scripts/build.sh                     # 7 targets x (afl, plain, cov) builds
scripts/demo_planted_bug.sh          # 2-minute end-to-end check of the pipeline
scripts/campaign.py --name exp --mode experiment \
  --targets server_fuzzer multipart_parser_fuzzer --arms A B C --runs 5 --hours 2 --jobs 3
scripts/analyze_experiment.py --name exp
```
