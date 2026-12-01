# AI Process Log

## Entry 1: Arm B seeds for server_fuzzer (2026-11-16)
- Tool: Claude Code v2.1.325, model Opus 5.5, Claude Pro, auto permission mode
- Prompt: asked for scripts/make_arm_b_server.py writing exactly 17 raw HTTP/1.1
  seeds + B.dict (max 60 entries); told to read only server_fuzzer.cc and httplib.h,
  and not docs/, results/ or corpora/ (to keep Arm B independent of Arm A and the gap report).
- What it did: read server_fuzzer.cc and parts of httplib.h (parse_request_line,
  process_request, range and header handling), then wrote the script and ran it.
  Output: 17 seeds (49-424 bytes), 60-entry dictionary.
- Useful findings by the AI: HTTP/1.1 needs exactly one Host header or the request is
  rejected; Range is only parsed for GET/HEAD and the handler body is 16 bytes, so
  ranges were kept in 0-15; obs-fold is rejected by httplib.
- Problems: one shell command failed (sed syntax error); the AI noticed and
  retried another way. It deleted 2 old Arm B files as instructed. It did not
  test the seeds against the fuzzer binary itself.
- How I checked: file count = 17; od -c shows CRLF line endings; dictionary lines
  validated with grep; initial coverage measured with afl-showmap (see Step 5 results).

## Entry 2: Arm B seeds for multipart_parser_fuzzer (2026-11-16)
- Tool: same session as Entry 1
- Prompt: same structure, 15 seeds, read only multipart_parser_fuzzer.cc and httplib.h
- What it did: discovered the harness input format (byte 0 = boundary length 1-16,
  then raw boundary, then body; byte 1 also sets the feed chunk size) and built
  all seeds in that format. Output: 15 seeds, 52-entry dictionary.
- Problems: its first draft of seed 06 accidentally contained the real delimiter
  inside the content (would end the part early). The AI caught and fixed this
  before running. It noted that quoted boundaries and the 70-character limit
  cannot be tested through this harness (parse_multipart_boundary is never called).
- Impact on the experiment: this format discovery showed my hand-written Arm A
  multipart seeds had to be checked for the same format (see Step C).
- How I checked: file count = 15; dictionary validated with grep; initial
  coverage measured with afl-showmap.

## Entry 3: AI review of hand-written Arm A (2026-11-16)
- Claude (chat) reviewed my Arm A script only for accidental errors: found 2 typos
  (missing \n in multipart seeds 08 and 11) and the too-small A dictionaries
  (replaced with upstream's standard server_fuzzer.dict, 210 entries).
- No seed ideas or seed contents were suggested by the AI. Arm A content is my own.
- Also found: the earlier "Arm A" folders were copies of upstream's corpus, not
  hand-written seeds, and the multipart ones were in the wrong input format.
  Moved to corpora/_old_arm_a/ and replaced.

## Entry 4: AI hypothesis tested and refuted (2026-11-19)
- Claude (chat) explained B's lead by 3 "gate" seeds (gzip, trailers, filename*).
- I tested it with an ablation (Bminus = B without those seeds, 3 runs x 2 h).
- Result: Bminus still reached all 16 B-only functions; only ~1.5% fewer server
  lines. The AI's explanation was wrong; the advantage is the dictionary plus
  the broader seed set. Lesson: AI analysis must be verified experimentally.

## Entry 5: Harness code with invented APIs (2026-11-11)
- Tool: an AI chat assistant, asked for a first websocket_frame_fuzzer.cc.
- Problem: five successive drafts failed to compile. They used APIs that do not
  exist in httplib.h (detail::buffer_stream, WebSocketFrame, ws::impl::read_frame,
  httplib::socket_t, an override of a non-virtual is_writable()), turned on OpenSSL
  support by mistake, and pasting long heredocs into the terminal truncated the file.
- Fix: Claude (chat) rewrote the harness against the real httplib.h, reusing the
  Stream pattern of upstream's server_fuzzer.cc, and compiled it before handing it over.
- How we checked: it compiles in all 3 build variants; a 3-minute run reached
  read_websocket_frame 95% and is_valid_utf8 94% line coverage.
- Lesson: code from an AI must be compiled against the real source before use.

## Entry 6: A broken build that looked like a success (2026-11-13)
- What happened: build.sh had been edited to link harness/cov_runner.cc into the
  AFL++ fuzzing binaries instead of the libFuzzer driver. AFL++ delivers input through
  shared memory, so cov_runner ran zero inputs on every execution.
- Symptoms: baseline-01 reported 147M executions and "0 crashes, 100% stability",
  and an AI-written status summary presented this as a success. In fact 6 of 7
  targets reached only 3 edges, at about 1.3k exec/s.
- How we caught it: Claude (chat) compared the numbers with a 2.4-minute reference
  run (e.g. websocket 3 vs 204 edges) and reproduced the bug by building it the same way.
- Fix: build.sh now fails if a fuzzing binary lacks the AFL++ persistent-mode
  signature; campaign.py refuses such binaries and stops any run with 10 or fewer
  edges after 5 minutes. baseline-01 and exp-01 are marked invalid.

## Entry 7: A script silently replaced by a stub (found 2026-11-21)
- scripts/analyze_coverage_gaps.py on main had been replaced by a 29-line file with
  no shebang (it started with "import os"), so running it failed with
  "import: command not found".
- Fix: the full, tested script was restored (PR #15) and extended so that the custom
  harnesses use their own seeds and the before/after comparison reuses the same queues.
- Lesson: check what an AI tool writes into the repository, not only what it reports.

## Entry 8: Diagnosing 80% stability (2026-12-01)
- Claude (chat) reproduced the 80% stability of chunked_decoder_fuzzer, suspected
  function-local statics that cpp-httplib initializes only on the first call, and
  tested that with a single warm-up call in LLVMFuzzerInitialize: 80% -> 100%.
- Verified again on current upstream master before the upstream PR:
  87.5% without the warm-up, 100% with it.

## Entry 9: Upstream contribution (2026-12-02)
- Our plan was a WebSocket frame fuzzer PR. Checking current upstream showed that
  OSS-Fuzz had added websocket_fuzzer.cc on 2026-11-12, one day after our gap
  analysis flagged that gap, so that PR would have duplicated it.
- Claude (chat) prepared a different PR, measured on current upstream:
  chunked_decoder_fuzzer (upstream style, C++11, shared FuzzedStream) and a seed
  corpus for multipart_parser_fuzzer (our Arm C seeds), plus Makefile rules.
- How we checked: built with upstream's flags (0 warnings); multipart coverage in
  2 min was 836 without a corpus and 1650 with it; no crashes under ASan/UBSan.
- The PR (yhirose/cpp-httplib#2706) states that some seeds were LLM-generated.
