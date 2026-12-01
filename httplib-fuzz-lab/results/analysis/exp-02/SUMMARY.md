# Experiment analysis: `exp-02`

Edges = AFL++ `edges_found`; lines = llvm-cov line coverage of `httplib.h` from replaying each run's queue through `out/cov/<target>`. Values are mean (min–max) over runs.

## `multipart_parser_fuzzer`

![edges](edges_multipart_parser_fuzzer.png)

![lines](lines_multipart_parser_fuzzer.png)

| Arm | Runs | Final edges | Final lines (httplib.h) | Total execs (M) |
|---|---|---|---|---|
| A: hand-written | 5 | 622.0 (622–622) | 447.0 (447–447) | 14.8 (13.1–16.2) |
| B: Claude Code | 5 | 708.0 (708–708) | 539.0 (539–539) | 25.0 (15.9–34.7) |
| Bminus | 3 | 708.0 (708–708) | 539.0 (539–539) | 23.7 (17.5–30.1) |
| C: A+B (afl-cmin) | 3 | 708.0 (708–708) | 539.0 (539–539) | 21.1 (19.5–24.4) |

**Pairwise comparison of final coverage** (A12 = probability that a run of the first arm beats a run of the second; 0.5 = no difference, 1.0 = always better).

| Comparison | Metric | A12 | Exact Mann-Whitney p (two-sided) |
|---|---|---|---|
| B vs A | edges | 1.00 | 0.008 |
| B vs A | lines | 1.00 | 0.008 |
| Bminus vs A | edges | 1.00 | 0.018 |
| Bminus vs A | lines | 1.00 | 0.018 |
| C vs A | edges | 1.00 | 0.018 |
| C vs A | lines | 1.00 | 0.018 |
| Bminus vs B | edges | 0.50 | 1.000 |
| Bminus vs B | lines | 0.50 | 1.000 |
| C vs B | edges | 0.50 | 1.000 |
| C vs B | lines | 0.50 | 1.000 |
| C vs Bminus | edges | 0.50 | 1.000 |
| C vs Bminus | lines | 0.50 | 1.000 |

With 5 runs per arm, the smallest possible two-sided p-value is 0.008, so report A12 as the main effect size.

**Time to reach Arm A's final mean coverage** (622 edges):

- A: hand-written: 11.8 min (reached in 5/5 runs)
- B: Claude Code: 1.0 min (reached in 5/5 runs)
- Bminus: 1.0 min (reached in 3/3 runs)
- C: A+B (afl-cmin): 1.0 min (reached in 3/3 runs)

Function-level differences: see [functions_diff_multipart_parser_fuzzer.md](functions_diff_multipart_parser_fuzzer.md).

- Functions in A never reached by B: 0
- Functions in B never reached by A: 4

## `server_fuzzer`

![edges](edges_server_fuzzer.png)

![lines](lines_server_fuzzer.png)

| Arm | Runs | Final edges | Final lines (httplib.h) | Total execs (M) |
|---|---|---|---|---|
| A: hand-written | 5 | 3076.0 (2888–3222) | 2580.8 (2427–2723) | 46.3 (35.3–63.6) |
| B: Claude Code | 5 | 3527.2 (3523–3534) | 2861.0 (2859–2865) | 32.9 (17.5–51.5) |
| Bminus | 3 | 3485.7 (3470–3515) | 2814.3 (2773–2843) | 27.9 (20.0–42.2) |
| C: A+B (afl-cmin) | 3 | 3523.0 (3516–3534) | 2861.3 (2854–2871) | 16.5 (15.4–17.8) |

**Pairwise comparison of final coverage** (A12 = probability that a run of the first arm beats a run of the second; 0.5 = no difference, 1.0 = always better).

| Comparison | Metric | A12 | Exact Mann-Whitney p (two-sided) |
|---|---|---|---|
| B vs A | edges | 1.00 | 0.008 |
| B vs A | lines | 1.00 | 0.008 |
| Bminus vs A | edges | 1.00 | 0.036 |
| Bminus vs A | lines | 1.00 | 0.036 |
| C vs A | edges | 1.00 | 0.036 |
| C vs A | lines | 1.00 | 0.036 |
| Bminus vs B | edges | 0.00 | 0.036 |
| Bminus vs B | lines | 0.00 | 0.036 |
| C vs B | edges | 0.30 | 0.446 |
| C vs B | lines | 0.40 | 0.786 |
| C vs Bminus | edges | 1.00 | 0.100 |
| C vs Bminus | lines | 1.00 | 0.100 |

With 5 runs per arm, the smallest possible two-sided p-value is 0.008, so report A12 as the main effect size.

**Time to reach Arm A's final mean coverage** (3076 edges):

- A: hand-written: 72.9 min (reached in 3/5 runs)
- B: Claude Code: 1.0 min (reached in 5/5 runs)
- Bminus: 1.6 min (reached in 3/3 runs)
- C: A+B (afl-cmin): 1.0 min (reached in 3/3 runs)

Function-level differences: see [functions_diff_server_fuzzer.md](functions_diff_server_fuzzer.md).

- Functions in A never reached by B: 0
- Functions in B never reached by A: 5

