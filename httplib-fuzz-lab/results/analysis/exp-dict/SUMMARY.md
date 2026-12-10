# Experiment analysis: `exp-dict`

Edges = AFL++ `edges_found`; lines = llvm-cov line coverage of `httplib.h` from replaying each run's queue through `out/cov/<target>`. Values are mean (min–max) over runs.

## `server_fuzzer`

![edges](edges_server_fuzzer.png)

![lines](lines_server_fuzzer.png)

| Arm | Runs | Final edges | Final lines (httplib.h) | Total execs (M) |
|---|---|---|---|---|
| A: hand-written | 3 | 3140.7 (2914–3264) | 2685.0 (2496–2800) | 46.5 (37.0–62.4) |
| A seeds + B dict | 3 | 3347.3 (3052–3522) | 2727.7 (2548–2858) | 41.4 (29.0–49.0) |
| B: Claude Code | 3 | 3509.7 (3481–3527) | 2859.3 (2859–2860) | 28.4 (23.3–35.6) |
| B seeds + A dict | 3 | 3499.0 (3493–3506) | 2851.3 (2848–2856) | 19.6 (11.2–28.4) |

**Pairwise comparison of final coverage** (A12 = probability that a run of the first arm beats a run of the second; 0.5 = no difference, 1.0 = always better).

| Comparison | Metric | A12 | Exact Mann-Whitney p (two-sided) |
|---|---|---|---|
| A_Bdict vs A | edges | 0.78 | 0.400 |
| A_Bdict vs A | lines | 0.67 | 0.700 |
| B vs A | edges | 1.00 | 0.100 |
| B vs A | lines | 1.00 | 0.100 |
| B_Adict vs A | edges | 1.00 | 0.100 |
| B_Adict vs A | lines | 1.00 | 0.100 |
| B vs A_Bdict | edges | 0.78 | 0.400 |
| B vs A_Bdict | lines | 1.00 | 0.100 |
| B_Adict vs A_Bdict | edges | 0.67 | 0.700 |
| B_Adict vs A_Bdict | lines | 0.67 | 0.700 |
| B_Adict vs B | edges | 0.33 | 0.700 |
| B_Adict vs B | lines | 0.00 | 0.100 |

With 3 runs per arm, the smallest possible two-sided p-value is 0.100, so report A12 as the main effect size.

**Time to reach Arm A's final mean coverage** (3141 edges):

- A: hand-written: 61.9 min (reached in 2/3 runs)
- A seeds + B dict: 20.0 min (reached in 2/3 runs)
- B: Claude Code: 1.0 min (reached in 3/3 runs)
- B seeds + A dict: 1.0 min (reached in 3/3 runs)

Function-level differences: see [functions_diff_server_fuzzer.md](functions_diff_server_fuzzer.md).

- Functions in A never reached by B: 0
- Functions in B never reached by A: 5

