#!/usr/bin/env python3
"""Write the seeds for range_header_fuzzer to corpora/range_header_fuzzer/baseline.

Each seed = 1 bucket byte (content length index into kLen = {0, 1, 2, 10,
4096, 4097}) + a Range header value. The seeds cover the equivalence classes
of RFC 9110 byte ranges (first-last, open-ended, suffix, several ranges) and
their boundaries (last byte, empty content, past the end, first > last,
overflowing numbers, too many / overlapping ranges).
"""
from pathlib import Path

SEEDS = {
    "single_first_last": (3, "bytes=0-4"),
    "open_ended":        (3, "bytes=5-"),
    "suffix":            (3, "bytes=-3"),
    "multi":             (4, "bytes=0-1,5-9,-3"),
    "overlap":           (4, "bytes=0-100,50-150,100-200"),
    "last_byte":         (1, "bytes=0-0"),
    "empty_content":     (0, "bytes=0-0"),
    "past_end":          (2, "bytes=2-5"),
    "first_gt_last":     (3, "bytes=5-2"),
    "uppercase_unit":    (3, "BYTES=1-2"),
    "spaces":            (3, "bytes=0-1, 3-4"),
    "huge_numbers":      (4, "bytes=99999999999999999999-"),
    "suffix_too_long":   (2, "bytes=-100"),
    "many_ranges":       (4, "bytes=" + ",".join(f"{i}-{i}" for i in range(0, 40, 2))),
    "edge_4097":         (5, "bytes=4096-4096"),
}

out = Path(__file__).resolve().parent.parent / "corpora/range_header_fuzzer/baseline"
out.mkdir(parents=True, exist_ok=True)
for name, (bucket, value) in SEEDS.items():
    (out / name).write_bytes(bytes([bucket]) + value.encode())
print(f"wrote {len(SEEDS)} seeds to {out}")
