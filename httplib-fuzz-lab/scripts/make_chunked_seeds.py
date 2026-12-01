#!/usr/bin/env python3
"""Seeds for chunked_decoder_fuzzer (format: [config byte][chunked body]).

Config byte: bit 7 = decode as Request (1) or Response (0); bits 0-2 select
payload_max_length: 0 none, 1 -> 1, 2 -> 16, 3 -> 4096, 4 -> 100 MB, 5 -> SIZE_MAX.
All bodies use CRLF, as RFC 9112 requires.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "corpora/chunked_decoder_fuzzer/baseline"


def cfg(request: bool, bucket: int) -> bytes:
    return bytes([(0x80 if request else 0) | bucket])


SEEDS = {
    "valid_two_chunks":      cfg(False, 0) + b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
    "valid_request":         cfg(True, 4) + b"5\r\nhello\r\n0\r\n\r\n",
    "extensions":            cfg(False, 0) + b"3;name=val;flag\r\nabc\r\n0;last\r\n\r\n",
    "trailers":              cfg(True, 0) + b"2\r\nhi\r\n0\r\nX-Checksum: 1\r\nX-Other: 2\r\n\r\n",
    "uppercase_hex":         cfg(False, 0) + b"A\r\n0123456789\r\n0\r\n\r\n",
    "limit_1_exceeded":      cfg(False, 1) + b"5\r\nhello\r\n0\r\n\r\n",
    "limit_16_exact":        cfg(False, 2) + b"10\r\n0123456789abcdef\r\n0\r\n\r\n",
    "limit_16_plus_1":       cfg(False, 2) + b"10\r\n0123456789abcdef\r\n1\r\nX\r\n0\r\n\r\n",
    "size_max_bucket":       cfg(False, 5) + b"1\r\nZ\r\n0\r\n\r\n",
    "huge_chunk_size":       cfg(False, 0) + b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n",
    "missing_final_crlf":    cfg(False, 0) + b"3\r\nabc0\r\n\r\n",
    "truncated":             cfg(True, 0) + b"8\r\nabc",
}

OUT.mkdir(parents=True, exist_ok=True)
for f in OUT.iterdir():
    f.unlink()
for name, data in SEEDS.items():
    (OUT / name).write_bytes(data)
print(f"wrote {len(SEEDS)} seeds to {OUT}")
