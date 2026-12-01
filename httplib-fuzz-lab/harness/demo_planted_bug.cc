// demo_planted_bug.cc - a DELIBERATELY vulnerable chunk parser, used only to
// show that the fuzzing pipeline (build -> campaign -> triage) catches a real
// memory bug. It is not part of any experiment.
//
// The bug: the chunk size is parsed from hex but never checked against the
// 16-byte destination buffer, a classic length-field overflow (the same bug
// class as the "integer handling in length fields" row of our risk matrix).

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

static bool parse_hex(const uint8_t *d, size_t n, size_t &pos, size_t &out) {
  out = 0;
  size_t start = pos;
  while (pos < n) {
    uint8_t c = d[pos];
    int v = (c >= '0' && c <= '9')   ? c - '0'
            : (c >= 'a' && c <= 'f') ? c - 'a' + 10
            : (c >= 'A' && c <= 'F') ? c - 'A' + 10
                                     : -1;
    if (v < 0) { break; }
    out = out * 16 + static_cast<size_t>(v);
    pos++;
  }
  return pos > start;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  size_t pos = 0, chunk = 0;
  if (!parse_hex(data, size, pos, chunk)) { return 0; }
  if (pos + 2 > size || data[pos] != '\r' || data[pos + 1] != '\n') { return 0; }
  pos += 2;

  std::vector<char> buf(16);
  size_t available = size - pos;
  size_t n = chunk < available ? chunk : available;
  memcpy(buf.data(), data + pos, n);  // BUG: n is never compared with 16
  return 0;
}
