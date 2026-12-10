// range_header_fuzzer.cc - fuzzes cpp-httplib's HTTP byte-range handling.
//
// Target, in the order the server runs it for "Range: bytes=..." requests:
//   1. detail::parse_range_header()       text -> list of (first, last)
//   2. detail::range_error()              RFC 9110 checks: count, bounds,
//                                         overlaps; then coalesce_ranges()
//   3. detail::get_range_offset_and_length() and
//      detail::make_content_range_header_field()   for every accepted range
//   4. detail::make_multipart_ranges_data()  the multipart/byteranges body
//
// Input layout:
//   byte 0      content-length bucket, see kLen (boundary values)
//   bytes 1..n  the Range header value, e.g. "bytes=0-4,-3,10-"
//
// Oracle: besides ASan/UBSan, steps 3 and 4 contain assert()s that every
// accepted range lies inside the content. This build keeps assert() enabled,
// so if range_error() ever accepts a range it should have rejected, the
// harness aborts and AFL++ records a crash. A second, explicit check below
// verifies the same property without relying on assert().
//
// Why a direct harness, although server_fuzzer can send a Range header:
//   - server_fuzzer's handlers return fixed bodies, so the content length is
//     never 0, 1 or at a bucket edge. Here it is part of the input.
//   - every execution reaches the range code instead of most mutations
//     failing in the request line or other headers first.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <string>

#include <httplib.h>

namespace {

// Content lengths at the boundaries of the range checks: empty, one byte,
// two bytes, small, one read buffer, and one byte past it.
constexpr size_t kLen[] = {0, 1, 2, 10, 4096, 4097};
constexpr size_t kBuckets = sizeof(kLen) / sizeof(kLen[0]);

void run(const uint8_t *data, size_t size) {
  const size_t content_length = kLen[data[0] % kBuckets];
  const std::string header(reinterpret_cast<const char *>(data + 1), size - 1);

  httplib::Request req;
  if (!httplib::detail::parse_range_header(header, req.ranges)) { return; }

  httplib::Response res;
  res.status = httplib::StatusCode::PartialContent_206;
  res.body.assign(content_length, 'x');

  // true = the server would answer 416 Range Not Satisfiable.
  if (httplib::detail::range_error(req, res)) { return; }

  for (const auto &r : req.ranges) {
    // Explicit oracle: an accepted range must lie inside the content.
    if (r.first < 0 || r.second < r.first ||
        static_cast<size_t>(r.second) >= content_length) {
      std::abort();
    }
    auto ol = httplib::detail::get_range_offset_and_length(r, content_length);
    (void)httplib::detail::make_content_range_header_field(ol, content_length);
  }

  if (req.ranges.size() > 1) {
    std::string body;
    httplib::detail::make_multipart_ranges_data(req, res, "BOUNDARY",
                                                "text/plain", content_length,
                                                body);
  }
}

} // namespace

// Warm-up: run every stage once so function-local statics are initialized
// before AFL++ starts measuring (same reason as in chunked_decoder_fuzzer.cc).
extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  static const char kWarm[] = "\x04" "bytes=0-1,5-9,-3";
  run(reinterpret_cast<const uint8_t *>(kWarm), sizeof(kWarm) - 1);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) { return 0; }  // bucket byte + at least one header byte
  try {
    run(data, size);
  } catch (const std::exception &) {
    // Not expected: parse_range_header() catches its own exceptions.
    // Build with -DHARNESS_STRICT_EXCEPTIONS during triage to see them.
#ifdef HARNESS_STRICT_EXCEPTIONS
    std::abort();
#endif
  } catch (...) {
#ifdef HARNESS_STRICT_EXCEPTIONS
    std::abort();
#endif
  }
  return 0;
}
