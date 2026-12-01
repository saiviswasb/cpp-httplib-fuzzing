// chunked_decoder_fuzzer.cc - fuzzes cpp-httplib's chunked transfer decoding.
//
// Target: detail::read_content_chunked() -> ChunkedDecoder::read_payload()
//         (chunk-size hex, extensions, CRLF handling) and
//         ChunkedDecoder::parse_trailers_into() (trailer headers).
//
// Input layout:
//   byte 0, bit 7     0 = decode into a Response, 1 = into a Request
//   byte 0, bits 0-2  payload_max_length bucket, see kMaxLen (boundary values)
//   bytes 1..n        the chunked body exactly as it arrives on the socket
//
// Why a direct harness, although server_fuzzer can reach this code:
//   - server_fuzzer always uses the default 100 MB limit, so the limit checks
//     (total_len > max, max - total_len < n) can never be tested at their
//     boundaries there. Here the limit is part of the input.
//   - every execution exercises chunk parsing, instead of most mutations
//     dying in the request line or headers first.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <limits>
#include <string>

#include <httplib.h>

namespace {

// In-memory replacement for a socket (same pattern as upstream's
// server_fuzzer.cc). read() returns 0 at the end of the data, like a socket
// whose peer closed the connection.
class FuzzedStream : public httplib::Stream {
public:
  FuzzedStream(const uint8_t *data, size_t size) : data_(data), size_(size) {}

  ssize_t read(char *ptr, size_t size) override {
    if (pos_ >= size_) { return 0; }
    size_t n = (std::min)(size, size_ - pos_);
    std::memcpy(ptr, data_ + pos_, n);
    pos_ += n;
    return static_cast<ssize_t>(n);
  }
  ssize_t write(const char *, size_t size) override {
    return static_cast<ssize_t>(size);
  }
  bool is_readable() const override { return pos_ < size_; }
  bool wait_readable() const override { return true; }
  bool wait_writable() const override { return true; }
  void get_remote_ip_and_port(std::string &ip, int &port) const override {
    ip = "127.0.0.1";
    port = 8080;
  }
  void get_local_ip_and_port(std::string &ip, int &port) const override {
    ip = "127.0.0.1";
    port = 8080;
  }
  socket_t socket() const override { return 0; }
  time_t duration() const override { return 0; }

private:
  const uint8_t *data_;
  size_t size_;
  size_t pos_ = 0;
};

// payload_max_length boundary values: 0 = no limit, 1 and 16 = tiny limits
// that the first chunk already exceeds, 4096 = one read buffer, 100 MB =
// cpp-httplib's default, SIZE_MAX = largest value (overflow side).
constexpr size_t kMaxLen[] = {0,
                              1,
                              16,
                              4096,
                              100u * 1024 * 1024,
                              (std::numeric_limits<size_t>::max)()};
constexpr size_t kBuckets = sizeof(kMaxLen) / sizeof(kMaxLen[0]);

template <typename Msg>
void decode(const uint8_t *data, size_t size, size_t max_len) {
  FuzzedStream strm(data, size);
  Msg msg;
  size_t received = 0;
  (void)httplib::detail::read_content_chunked(
      strm, msg, max_len,
      [&received](const char *, size_t len, uint64_t, uint64_t) {
        received += len;  // count only: storing the body adds nothing
        return true;
      });
}

void run(const uint8_t *data, size_t size) {
  const bool as_request = (data[0] & 0x80) != 0;
  const size_t max_len = kMaxLen[(data[0] & 0x07) % kBuckets];
  if (as_request) {
    decode<httplib::Request>(data + 1, size - 1, max_len);
  } else {
    decode<httplib::Response>(data + 1, size - 1, max_len);
  }
}

} // namespace

// Warm-up: cpp-httplib initializes some function-local static tables the
// first time a code path runs. In AFL++ persistent mode that happens only in
// the first iteration of each process, so the same input would produce
// different coverage on later runs (measured: 80% stability without this,
// 100% with it). Running both paths once here moves that one-time work out
// of the measured iterations.
extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  static const char kWarm[] =
      "5;ext=1\r\nhello\r\n0\r\nX-Trailer: 1\r\nExpires: 0\r\n\r\n";
  const auto *w = reinterpret_cast<const uint8_t *>(kWarm);
  decode<httplib::Response>(w, sizeof(kWarm) - 1, 0);
  decode<httplib::Request>(w, sizeof(kWarm) - 1, 0);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) { return 0; }  // config byte + at least one body byte
  try {
    run(data, size);
  } catch (const std::exception &) {
    // Not expected from the decoder. Build with -DHARNESS_STRICT_EXCEPTIONS
    // during triage to turn this into a crash.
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
