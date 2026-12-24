/**
 * @file
 *
 * fuzz_net_proxy: the PROXY protocol header parser, fed the first bytes of a
 * connection.
 *
 * The first byte is the options byte every harness in the suite starts with:
 *   bits 0-1  what comes before the rest of the input: nothing, "PROXY ",
 *             the version 2 signature, or the signature and the bytes of a
 *             version 2 TCP over IPv4 header (0x21 0x11)
 *   bit  2    a CRC32c field in a version 2 header gets the right checksum
 *             before the parse, so that the fields after a checksum are
 *             reached; clear, the checksum stays as the input wrote it
 *
 * The parser's answer for the whole input is checked against its answers for
 * the input's prefixes, and against an oracle: a reading of the header
 * written here from the specification alone, sharing no code with the
 * library. The oracle reads a version 1 line's addresses with the system's
 * inet_pton, and computes the CRC32c bit by bit; its byte order for the
 * checksum is fixed by headers HAProxy wrote, checked when the harness
 * starts, not by the parser's. Wherever the oracle can decide (a version 1
 * line whose CRLF has arrived or whose 107 bytes are in, a version 2 header
 * whose bytes have all arrived, anything whose signature differs) the parser
 * must decide the same, both ways: a header the oracle takes is taken with
 * the same length and the same addresses and ports, and one it refuses is
 * refused with the same result. A failed invariant is printed as
 * "fuzz_net_proxy: invariant: <name>" before the harness aborts:
 *   decision changed      once a prefix is decided (a header, or a refusal),
 *                         every longer prefix gets the same answer; before
 *                         that, every prefix waits
 *   used out of range     a header's length is within the input
 *   not reparsed          the header's own bytes, alone or with any byte
 *                         after them, parse to the same header
 *   guessed               input that does not begin a header's signature is
 *                         refused, never taken for a connection without one
 *   refused when valid    the oracle takes the header and the parser does
 *                         not
 *   accepted when invalid the oracle refuses the header and the parser takes
 *                         it, or still waits for more; named instead, where
 *                         the oracle's reason is one of these:
 *   line unbounded        a version 1 line with no CRLF in its first 107
 *                         bytes
 *   unknown family accepted
 *                         a version 2 version, command, family or transport
 *                         the specification does not define, or a length
 *                         too short for the addresses
 *   field overrun         a field after a version 2 address block that does
 *                         not fit, or a unique ID past 128 bytes
 *   checksum not checked  a CRC32c field that is not 4 bytes, a second one,
 *                         or one that does not match the header
 *   wrong refusal         both refuse, with different results (a checksum
 *                         that does not match is GNIO_ERR_CORRUPT; anything
 *                         else malformed is GNIO_ERR_FORMAT)
 *   wrong header          both take the header, and its length, its
 *                         version, whether it names a client, or the
 *                         addresses and ports differ from the bytes
 *   oracle broken         the oracle's own checksum does not reproduce the
 *                         ones HAProxy wrote (checked once, at start)
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/net/net.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

[[noreturn]] void broken(const char * invariant) {
  std::fprintf(stderr, "fuzz_net_proxy: invariant: %s\n", invariant);
  std::abort();
}

const uint8_t kSig[12] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
    0x55, 0x49, 0x54, 0x0A};

struct Answer {
  GNIO_Result r;
  size_t used;
  GNIO_ProxyHeader h;
  bool decided() const {
    return r != GNIO_OK || used > 0;
  }
};

Answer ask(const uint8_t * d, size_t n) {
  Answer a{};
  std::memset(&a.h, 0, sizeof a.h);
  a.used = 77;
  a.r = gnio_proxy_parse(n ? d : nullptr, n, &a.h, &a.used);
  if (a.r == GNIO_OK && a.used > n) {
    broken("used out of range");
  }
  return a;
}

bool same_address(const GCU_Socket_Address & a, const GCU_Socket_Address & b) {
  return a.family == b.family && a.port == b.port
      && std::memcmp(a.bytes, b.bytes, sizeof a.bytes) == 0
      && a.scope_id == b.scope_id;
}

bool same(const Answer & a, const Answer & b) {
  if (a.r != b.r || a.used != b.used) {
    return false;
  }
  if (a.r != GNIO_OK || a.used == 0) {
    return true;
  }
  return a.h.version == b.h.version && a.h.local == b.h.local
      && (a.h.local
          || (same_address(a.h.source, b.h.source)
              && same_address(a.h.destination, b.h.destination)));
}

// ---- The oracle ---------------------------------------------------------

// RFC 4960, appendix B: the reflected Castagnoli polynomial, bit by bit.
uint32_t crc32c(const uint8_t * p, size_t n) {
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; i++) {
    c ^= p[i];
    for (int k = 0; k < 8; k++) {
      c = (c & 1u) ? (c >> 1) ^ 0x82F63B78u : c >> 1;
    }
  }
  return c ^ 0xFFFFFFFFu;
}

// How the oracle reads the 4 bytes of a CRC32c field: most significant
// first, or least. Fixed once, at start, by the headers HAProxy wrote.
bool g_crc_big_endian = true;

uint32_t read_crc(const uint8_t * p) {
  if (g_crc_big_endian) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16)
        | (uint32_t(p[2]) << 8) | p[3];
  }
  return (uint32_t(p[3]) << 24) | (uint32_t(p[2]) << 16)
      | (uint32_t(p[1]) << 8) | p[0];
}

// Headers HAProxy 3.0.11 wrote with `proxy-v2-options crc32c` (and one with
// a unique ID), and the checksum each carries, as the bytes read. The oracle
// must reproduce each one in exactly one byte order, which becomes its own.
void calibrate() {
  static const struct {
    const char * hex;
    size_t crc_at;
  } captures[] = {
      {"0d0a0d0a000d0a515549540a211100137f0000017f0000019c411f41"
       "0300045fa9d775",
          31},
      {"0d0a0d0a000d0a515549540a2121002b"
       "00000000000000000000000000000001"
       "00000000000000000000000000000001"
       "9c421f420300049334a44e",
          55},
      {"0d0a0d0a000d0a515549540a211100447f0000017f0000019c461f46"
       "0300041bf4d07d05002e37463030303030313a394334365f37463030"
       "303030313a314634365f36423141384535365f303030353a30303039",
          31},
  };
  // The check value RFC 4960 and every CRC32c implementation agree on.
  if (crc32c(reinterpret_cast<const uint8_t *>("123456789"), 9)
      != 0xE3069283u) {
    broken("oracle broken");
  }
  int big = 0;
  int little = 0;
  for (auto & c : captures) {
    std::vector<uint8_t> h;
    for (const char * p = c.hex; *p; p += 2) {
      h.push_back(uint8_t(std::strtoul(std::string(p, 2).c_str(), nullptr,
          16)));
    }
    std::vector<uint8_t> z = h;
    std::memset(&z[c.crc_at], 0, 4);
    uint32_t want = crc32c(z.data(), z.size());
    g_crc_big_endian = true;
    big += read_crc(&h[c.crc_at]) == want;
    g_crc_big_endian = false;
    little += read_crc(&h[c.crc_at]) == want;
  }
  if (big == 3 && little == 0) {
    g_crc_big_endian = true;
  } else if (little == 3 && big == 0) {
    g_crc_big_endian = false;
  } else {
    broken("oracle broken");
  }
}

enum class Verdict { Undecided, Refused, Corrupt, Header };

struct Reading {
  Verdict v = Verdict::Undecided;
  // Why a refused header is refused: the invariant a parser that takes it
  // anyway breaks.
  const char * why = "accepted when invalid";
  size_t used = 0;
  unsigned version = 0;
  bool local = true;
  bool v6 = false;
  uint8_t src[16] = {};
  uint8_t dst[16] = {};
  unsigned sport = 0;
  unsigned dport = 0;
};

// A port: one to five digits, no leading zero, at most 65535 (section 2.1).
bool port_text(const std::string & s, unsigned * out) {
  if (s.empty() || s.size() > 5 || (s.size() > 1 && s[0] == '0')) {
    return false;
  }
  unsigned long v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') {
      return false;
    }
    v = v * 10 + unsigned(c - '0');
  }
  if (v > 65535) {
    return false;
  }
  *out = unsigned(v);
  return true;
}

// An address the system's own reader takes, with nothing it would stop at
// (a NUL) hidden inside.
bool address_text(const std::string & s, bool v6, uint8_t * out) {
  if (s.empty() || std::strlen(s.c_str()) != s.size()) {
    return false;
  }
  return inet_pton(v6 ? AF_INET6 : AF_INET, s.c_str(), out) == 1;
}

// Section 2.1: "PROXY", one space, the protocol, and for TCP4 and TCP6 two
// addresses and two ports, one space between each, ended by the first CRLF,
// which ends within 107 bytes.
Reading oracle_v1(const std::vector<uint8_t> & d) {
  Reading o;
  static const char kSig1[] = "PROXY ";
  for (size_t i = 0; i < d.size() && i < 6; i++) {
    if (d[i] != uint8_t(kSig1[i])) {
      o.v = Verdict::Refused;
      return o;
    }
  }
  size_t end = SIZE_MAX;
  for (size_t i = 0; i + 1 < d.size() && i + 2 <= GNIO_PROXY_V1_MAX; i++) {
    if (d[i] == '\r' && d[i + 1] == '\n') {
      end = i;
      break;
    }
  }
  if (end == SIZE_MAX) {
    if (d.size() >= GNIO_PROXY_V1_MAX) {
      o.v = Verdict::Refused;
      o.why = "line unbounded";
    }
    return o; // no line yet: undecided
  }
  if (end < 6) {
    o.v = Verdict::Refused;
    return o;
  }
  std::string line(reinterpret_cast<const char *>(d.data()) + 6, end - 6);
  o.v = Verdict::Refused;
  if (line == "UNKNOWN" || line.compare(0, 8, "UNKNOWN ") == 0) {
    o.v = Verdict::Header;
    o.used = end + 2;
    o.version = 1;
    o.local = true;
    return o;
  }
  std::vector<std::string> f;
  size_t from = 0;
  for (;;) {
    size_t sp = line.find(' ', from);
    f.push_back(line.substr(from, sp == std::string::npos ? sp : sp - from));
    if (sp == std::string::npos) {
      break;
    }
    from = sp + 1;
  }
  if (f.size() != 5 || (f[0] != "TCP4" && f[0] != "TCP6")) {
    return o;
  }
  bool v6 = f[0] == "TCP6";
  if (!address_text(f[1], v6, o.src) || !address_text(f[2], v6, o.dst)
      || !port_text(f[3], &o.sport) || !port_text(f[4], &o.dport)) {
    return o;
  }
  o.v = Verdict::Header;
  o.used = end + 2;
  o.version = 1;
  o.local = false;
  o.v6 = v6;
  return o;
}

// The fields from @p at to @p end: Refused if one does not fit, a checksum
// is not 4 bytes or comes twice, or a unique ID passes 128 bytes; Corrupt if
// the checksum does not match the header; else Header.
Verdict fields(const std::vector<uint8_t> & d, size_t at, size_t end,
    const char ** why) {
  *why = "field overrun";
  size_t crc_at = SIZE_MAX;
  while (at < end) {
    if (end - at < 3) {
      return Verdict::Refused;
    }
    size_t len = (size_t(d[at + 1]) << 8) | d[at + 2];
    if (len > end - at - 3) {
      return Verdict::Refused;
    }
    if (d[at] == 0x03) {
      if (len != 4 || crc_at != SIZE_MAX) {
        *why = "checksum not checked";
        return Verdict::Refused;
      }
      crc_at = at + 3;
    }
    if (d[at] == 0x05 && len > 128) {
      return Verdict::Refused;
    }
    at += 3 + len;
  }
  if (crc_at != SIZE_MAX) {
    std::vector<uint8_t> z(d.begin(), d.begin() + std::ptrdiff_t(end));
    std::memset(&z[crc_at], 0, 4);
    if (crc32c(z.data(), z.size()) != read_crc(&d[crc_at])) {
      *why = "checksum not checked";
      return Verdict::Corrupt;
    }
  }
  return Verdict::Header;
}

// Section 2.2.
Reading oracle_v2(const std::vector<uint8_t> & d) {
  Reading o;
  for (size_t i = 0; i < d.size() && i < 12; i++) {
    if (d[i] != kSig[i]) {
      o.v = Verdict::Refused;
      return o;
    }
  }
  if (d.size() > 12 && d[12] != 0x20 && d[12] != 0x21) {
    o.v = Verdict::Refused; // a version or command not defined
    o.why = "unknown family accepted";
    return o;
  }
  bool proxy = d.size() > 12 && d[12] == 0x21;
  unsigned fam = d.size() > 13 ? d[13] >> 4 : 0;
  unsigned proto = d.size() > 13 ? d[13] & 0x0F : 0;
  if (proxy && d.size() > 13 && (fam > 3 || proto > 2)) {
    o.v = Verdict::Refused; // LOCAL ignores the family; PROXY may not
    o.why = "unknown family accepted";
    return o;
  }
  if (d.size() < 16) {
    return o;
  }
  size_t alen = (size_t(d[14]) << 8) | d[15];
  size_t block = fam == 1 ? 12 : fam == 2 ? 36 : fam == 3 ? 216 : 0;
  bool listed = proxy && fam != 0 && proto != 0;
  if (listed && alen < block) {
    o.v = Verdict::Refused;
    o.why = "unknown family accepted";
    return o;
  }
  size_t total = 16 + alen;
  if (d.size() < total) {
    return o;
  }
  o.used = total;
  o.version = 2;
  o.local = true;
  if (listed || (proxy && fam == 0)) {
    // The bytes after the block (all of them, for UNSPEC) are fields.
    o.v = fields(d, 16 + block, total, &o.why);
  } else if (fam <= 3 && alen >= block) {
    // LOCAL, or an UNSPEC transport: fields found where the block ends are
    // checked for a checksum; bytes that are not fields are discarded.
    Verdict f = fields(d, 16 + block, total, &o.why);
    o.v = f == Verdict::Corrupt ? Verdict::Corrupt : Verdict::Header;
  } else {
    o.v = Verdict::Header;
  }
  if (o.v == Verdict::Header && listed && proto == 1 && (fam == 1 || fam == 2)) {
    o.local = false;
    o.v6 = fam == 2;
    size_t n = o.v6 ? 16 : 4;
    std::memcpy(o.src, &d[16], n);
    std::memcpy(o.dst, &d[16 + n], n);
    o.sport = (unsigned(d[16 + 2 * n]) << 8) | d[17 + 2 * n];
    o.dport = (unsigned(d[18 + 2 * n]) << 8) | d[19 + 2 * n];
  }
  return o;
}

Reading oracle(const std::vector<uint8_t> & d) {
  if (d.empty()) {
    return Reading{};
  }
  if (d[0] == 'P') {
    return oracle_v1(d);
  }
  if (d[0] == 0x0D) {
    return oracle_v2(d);
  }
  Reading o;
  o.v = Verdict::Refused;
  return o;
}

bool address_is(const GCU_Socket_Address & a, bool v6, const uint8_t * bytes,
    unsigned port) {
  return a.family == (v6 ? GCU_SOCKET_IPV6 : GCU_SOCKET_IPV4)
      && a.port == port && std::memcmp(a.bytes, bytes, v6 ? 16 : 4) == 0
      && a.scope_id == 0;
}

// The parser's answer against the oracle's, wherever the oracle decides.
void judge(const Reading & o, const Answer & a) {
  switch (o.v) {
  case Verdict::Undecided:
    return;
  case Verdict::Refused:
  case Verdict::Corrupt:
    if (a.r == GNIO_OK) {
      // Taken, or still waiting for bytes that cannot make it valid.
      broken(o.why);
    }
    if (a.r != (o.v == Verdict::Corrupt ? GNIO_ERR_CORRUPT : GNIO_ERR_FORMAT)) {
      broken("wrong refusal");
    }
    return;
  case Verdict::Header:
    if (a.r != GNIO_OK || a.used == 0) {
      broken("refused when valid");
    }
    if (a.used != o.used || a.h.version != o.version || a.h.local != o.local) {
      broken("wrong header");
    }
    if (!o.local && (!address_is(a.h.source, o.v6, o.src, o.sport)
                        || !address_is(a.h.destination, o.v6, o.dst,
                            o.dport))) {
      broken("wrong header");
    }
    return;
  }
}

// Give every 4-byte CRC32c field in a version 2 header the right checksum,
// the fields read from where the oracle reads them.
void fix_checksum(std::vector<uint8_t> & d) {
  if (d.size() < 16 || std::memcmp(d.data(), kSig, 12) != 0) {
    return;
  }
  size_t total = 16 + ((size_t(d[14]) << 8) | d[15]);
  unsigned fam = d[13] >> 4;
  size_t block = fam == 1 ? 12 : fam == 2 ? 36 : fam == 3 ? 216 : 0;
  if (total > d.size() || 16 + block > total) {
    return;
  }
  for (size_t at = 16 + block; at + 3 <= total;) {
    size_t len = (size_t(d[at + 1]) << 8) | d[at + 2];
    if (len > total - at - 3) {
      return;
    }
    if (d[at] == 0x03 && len == 4) {
      std::memset(&d[at + 3], 0, 4);
      uint32_t c = crc32c(d.data(), total);
      for (int k = 0; k < 4; k++) {
        d[at + 3 + size_t(k)] =
            uint8_t(c >> (g_crc_big_endian ? 24 - 8 * k : 8 * k));
      }
      return;
    }
    at += 3 + len;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  static bool calibrated = false;
  if (!calibrated) {
    calibrate();
    calibrated = true;
  }
  if (size == 0) {
    return 0;
  }
  const unsigned opt = data[0];
  std::vector<uint8_t> d;
  switch (opt & 3u) {
  case 1:
    d.assign({'P', 'R', 'O', 'X', 'Y', ' '});
    break;
  case 2:
    d.assign(kSig, kSig + 12);
    break;
  case 3:
    d.assign(kSig, kSig + 12);
    d.push_back(0x21);
    d.push_back(0x11);
    break;
  default:
    break;
  }
  d.insert(d.end(), data + 1, data + size);
  if (opt & 4u) {
    fix_checksum(d);
  }

  Answer whole = ask(d.data(), d.size());

  // Prefixes: every length up to a few hundred bytes, then a sample, and the
  // last few, so that the longest headers stay cheap to check.
  bool seen = false;
  Answer first{};
  std::vector<size_t> sampled;
  for (size_t n = 0; n <= d.size();
       n = (n < 512 || n + 8 >= d.size()) ? n + 1
                                          : std::min(n + 251, d.size() - 8)) {
    Answer p = ask(d.data(), n);
    sampled.push_back(n);
    if (!seen) {
      if (p.decided()) {
        seen = true;
        first = p;
      }
    } else if (!same(p, first)) {
      broken("decision changed");
    }
  }
  if (seen && !same(whole, first)) {
    broken("decision changed");
  }
  if (!seen && whole.decided()) {
    broken("decision changed");
  }

  if (d.empty()) {
    return 0;
  }
  if (d[0] != 'P' && d[0] != 0x0D && whole.r != GNIO_ERR_FORMAT) {
    broken("guessed");
  }

  // The oracle, over the whole input and every prefix sampled: last, so
  // that a defect the invariants above name is reported under that name.
  auto judged = [&]() {
    judge(oracle(d), whole);
    for (size_t n : sampled) {
      std::vector<uint8_t> head(d.begin(), d.begin() + std::ptrdiff_t(n));
      judge(oracle(head), ask(head.data(), n));
    }
    return 0;
  };
  if (whole.r != GNIO_OK || whole.used == 0) {
    return judged();
  }

  // The header alone, and with one byte after it.
  Answer alone = ask(d.data(), whole.used);
  if (!same(alone, whole)) {
    broken("not reparsed");
  }
  std::vector<uint8_t> more(d.begin(), d.begin() + std::ptrdiff_t(whole.used));
  more.push_back(0x0D);
  if (!same(ask(more.data(), more.size()), whole)) {
    broken("not reparsed");
  }

  return judged();
}
