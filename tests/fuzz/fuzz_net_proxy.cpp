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
 * the input's prefixes and against a reading of the header written here,
 * independently of the library. A failed invariant is printed as
 * "fuzz_net_proxy: invariant: <name>" before the harness aborts:
 *   decision changed      once a prefix is decided (a header, or a refusal),
 *                         every longer prefix gets the same answer; before
 *                         that, every prefix waits
 *   used out of range     a header's length is within the input and within
 *                         its version's bounds, and a version 1 header ends
 *                         in CRLF
 *   not reparsed          the header's own bytes, alone or with any byte
 *                         after them, parse to the same header
 *   guessed               input that does not begin a header's signature is
 *                         refused, never taken for a connection without one
 *   unknown family accepted
 *                         a header whose addresses are used names TCP over
 *                         IPv4 or IPv6, and its addresses are of that family;
 *                         a version 2 family or transport the specification
 *                         does not define is never accepted
 *   field overrun         every field after a version 2 address block fits
 *                         in the header, and a unique ID is at most 128 bytes
 *   checksum not checked  an accepted version 2 header with a CRC32c field
 *                         has the right checksum in it
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/net/net.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

// A version 2 header's own reading: its length if the signature and the
// length are there, and where the fields after the address block start, if
// the command is PROXY over TCP for IPv4 or IPv6; 0 otherwise.
struct V2 {
  size_t total = 0;
  size_t fields = 0;
};

V2 read_v2(const std::vector<uint8_t> & d) {
  V2 v;
  if (d.size() < 16 || std::memcmp(d.data(), kSig, 12) != 0) {
    return v;
  }
  v.total = 16 + ((size_t(d[14]) << 8) | d[15]);
  if (d[12] == 0x21 && (d[13] == 0x11 || d[13] == 0x21)) {
    v.fields = 16 + (d[13] == 0x11 ? 12 : 36);
  } else if (d[12] == 0x21 && (d[13] == 0x12 || d[13] == 0x22
                                   || d[13] == 0x31 || d[13] == 0x32)) {
    v.fields = 16 + (d[13] == 0x12 ? 12 : d[13] == 0x22 ? 36 : 216);
  }
  if (v.fields > v.total) {
    v.fields = 0;
  }
  return v;
}

// Give every 4-byte CRC32c field in a version 2 header the right checksum.
void fix_checksum(std::vector<uint8_t> & d) {
  V2 v = read_v2(d);
  if (!v.fields || v.total > d.size()) {
    return;
  }
  for (size_t at = v.fields; at + 3 <= v.total;) {
    size_t len = (size_t(d[at + 1]) << 8) | d[at + 2];
    if (len > v.total - at - 3) {
      return;
    }
    if (d[at] == 0x03 && len == 4) {
      std::memset(&d[at + 3], 0, 4);
      uint32_t c = crc32c(d.data(), v.total);
      d[at + 3] = uint8_t(c >> 24);
      d[at + 4] = uint8_t(c >> 16);
      d[at + 5] = uint8_t(c >> 8);
      d[at + 6] = uint8_t(c);
      return;
    }
    at += 3 + len;
  }
}

void check_v1(const std::vector<uint8_t> & d, const Answer & a) {
  if (a.used > GNIO_PROXY_V1_MAX || a.used < 15 || d[a.used - 2] != '\r'
      || d[a.used - 1] != '\n') {
    broken("used out of range");
  }
  if (std::memcmp(d.data(), "PROXY ", 6) != 0) {
    broken("guessed");
  }
  bool unknown = std::memcmp(d.data() + 6, "UNKNOWN", 7) == 0;
  if (a.h.local != unknown) {
    broken("unknown family accepted");
  }
  if (!a.h.local) {
    bool v6 = std::memcmp(d.data() + 6, "TCP6 ", 5) == 0;
    bool v4 = std::memcmp(d.data() + 6, "TCP4 ", 5) == 0;
    GCU_Socket_Family want = v6 ? GCU_SOCKET_IPV6
                                : GCU_SOCKET_IPV4;
    if ((!v4 && !v6) || a.h.source.family != want
        || a.h.destination.family != want) {
      broken("unknown family accepted");
    }
  }
}

void check_v2(const std::vector<uint8_t> & d, const Answer & a) {
  if (a.used < 16 || a.used > GNIO_PROXY_V2_MAX) {
    broken("used out of range");
  }
  if (std::memcmp(d.data(), kSig, 12) != 0) {
    broken("guessed");
  }
  V2 v = read_v2(d);
  if (v.total != a.used) {
    broken("used out of range");
  }
  uint8_t cmd = d[12];
  uint8_t fam = d[13];
  if (cmd != 0x20 && cmd != 0x21) {
    broken("unknown family accepted");
  }
  if (cmd == 0x21 && ((fam >> 4) > 3 || (fam & 0x0F) > 2)) {
    broken("unknown family accepted");
  }
  bool carried = cmd == 0x21 && (fam == 0x11 || fam == 0x21);
  if (a.h.local == carried) {
    broken("unknown family accepted");
  }
  if (carried) {
    GCU_Socket_Family want = fam == 0x11 ? GCU_SOCKET_IPV4
                                         : GCU_SOCKET_IPV6;
    if (a.h.source.family != want || a.h.destination.family != want) {
      broken("unknown family accepted");
    }
  }
  if (!v.fields) {
    return;
  }
  for (size_t at = v.fields; at < v.total;) {
    if (v.total - at < 3) {
      broken("field overrun");
    }
    size_t len = (size_t(d[at + 1]) << 8) | d[at + 2];
    if (len > v.total - at - 3) {
      broken("field overrun");
    }
    if (d[at] == 0x05 && len > 128) {
      broken("field overrun");
    }
    if (d[at] == 0x03) {
      std::vector<uint8_t> z(d.begin(), d.begin() + std::ptrdiff_t(v.total));
      if (len != 4) {
        broken("checksum not checked");
      }
      std::memset(&z[at + 3], 0, 4);
      uint32_t c = crc32c(z.data(), z.size());
      uint32_t got = (uint32_t(d[at + 3]) << 24) | (uint32_t(d[at + 4]) << 16)
          | (uint32_t(d[at + 5]) << 8) | d[at + 6];
      if (c != got) {
        broken("checksum not checked");
      }
    }
    at += 3 + len;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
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
  for (size_t n = 0; n <= d.size();
       n = (n < 512 || n + 8 >= d.size()) ? n + 1
                                          : std::min(n + 251, d.size() - 8)) {
    Answer p = ask(d.data(), n);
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
  if (whole.r != GNIO_OK || whole.used == 0) {
    return 0;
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

  if (whole.h.version == 1) {
    check_v1(d, whole);
  } else if (whole.h.version == 2) {
    check_v2(d, whole);
  } else {
    broken("used out of range");
  }
  return 0;
}
