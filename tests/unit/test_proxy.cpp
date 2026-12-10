/**
 * @file
 *
 * The PROXY protocol header parser, versions 1 and 2.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

Bytes text(const std::string & s) {
  return Bytes(s.begin(), s.end());
}

Bytes hex(const char * h) {
  Bytes out;
  for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoul(std::string(h + i, 2), nullptr, 16)));
  }
  return out;
}

struct Parsed {
  GNIO_Result r = GNIO_ERR_INTERNAL;
  size_t used = 99;
  GNIO_ProxyHeader h{};
};

Parsed parse(const Bytes & b) {
  Parsed p;
  p.r = gnio_proxy_parse(b.data(), b.size(), &p.h, &p.used);
  return p;
}

std::string addr(const GCU_Socket_Address & a) {
  char buf[GCU_SOCKET_ADDRESS_STRING_MAX];
  if (gcu_socket_address_format(&a, buf, sizeof buf) != GCU_SOCKET_OK) {
    return "?";
  }
  return buf;
}

// CRC32c written independently of the library's, table-driven, and checked
// against the catalogue's check value before it is used to build a header.
uint32_t crc32c(const Bytes & b) {
  static uint32_t table[256];
  static bool made = false;
  if (!made) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++) {
        c = (c & 1) ? (c >> 1) ^ 0x82F63B78u : c >> 1;
      }
      table[i] = c;
    }
    made = true;
  }
  uint32_t c = 0xFFFFFFFFu;
  for (uint8_t x : b) {
    c = table[(c ^ x) & 0xFF] ^ (c >> 8);
  }
  return c ^ 0xFFFFFFFFu;
}

const uint8_t kSig[12] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
    0x55, 0x49, 0x54, 0x0A};

// A version 2 header: the version-and-command byte, the family-and-transport
// byte, and the body (addresses and fields); the length is the body's.
Bytes v2(uint8_t ver_cmd, uint8_t fam, const Bytes & body) {
  Bytes b(kSig, kSig + 12);
  b.push_back(ver_cmd);
  b.push_back(fam);
  b.push_back(static_cast<uint8_t>(body.size() >> 8));
  b.push_back(static_cast<uint8_t>(body.size()));
  b.insert(b.end(), body.begin(), body.end());
  return b;
}

Bytes tlv(uint8_t type, const Bytes & value) {
  Bytes b{type, static_cast<uint8_t>(value.size() >> 8),
      static_cast<uint8_t>(value.size())};
  b.insert(b.end(), value.begin(), value.end());
  return b;
}

const Bytes kTcp4 = {192, 0, 2, 1, 198, 51, 100, 7, 0xD4, 0x31, 0x01, 0xBB};

// A version 2 TCP4 header with a CRC32c field, the checksum filled in.
Bytes with_crc(const Bytes & extra_before, const Bytes & extra_after) {
  Bytes body = kTcp4;
  body.insert(body.end(), extra_before.begin(), extra_before.end());
  size_t at = 16 + body.size() + 3;
  Bytes c = tlv(0x03, Bytes(4, 0));
  body.insert(body.end(), c.begin(), c.end());
  body.insert(body.end(), extra_after.begin(), extra_after.end());
  Bytes h = v2(0x21, 0x11, body);
  uint32_t crc = crc32c(h);
  h[at] = static_cast<uint8_t>(crc >> 24);
  h[at + 1] = static_cast<uint8_t>(crc >> 16);
  h[at + 2] = static_cast<uint8_t>(crc >> 8);
  h[at + 3] = static_cast<uint8_t>(crc);
  return h;
}

// Every proper prefix of a header is "not yet", never a decision.
void every_prefix_waits(const Bytes & h, size_t header_len) {
  for (size_t n = 0; n < header_len; n++) {
    Bytes p(h.begin(), h.begin() + static_cast<std::ptrdiff_t>(n));
    Parsed r = parse(p);
    EXPECT_EQ(r.r, GNIO_OK) << "prefix of " << n;
    EXPECT_EQ(r.used, 0u) << "prefix of " << n;
  }
}

} // namespace

// ---- Headers a real sender wrote --------------------------------------------

// Captured from HAProxy 3.0.11 as the sender (`send-proxy`, `send-proxy-v2`,
// and `proxy-v2-options crc32c,unique-id,authority`), each followed by the
// client's "hello\n".
TEST(ProxyFromASender, Version1OverIPv4) {
  Bytes b = hex("50524f58592054435034203132372e302e302e31203132372e302e302e31"
                "2034303030332038303033" "0d0a68656c6c6f0a");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, b.size() - 6);
  EXPECT_EQ(p.h.version, 1u);
  EXPECT_FALSE(p.h.local);
  EXPECT_EQ(addr(p.h.source), "127.0.0.1:40003");
  EXPECT_EQ(addr(p.h.destination), "127.0.0.1:8003");
}

TEST(ProxyFromASender, Version1OverIPv6) {
  Bytes b = hex("50524f58592054435036203a3a31203a3a312034303030342038303034"
                "0d0a68656c6c6f0a");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, b.size() - 6);
  EXPECT_EQ(addr(p.h.source), "[::1]:40004");
  EXPECT_EQ(addr(p.h.destination), "[::1]:8004");
}

TEST(ProxyFromASender, Version2OverIPv4) {
  Bytes b = hex("0d0a0d0a000d0a515549540a2111000c7f0000017f0000019c451f45"
                "68656c6c6f0a");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 28u);
  EXPECT_EQ(p.h.version, 2u);
  EXPECT_FALSE(p.h.local);
  EXPECT_EQ(addr(p.h.source), "127.0.0.1:40005");
  EXPECT_EQ(addr(p.h.destination), "127.0.0.1:8005");
}

TEST(ProxyFromASender, Version2WithItsChecksumOverIPv4) {
  Bytes b = hex("0d0a0d0a000d0a515549540a211100137f0000017f0000019c411f41"
                "0300045fa9d775" "68656c6c6f0a");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 35u);
  EXPECT_EQ(addr(p.h.source), "127.0.0.1:40001");
}

TEST(ProxyFromASender, Version2WithItsChecksumOverIPv6) {
  Bytes b = hex("0d0a0d0a000d0a515549540a2121002b"
                "00000000000000000000000000000001"
                "00000000000000000000000000000001"
                "9c421f42030004" "9334a44e" "68656c6c6f0a");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 59u);
  EXPECT_EQ(addr(p.h.source), "[::1]:40002");
  EXPECT_EQ(addr(p.h.destination), "[::1]:8002");
}

TEST(ProxyFromASender, Version2WithAChecksumAndAUniqueId) {
  Bytes b = hex("0d0a0d0a000d0a515549540a211100447f0000017f0000019c461f46"
                "0300041bf4d07d05002e37463030303030313a394334365f37463030"
                "303030313a314634365f36423141384535365f303030353a30303039"
                "68656c6c6f0a");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 16u + 0x44u);
  EXPECT_EQ(addr(p.h.source), "127.0.0.1:40006");
}

TEST(ProxyFromASender, OneByteChangedFailsItsChecksum) {
  Bytes b = hex("0d0a0d0a000d0a515549540a211100137f0000017f0000019c411f41"
                "0300045fa9d775");
  b[19] ^= 1; // the source address
  EXPECT_EQ(parse(b).r, GNIO_ERR_CORRUPT);
}

// ---- Version 1 ---------------------------------------------------------------

TEST(ProxyV1, TakesTheAddressesAndPortsAndLeavesWhatFollows) {
  Bytes b = text("PROXY TCP4 192.0.2.1 198.51.100.7 54321 443\r\nGET /");
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, b.size() - 5);
  EXPECT_EQ(addr(p.h.source), "192.0.2.1:54321");
  EXPECT_EQ(addr(p.h.destination), "198.51.100.7:443");
}

TEST(ProxyV1, ReadsEveryIPv6TextForm) {
  struct {
    const char * in;
    const char * out;
  } cases[] = {
      {"2001:db8:0:0:1:0:0:1", "[2001:db8::1:0:0:1]"},
      {"2001:DB8::1", "[2001:db8::1]"},
      {"::", "[::]"},
      {"::1", "[::1]"},
      {"1::", "[1::]"},
      {"1:2:3:4:5:6:7::", "[1:2:3:4:5:6:7:0]"},
      {"::2:3:4:5:6:7:8", "[0:2:3:4:5:6:7:8]"},
      {"::ffff:192.0.2.1", "[::ffff:192.0.2.1]"},
      {"64:ff9b::192.0.2.33", "[64:ff9b::c000:221]"},
      {"1:2:3:4:5:6:1.2.3.4", "[1:2:3:4:5:6:102:304]"},
  };
  for (auto & c : cases) {
    Bytes b = text(std::string("PROXY TCP6 ") + c.in + " ::1 1 2\r\n");
    Parsed p = parse(b);
    ASSERT_EQ(p.r, GNIO_OK) << c.in;
    EXPECT_EQ(addr(p.h.source), std::string(c.out) + ":1") << c.in;
  }
}

TEST(ProxyV1, RefusesEveryMalformedIPv6Text) {
  const char * bad[] = {
      "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "1::2::3", ":1::2", "1::2:",
      "12345::", "g::", "::ffff:1.2.3", "::ffff:1.2.3.4.5", "1.2.3.4::",
      "1:2:3:4:5:6:7:1.2.3.4", "::ffff:01.2.3.4", "fe80::1%eth0", "[::1]",
      ":::", "1:", ":",
  };
  for (const char * s : bad) {
    Bytes b = text(std::string("PROXY TCP6 ") + s + " ::1 1 2\r\n");
    EXPECT_EQ(parse(b).r, GNIO_ERR_FORMAT) << s;
  }
}

TEST(ProxyV1, RefusesLeadingZerosAndNumbersOutOfRange) {
  const char * bad[] = {
      "PROXY TCP4 01.2.3.4 1.2.3.4 1 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.256 1 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 01 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 65536\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 655350\r\n",
      "PROXY TCP4 1.2.3 1.2.3.4 1 2\r\n",
      "PROXY TCP4 1.2.3.4.5 1.2.3.4 1 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 -1 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 +1 2\r\n",
  };
  for (const char * s : bad) {
    EXPECT_EQ(parse(text(s)).r, GNIO_ERR_FORMAT) << s;
  }
  Parsed p = parse(text("PROXY TCP4 0.0.0.0 255.255.255.255 0 65535\r\n"));
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(addr(p.h.destination), "255.255.255.255:65535");
}

TEST(ProxyV1, RefusesAnythingButOneSpaceBetweenFields) {
  const char * bad[] = {
      "PROXY  TCP4 1.2.3.4 1.2.3.4 1 2\r\n",
      "PROXY TCP4 1.2.3.4  1.2.3.4 1 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 2 \r\n",
      "PROXY TCP4\t1.2.3.4 1.2.3.4 1 2\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1\r\n",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 2 3\r\n",
      "PROXY TCP4\r\n",
      "PROXY \r\n",
      "PROXY\r\n",
  };
  for (const char * s : bad) {
    EXPECT_EQ(parse(text(s)).r, GNIO_ERR_FORMAT) << s;
  }
}

TEST(ProxyV1, RefusesAFamilyItsAddressesDoNotMatch) {
  EXPECT_EQ(parse(text("PROXY TCP4 ::1 ::1 1 2\r\n")).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY TCP6 1.2.3.4 1.2.3.4 1 2\r\n")).r,
      GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY tcp4 1.2.3.4 1.2.3.4 1 2\r\n")).r,
      GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY UDP4 1.2.3.4 1.2.3.4 1 2\r\n")).r,
      GNIO_ERR_FORMAT);
}

TEST(ProxyV1, UnknownKeepsTheRealAddressesWhateverFollowsIt) {
  for (const char * s : {"PROXY UNKNOWN\r\n",
           "PROXY UNKNOWN ffff:f...f:ffff 1.2.3.4 65535 x\r\n"}) {
    Bytes b = text(s);
    Parsed p = parse(b);
    ASSERT_EQ(p.r, GNIO_OK) << s;
    EXPECT_TRUE(p.h.local);
    EXPECT_EQ(p.used, b.size());
  }
  EXPECT_EQ(parse(text("PROXY UNKNOWNX\r\n")).r, GNIO_ERR_FORMAT);
}

TEST(ProxyV1, TheLineEndsWithinOneHundredAndSevenBytes) {
  std::string head = "PROXY UNKNOWN ";
  std::string longest = head + std::string(107 - head.size() - 2, 'x') + "\r\n";
  ASSERT_EQ(longest.size(), 107u);
  Parsed p = parse(text(longest));
  EXPECT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 107u);
  std::string over = head + std::string(107 - head.size() - 1, 'x') + "\r\n";
  EXPECT_EQ(parse(text(over)).r, GNIO_ERR_FORMAT);
  // 107 bytes with no CRLF among them is decided; 106 is not yet.
  std::string open = head + std::string(107 - head.size(), 'x');
  EXPECT_EQ(parse(text(open)).r, GNIO_ERR_FORMAT);
  Parsed wait = parse(text(open.substr(0, 106)));
  EXPECT_EQ(wait.r, GNIO_OK);
  EXPECT_EQ(wait.used, 0u);
}

TEST(ProxyV1, OnlyACarriageReturnAndLineFeedEndTheLine) {
  // A line feed cannot continue a port or a protocol name: refused.
  EXPECT_EQ(parse(text("PROXY TCP4 1.2.3.4 1.2.3.4 1 2\n")).r,
      GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY TCP4 1.2.3.4 1.2.3.4 1 2\n\r\n")).r,
      GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY TCP4 1.2.3.4 1.2.3.4 1 2\r\r\n")).r,
      GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY UNKNOWN\n")).r, GNIO_ERR_FORMAT);
  // After UNKNOWN and a space, a carriage return alone is part of what is
  // ignored, and the line still waits for its CRLF.
  Parsed p = parse(text("PROXY UNKNOWN a\rb"));
  EXPECT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 0u);
  p = parse(text("PROXY UNKNOWN a\rb\r\n"));
  EXPECT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 19u);
}

TEST(ProxyV1, EveryPrefixWaitsForMore) {
  std::string line = "PROXY TCP6 2001:db8::1 ::ffff:1.2.3.4 1 2\r\n";
  every_prefix_waits(text(line + "X"), line.size());
}

TEST(ProxyV1, ADifferentByteIsRefusedAsSoonAsItArrives) {
  EXPECT_EQ(parse(text("PROXX")).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PR0")).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY\t")).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY Q")).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(text("PROXY TCP4 \x01")).r, GNIO_ERR_FORMAT);
}

// Each line's last byte is the first that no valid line can have there: the
// line without it waits, and with it is refused, long before a CRLF.
TEST(ProxyV1, ALineIsRefusedAtTheFirstByteNoLineCouldHave) {
  const char * lines[] = {
      "PROXY Q",
      "PROXY TCP5",
      "PROXY TCP4\r",
      "PROXY TCP4 \x01",
      "PROXY TCP4  ",
      "PROXY UNKNOWNX",
      "PROXY UNKNOWN\n",
      "PROXY UNKNOWN\rX",
      "PROXY TCP4 1.2.3.4.",
      "PROXY TCP4 1..",
      "PROXY TCP4 .",
      "PROXY TCP4 256",
      "PROXY TCP4 1.2.3.1000",
      "PROXY TCP4 01",
      "PROXY TCP4 1:",
      "PROXY TCP4 1.2.3 ",
      "PROXY TCP4 1.2.3.4 1.2.3.4 65536",
      "PROXY TCP4 1.2.3.4 1.2.3.4 123456",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 02",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 x",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 2 ",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1 2\rX",
      "PROXY TCP4 1.2.3.4 1.2.3.4 1\r",
      "PROXY TCP6 g",
      "PROXY TCP6 12345",
      "PROXY TCP6 :1",
      "PROXY TCP6 :::",
      "PROXY TCP6 1::2::",
      "PROXY TCP6 1:2:3:4:5:6:7:8:",
      "PROXY TCP6 1:2:3:4:5:6:7::1",
      "PROXY TCP6 1.",
      "PROXY TCP6 1:2:3:4:5:6:7:1.",
      "PROXY TCP6 ::1:2:3:4:5:6:1.",
      "PROXY TCP6 ::1.2.3.4:",
      "PROXY TCP6 ::01.",
      "PROXY TCP6 1:2:3:4:5:6:7 ",
  };
  for (const char * l : lines) {
    std::string line = l;
    Parsed before = parse(text(line.substr(0, line.size() - 1)));
    EXPECT_EQ(before.r, GNIO_OK) << line;
    EXPECT_EQ(before.used, 0u) << line;
    EXPECT_EQ(parse(text(line)).r, GNIO_ERR_FORMAT) << line;
  }
}

// ---- Version 2 ---------------------------------------------------------------

TEST(ProxyV2, TakesIPv4AndIPv6OverTcp) {
  Parsed p = parse(v2(0x21, 0x11, kTcp4));
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 28u);
  EXPECT_EQ(addr(p.h.source), "192.0.2.1:54321");
  EXPECT_EQ(addr(p.h.destination), "198.51.100.7:443");

  Bytes six(36, 0);
  six[0] = 0x20;
  six[1] = 0x01;
  six[15] = 0x05;
  six[31] = 0x06;
  six[32] = 0x00;
  six[33] = 0x50;
  six[34] = 0x01;
  six[35] = 0xBB;
  p = parse(v2(0x21, 0x21, six));
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(addr(p.h.source), "[2001::5]:80");
  EXPECT_EQ(addr(p.h.destination), "[::6]:443");
}

TEST(ProxyV2, LocalKeepsTheRealAddressesAndIgnoresTheFamily) {
  for (uint8_t fam : {0x00, 0x11, 0x21, 0xFF, 0x47}) {
    Bytes b = v2(0x20, fam, Bytes(7, 0xAB));
    Parsed p = parse(b);
    ASSERT_EQ(p.r, GNIO_OK) << int(fam);
    EXPECT_TRUE(p.h.local);
    EXPECT_EQ(p.used, b.size());
  }
}

TEST(ProxyV2, AFamilyOrTransportItDoesNotCarryKeepsTheRealAddresses) {
  struct {
    uint8_t fam;
    size_t len;
  } cases[] = {{0x00, 0}, {0x10, 12}, {0x10, 3}, {0x12, 12}, {0x22, 36},
      {0x31, 216}, {0x32, 216}, {0x20, 0}};
  for (auto & c : cases) {
    Bytes b = v2(0x21, c.fam, Bytes(c.len, 1));
    Parsed p = parse(b);
    ASSERT_EQ(p.r, GNIO_OK) << int(c.fam);
    EXPECT_TRUE(p.h.local) << int(c.fam);
    EXPECT_EQ(p.used, b.size());
  }
}

// With an UNSPEC family there is no address block: what follows the fixed
// part are fields, read like any other header's, and bytes that are not
// fields are refused.
TEST(ProxyV2, AnUnspecifiedFamilyCarriesOnlyFields) {
  for (uint8_t fam : {0x00, 0x01, 0x02}) {
    Bytes ok = v2(0x21, fam, tlv(0x04, Bytes(6, 1)));
    Parsed p = parse(ok);
    ASSERT_EQ(p.r, GNIO_OK) << int(fam);
    EXPECT_TRUE(p.h.local);
    EXPECT_EQ(p.used, ok.size());
    EXPECT_EQ(parse(v2(0x21, fam, Bytes(9, 1))).r, GNIO_ERR_FORMAT) << int(fam);
    EXPECT_EQ(parse(v2(0x21, fam, kTcp4)).r, GNIO_ERR_FORMAT) << int(fam);
  }
}

// A family past AF_UNIX is refused from its byte, however long the block
// that follows and whatever it holds.
TEST(ProxyV2, AnUndefinedFamilyIsRefusedWhateverItsLength) {
  for (uint8_t fam : {0x41, 0x51, 0x40, 0xF1}) {
    for (size_t len : {216u, 217u, 300u, 1000u}) {
      Bytes b = v2(0x21, fam, Bytes(len, 0));
      EXPECT_EQ(parse(b).r, GNIO_ERR_FORMAT) << int(fam) << " " << len;
      EXPECT_EQ(parse(Bytes(b.begin(), b.begin() + 14)).r, GNIO_ERR_FORMAT)
          << int(fam);
    }
  }
}

TEST(ProxyV2, RefusesAnUndefinedFamilyTransportCommandOrVersion) {
  EXPECT_EQ(parse(v2(0x21, 0x41, kTcp4)).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x21, 0x13, kTcp4)).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x22, 0x11, kTcp4)).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x2F, 0x11, kTcp4)).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x11, 0x11, kTcp4)).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x31, 0x11, kTcp4)).r, GNIO_ERR_FORMAT);
}

TEST(ProxyV2, RefusesALengthTooShortForItsAddressesBeforeTheyArrive) {
  Bytes b = v2(0x21, 0x11, Bytes(11, 0));
  // Decided from the fixed part alone.
  EXPECT_EQ(parse(Bytes(b.begin(), b.begin() + 16)).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x21, 0x21, Bytes(35, 0))).r, GNIO_ERR_FORMAT);
  EXPECT_EQ(parse(v2(0x21, 0x31, Bytes(215, 0))).r, GNIO_ERR_FORMAT);
}

TEST(ProxyV2, SkipsFieldsItDoesNotUse) {
  Bytes body = kTcp4;
  for (auto & t : {tlv(0x01, text("h2")), tlv(0x02, text("example.com")),
           tlv(0x04, Bytes(10, 0)), tlv(0x20, Bytes(40, 7)),
           tlv(0xE0, Bytes()), tlv(0x30, text("ns"))}) {
    body.insert(body.end(), t.begin(), t.end());
  }
  Bytes b = v2(0x21, 0x11, body);
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, b.size());
}

TEST(ProxyV2, RefusesAFieldThatDoesNotFit) {
  Bytes body = kTcp4;
  Bytes t = tlv(0x01, text("h2"));
  body.insert(body.end(), t.begin(), t.end() - 1); // one byte short
  EXPECT_EQ(parse(v2(0x21, 0x11, body)).r, GNIO_ERR_FORMAT);
  for (size_t extra : {1u, 2u}) {
    Bytes cut = kTcp4;
    cut.insert(cut.end(), extra, 0x04); // a field's type, no whole length
    EXPECT_EQ(parse(v2(0x21, 0x11, cut)).r, GNIO_ERR_FORMAT) << extra;
  }
}

TEST(ProxyV2, ChecksTheChecksumWhereverItStands) {
  ASSERT_EQ(crc32c(text("123456789")), 0xE3069283u) << "the test's own CRC";
  Bytes noop = tlv(0x04, Bytes(5, 0));
  for (auto & h : {with_crc({}, {}), with_crc(noop, {}), with_crc({}, noop)}) {
    Parsed p = parse(h);
    ASSERT_EQ(p.r, GNIO_OK);
    EXPECT_EQ(p.used, h.size());
    for (size_t i = 0; i < h.size(); i++) {
      if (i + 2 < h.size() && h[i] == 0x03 && h[i + 1] == 0
          && h[i + 2] == 4 && i >= 28) {
        continue; // the checksum's own type: another type is not checked
      }
      Bytes bad = h;
      bad[i] ^= 0x10;
      Parsed q = parse(bad);
      if (i < 12) {
        EXPECT_EQ(q.r, GNIO_ERR_FORMAT) << i;
      } else {
        // Refused, or (a length made longer) still waiting: never taken.
        EXPECT_TRUE(q.r != GNIO_OK || q.used == 0)
            << "byte " << i << " changed and taken";
      }
    }
  }
}

namespace {

// A header with a CRC32c field as the first after the body given, the
// checksum filled in (and then changed by @p delta).
Bytes crc_after(uint8_t ver_cmd, uint8_t fam, const Bytes & block,
    uint32_t delta) {
  Bytes body = block;
  size_t at = 16 + body.size() + 3;
  Bytes c = tlv(0x03, Bytes(4, 0));
  body.insert(body.end(), c.begin(), c.end());
  Bytes h = v2(ver_cmd, fam, body);
  uint32_t crc = crc32c(h) ^ delta;
  h[at] = static_cast<uint8_t>(crc >> 24);
  h[at + 1] = static_cast<uint8_t>(crc >> 16);
  h[at + 2] = static_cast<uint8_t>(crc >> 8);
  h[at + 3] = static_cast<uint8_t>(crc);
  return h;
}

} // namespace

// Section 2.2.3: a receiver that supports the checksum MUST verify it when
// it is provided. A LOCAL header, and one whose family or transport is
// UNSPEC, carries its fields after the family's address block (none for
// UNSPEC), and a checksum there is verified like any other.
TEST(ProxyV2, ChecksTheChecksumWhenNoAddressesAreTaken) {
  struct {
    uint8_t cmd;
    uint8_t fam;
    size_t block;
  } cases[] = {{0x20, 0x00, 0}, {0x21, 0x00, 0}, {0x21, 0x01, 0},
      {0x21, 0x02, 0}, {0x20, 0x11, 12}, {0x20, 0x21, 36}, {0x20, 0x31, 216},
      {0x21, 0x10, 12}, {0x21, 0x20, 36}, {0x21, 0x30, 216}};
  for (auto & c : cases) {
    Bytes good = crc_after(c.cmd, c.fam, Bytes(c.block, 7), 0);
    Parsed p = parse(good);
    ASSERT_EQ(p.r, GNIO_OK) << int(c.cmd) << "/" << int(c.fam);
    EXPECT_TRUE(p.h.local);
    EXPECT_EQ(p.used, good.size());
    for (uint32_t delta : {1u, 0x80000000u, 0x00010000u}) {
      Bytes bad = crc_after(c.cmd, c.fam, Bytes(c.block, 7), delta);
      EXPECT_EQ(parse(bad).r, GNIO_ERR_CORRUPT)
          << int(c.cmd) << "/" << int(c.fam) << " " << delta;
    }
  }
}

// With a checksum present, no change to a bit of the command, the family
// and transport, or the length is taken: each either names a header that is
// refused outright, or one whose checksum is still found and no longer
// matches, or one still waiting for bytes.
TEST(ProxyV2, AChangedCommandFamilyOrLengthBitIsNeverTaken) {
  Bytes captured = hex("0d0a0d0a000d0a515549540a211100137f0000017f0000019c411f41"
                       "0300045fa9d775");
  Bytes noop = tlv(0x04, Bytes(5, 0));
  for (auto & h : {captured, with_crc({}, {}), with_crc(noop, {}),
           crc_after(0x21, 0x21, Bytes(36, 3), 0)}) {
    ASSERT_EQ(parse(h).used, h.size());
    for (size_t i = 12; i < 16; i++) {
      for (int bit = 0; bit < 8; bit++) {
        Bytes bad = h;
        bad[i] ^= static_cast<uint8_t>(1u << bit);
        Parsed q = parse(bad);
        EXPECT_TRUE(q.r != GNIO_OK || q.used == 0)
            << "byte " << i << " bit " << bit << " changed and taken";
      }
    }
  }
}

// A LOCAL header's bytes after its block that are not fields are discarded
// with it: there is no checksum to find.
TEST(ProxyV2, LocalBytesThatAreNotFieldsAreDiscarded) {
  Bytes b = v2(0x20, 0x00, Bytes{0x03, 0x00, 0x04, 1, 2, 3});
  Parsed p = parse(b);
  ASSERT_EQ(p.r, GNIO_OK);
  EXPECT_TRUE(p.h.local);
  EXPECT_EQ(p.used, b.size());
}

TEST(ProxyV2, RefusesAChecksumOfTheWrongSizeOrASecondOne) {
  Bytes body = kTcp4;
  Bytes t = tlv(0x03, Bytes(3, 0));
  body.insert(body.end(), t.begin(), t.end());
  EXPECT_EQ(parse(v2(0x21, 0x11, body)).r, GNIO_ERR_FORMAT);
  Bytes h = with_crc({}, tlv(0x03, Bytes(4, 0)));
  EXPECT_EQ(parse(h).r, GNIO_ERR_FORMAT);
}

TEST(ProxyV2, AUniqueIdIsAtMostOneHundredAndTwentyEightBytes) {
  Bytes ok = kTcp4;
  Bytes t = tlv(0x05, Bytes(128, 'a'));
  ok.insert(ok.end(), t.begin(), t.end());
  EXPECT_EQ(parse(v2(0x21, 0x11, ok)).r, GNIO_OK);
  Bytes over = kTcp4;
  t = tlv(0x05, Bytes(129, 'a'));
  over.insert(over.end(), t.begin(), t.end());
  EXPECT_EQ(parse(v2(0x21, 0x11, over)).r, GNIO_ERR_FORMAT);
}

TEST(ProxyV2, TheLongestHeaderIsTakenWhole) {
  Bytes body = kTcp4;
  Bytes t = tlv(0x04, Bytes(65535 - 12 - 3, 0));
  body.insert(body.end(), t.begin(), t.end());
  Bytes b = v2(0x21, 0x11, body);
  ASSERT_EQ(b.size(), size_t(GNIO_PROXY_V2_MAX));
  Parsed p = parse(Bytes(b.begin(), b.end() - 1));
  EXPECT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, 0u);
  p = parse(b);
  EXPECT_EQ(p.r, GNIO_OK);
  EXPECT_EQ(p.used, b.size());
}

TEST(ProxyV2, EveryPrefixWaitsForMore) {
  Bytes h = with_crc(tlv(0x01, text("h2")), {});
  Bytes b = h;
  b.push_back('G');
  every_prefix_waits(b, h.size());
}

TEST(ProxyV2, ADifferentSignatureByteIsRefusedAsSoonAsItArrives) {
  for (size_t i = 1; i < 12; i++) {
    Bytes b(kSig, kSig + i + 1);
    b[i] ^= 0x01;
    EXPECT_EQ(parse(b).r, GNIO_ERR_FORMAT) << i;
  }
}

// ---- Neither -----------------------------------------------------------------

TEST(Proxy, BytesThatAreNoHeaderAreRefusedAndNeverTakenAsNone) {
  for (const char * s : {"GET / HTTP/1.1\r\n", "\x16\x03\x01", "\n", " ",
           "p", "proxy TCP4"}) {
    EXPECT_EQ(parse(text(s)).r, GNIO_ERR_FORMAT) << s;
  }
}

TEST(Proxy, NothingYetIsNotADecision) {
  GNIO_ProxyHeader h;
  size_t used = 7;
  EXPECT_EQ(gnio_proxy_parse(nullptr, 0, &h, &used), GNIO_OK);
  EXPECT_EQ(used, 0u);
}

TEST(Proxy, RefusesMissingArguments) {
  GNIO_ProxyHeader h;
  size_t used = 0;
  const uint8_t b[1] = {'P'};
  EXPECT_EQ(gnio_proxy_parse(nullptr, 1, &h, &used), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_proxy_parse(b, 1, nullptr, &used), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_proxy_parse(b, 1, &h, nullptr), GNIO_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
