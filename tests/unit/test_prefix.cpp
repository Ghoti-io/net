/**
 * @file
 *
 * Reading an address prefix's text: what is one, and every form refused.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstring>
#include <memory>
#include <string>

namespace {

GNIO_Result parse(const std::string & text, GNIO_AddressPrefix * out) {
  // Exactly the octets, so that a read past them is one past the block.
  std::unique_ptr<char[]> exact(new char[text.size()]);
  std::memcpy(exact.get(), text.data(), text.size());
  return gnio_prefix_parse(exact.get(), text.size(), out);
}

// The address and length read from @p text, written again.
std::string read(const std::string & text) {
  GNIO_AddressPrefix p;
  GNIO_Result r = parse(text, &p);
  if (r != GNIO_OK) {
    return gnio_result_string(r);
  }
  EXPECT_EQ(p.address.port, 0) << text;
  EXPECT_EQ(p.address.scope_id, 0u) << text;
  char at[GCU_SOCKET_ADDRESS_STRING_MAX];
  EXPECT_EQ(gcu_socket_address_format(&p.address, at, sizeof at), GCU_SOCKET_OK);
  return std::string(at) + "/" + std::to_string(p.bits);
}

bool holds(const std::string & prefix, const char * address) {
  GNIO_AddressPrefix p;
  EXPECT_EQ(parse(prefix, &p), GNIO_OK) << prefix;
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_parse(&a, address, 80), GCU_SOCKET_OK);
  return gnio_prefix_match(&p, 1, &a);
}

const char * const REFUSED = "Invalid format";

} // namespace

TEST(Prefix, ReadsBothFamilies) {
  EXPECT_EQ(read("10.0.0.0/8"), "10.0.0.0:0/8");
  EXPECT_EQ(read("0.0.0.0/0"), "0.0.0.0:0/0");
  EXPECT_EQ(read("192.0.2.1/32"), "192.0.2.1:0/32");
  EXPECT_EQ(read("172.16.0.0/12"), "172.16.0.0:0/12");
  EXPECT_EQ(read("::/0"), "[::]:0/0");
  EXPECT_EQ(read("::1/128"), "[::1]:0/128");
  EXPECT_EQ(read("2001:db8::/32"), "[2001:db8::]:0/32");
  EXPECT_EQ(read("2001:0DB8:0000::/33"), "[2001:db8::]:0/33");
  EXPECT_EQ(read("fe80::/10"), "[fe80::]:0/10");
  // RFC 4291, section 2.3, its legal spellings of one prefix.
  EXPECT_EQ(read("2001:0DB8:0000:CD30:0000:0000:0000:0000/60"),
      "[2001:db8:0:cd30::]:0/60");
  EXPECT_EQ(read("2001:0DB8::CD30:0:0:0:0/60"), "[2001:db8:0:cd30::]:0/60");
  EXPECT_EQ(read("2001:0DB8:0:CD30::/60"), "[2001:db8:0:cd30::]:0/60");
}

TEST(Prefix, WhatItReadsMatches) {
  EXPECT_TRUE(holds("10.0.0.0/8", "10.255.0.1"));
  EXPECT_FALSE(holds("10.0.0.0/8", "11.0.0.0"));
  EXPECT_TRUE(holds("10.0.0.0/8", "::ffff:10.1.2.3"));
  EXPECT_TRUE(holds("2001:db8::/33", "2001:db8:7fff::1"));
  EXPECT_FALSE(holds("2001:db8::/33", "2001:db8:8000::1"));
  EXPECT_TRUE(holds("::/0", "2001:db8::1"));
  EXPECT_FALSE(holds("::/0", "10.0.0.1"));
}

TEST(Prefix, RefusesALengthThatIsMissingOrNotOne) {
  for (const char * text : {"", "/", "/8", "10.0.0.1", "10.0.0.0/", "::1",
           "10.0.0.0/33", "::/129", "10.0.0.0/+8", "10.0.0.0/-0",
           "10.0.0.0/8 ", "10.0.0.0/ 8", "10.0.0.0/8/8", "10.0.0.0/0x8",
           "10.0.0.0/255.0.0.0", "10.0.0.0/4294967304", "::/18446744073709551616"}) {
    EXPECT_EQ(read(text), REFUSED) << text;
  }
}

TEST(Prefix, RefusesALeadingZero) {
  for (const char * text : {"10.0.0.0/08", "10.0.0.0/00", "::/064",
           "010.0.0.0/8", "10.00.0.0/8", "::ffff:010.0.0.0/8",
           "02001:db8::/32"}) {
    EXPECT_EQ(read(text), REFUSED) << text;
  }
}

TEST(Prefix, RefusesBitsBeyondTheLength) {
  for (const char * text : {"10.0.0.1/8", "10.0.0.1/31", "0.0.0.1/0",
           "128.0.0.0/0", "10.128.0.0/8", "2001:db8::1/64", "::1/127", "::1/0",
           "2001:db8:8000::/32", "::ffff:0:0/90"}) {
    EXPECT_EQ(read(text), REFUSED) << text;
  }
  EXPECT_EQ(read("10.128.0.0/9"), "10.128.0.0:0/9");
  EXPECT_EQ(read("2001:db8:8000::/33"), "[2001:db8:8000::]:0/33");
}

TEST(Prefix, RefusesAZone) {
  for (const char * text : {"fe80::%eth0/64", "fe80::%1/64", "fe80::/64%eth0",
           "fe80::%/64"}) {
    EXPECT_EQ(read(text), REFUSED) << text;
  }
}

TEST(Prefix, RefusesAnIpv4PrefixInAnIpv6Spelling) {
  for (const char * text : {"::ffff:10.0.0.0/104", "::ffff:0:0/96",
           "::ffff:192.0.2.1/128", "::FFFF:C000:0201/128"}) {
    EXPECT_EQ(read(text), REFUSED) << text;
  }
  // Other addresses that carry an IPv4 one are their own.
  EXPECT_EQ(read("64:ff9b::192.0.2.0/120"), "[64:ff9b::c000:200]:0/120");
  EXPECT_EQ(read("::fffe:0:0/96"), "[::fffe:0:0]:0/96");
}

TEST(Prefix, RefusesWhatIsNotAnAddress) {
  for (const char * text : {"localhost/8", "10/8", "10.0/16", "10.0.0/24",
           "10.0.0.0.0/8", "10.0.0.256/32", " 10.0.0.0/8", "[::]/0", "[::1]/128",
           "10.0.0.0:80/8", "1::2::3/64", ":::/0", ":/0", "1:2:3:4:5:6:7/112",
           "1:2:3:4:5:6:7:8:9/128", "g::/16", "0x0a.0.0.0/8"}) {
    EXPECT_EQ(read(text), REFUSED) << text;
  }
  EXPECT_EQ(read(std::string("10.0.0.0\0/8", 11)), REFUSED);
  EXPECT_EQ(read(std::string("10.0.0.0/8\0", 11)), REFUSED);
}

// Only the octets given are read, and nothing is written on a failure.
TEST(Prefix, ReadsNoFurtherThanTheLengthAndWritesOnlyOnSuccess) {
  GNIO_AddressPrefix p;
  ASSERT_EQ(gnio_prefix_parse("0.0.0.0/16", 9, &p), GNIO_OK);
  EXPECT_EQ(p.bits, 1u);
  GNIO_AddressPrefix before;
  std::memset(&before, 0x5A, sizeof before);
  std::memcpy(&p, &before, sizeof p);
  EXPECT_EQ(gnio_prefix_parse("10.0.0.1/8", 10, &p), GNIO_ERR_FORMAT);
  EXPECT_EQ(std::memcmp(&p, &before, sizeof p), 0);
  EXPECT_EQ(gnio_prefix_parse(nullptr, 0, &p), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_prefix_parse("::/0", 4, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(std::memcmp(&p, &before, sizeof p), 0);
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
