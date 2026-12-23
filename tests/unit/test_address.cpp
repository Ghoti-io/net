/**
 * @file
 *
 * What class an address is in, and what a rule lets a connection go to.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstring>

namespace {

GCU_Socket_Address at(const char * text) {
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_parse(&a, text, 80), GCU_SOCKET_OK) << text;
  return a;
}

unsigned class_of(const char * text) {
  GCU_Socket_Address a = at(text);
  return gnio_address_classify(&a);
}

bool allowed(const GNIO_AddressRule * rule, const char * text) {
  GCU_Socket_Address a = at(text);
  return gnio_address_allowed(rule, &a);
}

const unsigned U = GNIO_ADDRESS_UNSPECIFIED, L = GNIO_ADDRESS_LOOPBACK,
               LL = GNIO_ADDRESS_LINK_LOCAL, P = GNIO_ADDRESS_PRIVATE,
               M = GNIO_ADDRESS_METADATA, MC = GNIO_ADDRESS_MULTICAST,
               R = GNIO_ADDRESS_RESERVED;

} // namespace

TEST(AddressClass, EveryClassOfIpv4) {
  struct Case { const char * text; unsigned cls; };
  const Case cases[] = {
      {"0.0.0.0", U}, {"0.1.2.3", U}, {"1.0.0.0", 0},
      {"127.0.0.1", L}, {"127.255.255.255", L}, {"126.255.255.255", 0},
      {"128.0.0.1", 0},
      {"169.254.0.1", LL}, {"169.254.255.255", LL}, {"169.253.0.1", 0},
      {"169.255.0.1", 0},
      {"10.0.0.0", P}, {"10.255.255.255", P}, {"9.255.255.255", 0},
      {"11.0.0.0", 0},
      {"172.16.0.0", P}, {"172.31.255.255", P}, {"172.15.255.255", 0},
      {"172.32.0.0", 0},
      {"192.168.0.1", P}, {"192.167.255.255", 0}, {"192.169.0.0", 0},
      {"100.64.0.1", P}, {"100.127.255.255", P}, {"100.63.255.255", 0},
      {"100.128.0.0", 0},
      {"224.0.0.1", MC}, {"239.255.255.255", MC}, {"223.255.255.255", 0},
      {"255.255.255.255", MC},
      {"240.0.0.1", R}, {"255.255.255.254", R},
      {"192.0.0.1", R}, {"192.0.0.8", R}, {"192.0.0.9", R}, {"192.0.0.10", R},
      {"192.0.0.170", R}, {"192.0.0.171", R}, {"192.0.0.255", R},
      {"192.31.196.1", 0}, {"192.52.193.1", 0}, {"192.175.48.1", 0},
      {"192.88.99.2", R}, {"192.0.2.55", R}, {"198.18.0.1", R},
      {"198.19.255.255", R}, {"198.20.0.0", 0}, {"198.51.100.9", R},
      {"203.0.113.9", R}, {"203.0.114.1", 0},
      {"192.88.99.1", R}, {"192.88.98.1", 0}, {"192.88.100.1", 0},
      {"8.8.8.8", 0}, {"93.184.216.34", 0}, {"1.1.1.1", 0},
      {"172.217.0.1", 0}, {"192.0.1.1", 0},
  };
  for (const Case & c : cases) {
    EXPECT_EQ(class_of(c.text), c.cls) << c.text;
  }
}

// What a cloud puts the machine's own credentials behind is a class of its
// own, so allowing link-local or private addresses does not allow it.
TEST(AddressClass, ACloudMetadataAddressIsNeitherLinkLocalNorPrivate) {
  for (const char * text : {"169.254.169.254", "169.254.170.2",
           "100.100.100.200", "168.63.129.16", "192.0.0.192"}) {
    EXPECT_EQ(class_of(text), M) << text;
  }
  EXPECT_EQ(class_of("fd00:ec2::254"), M);
  EXPECT_EQ(class_of("::ffff:169.254.169.254"), M);
  EXPECT_EQ(class_of("169.254.169.253"), LL);
  EXPECT_EQ(class_of("100.100.100.201"), P);
  EXPECT_EQ(class_of("fd00:ec2::255"), P);
  GNIO_AddressRule rule;
  rule.allow = GNIO_ADDRESS_LINK_LOCAL | GNIO_ADDRESS_PRIVATE
      | GNIO_ADDRESS_LOOPBACK;
  GCU_Socket_Address metadata = at("169.254.169.254");
  EXPECT_FALSE(gnio_address_allowed(&rule, &metadata));
  rule.allow |= GNIO_ADDRESS_METADATA;
  EXPECT_TRUE(gnio_address_allowed(&rule, &metadata));
}

TEST(AddressClass, EveryClassOfIpv6) {
  struct Case { const char * text; unsigned cls; };
  const Case cases[] = {
      {"::", U}, {"::1", L}, {"::2", U},
      {"fe80::1", LL}, {"febf:ffff::1", LL}, {"fec0::1", P}, {"fe7f::1", 0},
      {"fc00::1", P}, {"fd12:3456::1", P}, {"fdff::1", P}, {"fbff::1", 0},
      {"fe00::1", 0},
      {"ff02::1", MC}, {"ff00::", MC},
      {"2001:db8::1", R}, {"2001:db8:ffff::1", R}, {"2001:db9::1", 0},
      {"2001::1", R},
      // 2001::/23, but for what is assigned to a public use inside it.
      {"2001:1::", R}, {"2001:1::1", R}, {"2001:1::2", R}, {"2001:1::3", R},
      {"2001:1::4", R}, {"2001:4::1", R}, {"2001:4:111:ffff::", R},
      {"2001:4:112::1", 0}, {"2001:4:113::", R}, {"2001:5::1", R},
      {"2001:10::1", R}, {"2001:1f:ffff::1", R}, {"2001:20::1", 0},
      {"2001:2f:ffff::1", 0}, {"2001:30::1", 0}, {"2001:3f:ffff::1", 0},
      {"2001:40::1", R}, {"2001:1ff:ffff::1", R}, {"2001:200::1", 0},
      {"2620:4f:8000::1", 0},
      {"5f00::1", R}, {"5f00:ffff::1", R}, {"5eff::1", 0}, {"5f01::1", 0},
      {"100::1", R}, {"100:0:0:1::1", R}, {"100:0:0:2::1", 0},
      {"2001:4860:4860::8888", 0}, {"2606:4700::1111", 0},
      {"64:ff9b:1::1", P}, {"64:ff9b:2::1", 0},
      {"2001:2::1", R}, {"2001:2:0:1::1", R}, {"2001:2:1::1", R},
      {"2001:3::1", 0}, {"2001:3:ffff::1", 0}, {"3fff::1", R}, {"3fff:fff::1", R}, {"3fff:1000::1", 0},
      {"3ffe::1", 0},
  };
  for (const Case & c : cases) {
    EXPECT_EQ(class_of(c.text), c.cls) << c.text;
  }
}

// An address that carries another is the address it carries.
TEST(AddressClass, AnAddressInsideAnotherIsJudgedAsTheOneItCarries) {
  struct Case { const char * text; unsigned cls; };
  const Case cases[] = {
      {"::ffff:127.0.0.1", L}, {"::ffff:7f00:1", L},
      {"::ffff:10.0.0.1", P}, {"::ffff:192.168.1.1", P},
      {"::ffff:169.254.1.1", LL}, {"::ffff:0.0.0.0", U},
      {"::ffff:224.0.0.1", MC}, {"::ffff:8.8.8.8", 0},
      {"::ffff:0808:0808", 0},
      {"::ffff:0:127.0.0.1", L}, {"::ffff:0:10.0.0.1", P},
      {"::ffff:0:169.254.169.254", M}, {"::ffff:0:8.8.8.8", 0},
      {"::127.0.0.1", L}, {"::10.1.2.3", P}, {"::8.8.8.8", R},
      {"64:ff9b::127.0.0.1", L}, {"64:ff9b::a00:1", P},
      {"64:ff9b::8.8.8.8", 0}, {"64:ff9b::169.254.169.254", M},
      {"2002:7f00:1::", L}, {"2002:a00:1::1", P}, {"2002:808:808::1", 0},
      {"2002:a9fe:a9fe::1", M},
  };
  for (const Case & c : cases) {
    EXPECT_EQ(class_of(c.text), c.cls) << c.text;
  }
}

TEST(AddressRule, AZeroRuleAllowsOnlyAPublicAddress) {
  const GNIO_AddressRule none = {0};
  for (const char * text : {"8.8.8.8", "93.184.216.34", "2606:4700::1111"}) {
    EXPECT_TRUE(allowed(&none, text)) << text;
    EXPECT_TRUE(allowed(nullptr, text)) << text;
  }
  for (const char * text : {"127.0.0.1", "10.0.0.1", "169.254.169.254",
           "192.168.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "::1", "::",
           "fe80::1", "fc00::1", "ff02::1", "::ffff:127.0.0.1",
           "2001:db8::1"}) {
    EXPECT_FALSE(allowed(&none, text)) << text;
    EXPECT_FALSE(allowed(nullptr, text)) << text;
  }
}

TEST(AddressRule, EachBitAllowsItsOwnClassOnly) {
  const struct {
    unsigned bit;
    const char * text;
  } members[] = {{U, "0.0.0.0"}, {L, "127.0.0.1"}, {LL, "169.254.1.1"},
      {P, "10.0.0.1"}, {M, "169.254.169.254"}, {MC, "224.0.0.1"},
      {R, "240.0.0.1"}};
  for (const auto & own : members) {
    GNIO_AddressRule rule = {own.bit};
    for (const auto & m : members) {
      EXPECT_EQ(allowed(&rule, m.text), m.bit == own.bit)
          << m.text << " under the class of " << own.text;
    }
  }
  const GNIO_AddressRule all = {GNIO_ADDRESS_ALL};
  EXPECT_TRUE(allowed(&all, "127.0.0.1"));
  EXPECT_EQ(static_cast<unsigned>(GNIO_ADDRESS_ALL), U | L | LL | P | M | MC | R)
      << "a class was added without ALL";
}

TEST(AddressRule, WhatIsNotAnAddressIsRefused) {
  const GNIO_AddressRule all = {GNIO_ADDRESS_ALL};
  GCU_Socket_Address neither;
  std::memset(&neither, 0, sizeof neither);
  neither.family = GCU_SOCKET_IPV4;
  neither.bytes[0] = 8;
  EXPECT_TRUE(gnio_address_allowed(&all, &neither));
  neither.family = static_cast<GCU_Socket_Family>(0);
  ASSERT_NE(neither.family, GCU_SOCKET_IPV4);
  ASSERT_NE(neither.family, GCU_SOCKET_IPV6);
  EXPECT_FALSE(gnio_address_allowed(&all, &neither));
  EXPECT_EQ(gnio_address_classify(&neither), R);
  EXPECT_FALSE(gnio_address_allowed(&all, nullptr));
  EXPECT_EQ(gnio_address_classify(nullptr), R);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
