/**
 * @file
 *
 * Client keys and the per-key connection table.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/caps/caps_internal.h"

#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {

GCU_Socket_Address parse(const char * text) {
  GCU_Socket_Address a;
  std::memset(&a, 0, sizeof a);
  EXPECT_EQ(gcu_socket_address_parse(&a, text, 1), GCU_SOCKET_OK) << text;
  return a;
}

std::string key(const char * text) {
  GCU_Socket_Address a = parse(text);
  GNIO_ClientKey k;
  gnio_client_key(&a, &k);
  return std::string(reinterpret_cast<const char *>(k.b), sizeof k.b);
}

GNIO_ClientKey numbered(uint32_t i) {
  GNIO_ClientKey k;
  std::memset(&k, 0, sizeof k);
  k.b[0] = 4;
  // Spread the bits so that consecutive numbers are far apart in order.
  uint32_t x = i * 2654435761u;
  std::memcpy(k.b + 1, &x, sizeof x);
  std::memcpy(k.b + 5, &i, sizeof i);
  return k;
}

} // namespace

TEST(ClientKey, AnIPv4MappedAddressIsKeyedAsItsIPv4Address) {
  EXPECT_EQ(key("::ffff:192.0.2.1"), key("192.0.2.1"));
  EXPECT_NE(key("::ffff:192.0.2.1"), key("192.0.2.2"));
}

TEST(ClientKey, IPv6IsKeyedPerSlash64) {
  EXPECT_EQ(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff:ffff:ffff:ffff"));
  EXPECT_NE(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
  // The last bit of the /64 still separates two networks, and the first
  // bit after it does not.
  EXPECT_NE(key("2001:db8::"), key("2001:db8:0:1::"));
  EXPECT_EQ(key("2001:db8::"), key("2001:db8::8000:0:0:0"));
}

TEST(ClientKey, TheZoneIsNotPartOfTheKey) {
  GCU_Socket_Address a = parse("fe80::1");
  GCU_Socket_Address b = a;
  b.scope_id = 7;
  GNIO_ClientKey ka;
  GNIO_ClientKey kb;
  gnio_client_key(&a, &ka);
  gnio_client_key(&b, &kb);
  EXPECT_EQ(std::memcmp(ka.b, kb.b, sizeof ka.b), 0);
}

TEST(ClientKey, AnIPv4AddressAndAnIPv6NetworkWithTheSameBytesDiffer) {
  // ::c000:201 is not IPv4-mapped; its /64 is ::/64.
  EXPECT_NE(key("::c000:201"), key("192.0.2.1"));
  EXPECT_NE(key("0.0.0.0"), key("::"));
}

TEST(ClientKey, AnAddressOfNoFamilyIsStillAKey) {
  GCU_Socket_Address a;
  std::memset(&a, 0, sizeof a);
  GNIO_ClientKey k;
  std::memset(&k, 0xAB, sizeof k);
  gnio_client_key(&a, &k);
  GNIO_ClientKey zero;
  std::memset(&zero, 0, sizeof zero);
  EXPECT_EQ(std::memcmp(k.b, zero.b, sizeof k.b), 0);
  gnio_client_key(nullptr, &k);
  EXPECT_EQ(std::memcmp(k.b, zero.b, sizeof k.b), 0);
}

TEST(CapTable, CountsEachKeyUpToItsLimit) {
  GNIO_CapTable t;
  gnio_cap_table_init(&t, nullptr);
  GNIO_ClientKey a = numbered(1);
  GNIO_ClientKey b = numbered(2);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 2), GNIO_OK);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 2), GNIO_OK);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 2), GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_cap_table_count(&t, &a), 2u);
  EXPECT_EQ(gnio_cap_table_take(&t, &b, 2), GNIO_OK);
  gnio_cap_table_give(&t, &a);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 2), GNIO_OK);
  EXPECT_EQ(t.keys, 2u);
  gnio_cap_table_clear(&t);
  EXPECT_EQ(t.keys, 0u);
}

TEST(CapTable, ALimitOfZeroRefusesEveryConnection) {
  GNIO_CapTable t;
  gnio_cap_table_init(&t, nullptr);
  GNIO_ClientKey a = numbered(1);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 0), GNIO_ERR_LIMIT);
  EXPECT_EQ(t.keys, 0u);
}

TEST(CapTable, ALoweredLimitRefusesNewConnectionsAndKeepsTheOpenOnes) {
  GNIO_CapTable t;
  gnio_cap_table_init(&t, nullptr);
  GNIO_ClientKey a = numbered(1);
  for (int i = 0; i < 5; i++) {
    ASSERT_EQ(gnio_cap_table_take(&t, &a, 5), GNIO_OK);
  }
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 3), GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_cap_table_count(&t, &a), 5u);
  gnio_cap_table_give(&t, &a);
  gnio_cap_table_give(&t, &a);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 3), GNIO_ERR_LIMIT) << "3 open";
  gnio_cap_table_give(&t, &a);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 3), GNIO_OK) << "2 open";
  EXPECT_EQ(gnio_cap_table_count(&t, &a), 3u);
  gnio_cap_table_clear(&t);
}

TEST(CapTable, AKeyLeavesTheTableAtZeroAndAnUnknownOneIsIgnored) {
  GNIO_CapTable t;
  gnio_cap_table_init(&t, nullptr);
  GNIO_ClientKey a = numbered(1);
  GNIO_ClientKey b = numbered(2);
  gnio_cap_table_give(&t, &b);
  EXPECT_EQ(t.keys, 0u);
  ASSERT_EQ(gnio_cap_table_take(&t, &a, 1), GNIO_OK);
  gnio_cap_table_give(&t, &a);
  EXPECT_EQ(t.keys, 0u);
  EXPECT_EQ(gnio_cap_table_count(&t, &a), 0u);
  EXPECT_EQ(t.root, nullptr);
}

TEST(CapTable, StaysBalancedAndExactUnderManyKeys) {
  GNIO_CapTable t;
  gnio_cap_table_init(&t, nullptr);
  std::map<std::string, uint64_t> model;
  uint32_t x = 12345;
  for (int step = 0; step < 20000; step++) {
    x = x * 1103515245u + 12345u;
    GNIO_ClientKey k = numbered((x >> 8) % 1500);
    std::string name(reinterpret_cast<const char *>(k.b), sizeof k.b);
    if ((x >> 3) % 3 != 0) {
      GNIO_Result r = gnio_cap_table_take(&t, &k, 4);
      if (model[name] < 4) {
        ASSERT_EQ(r, GNIO_OK);
        model[name]++;
      } else {
        ASSERT_EQ(r, GNIO_ERR_LIMIT);
      }
    } else {
      gnio_cap_table_give(&t, &k);
      if (model[name] > 0) {
        model[name]--;
      }
    }
    if (model[name] == 0) {
      model.erase(name);
    }
    if (step % 97 == 0) {
      ASSERT_TRUE(gnio_cap_table_valid(&t)) << "step " << step;
      ASSERT_EQ(t.keys, model.size());
    }
  }
  ASSERT_TRUE(gnio_cap_table_valid(&t));
  for (auto & [name, count] : model) {
    GNIO_ClientKey k;
    std::memcpy(k.b, name.data(), sizeof k.b);
    ASSERT_EQ(gnio_cap_table_count(&t, &k), count);
  }
  // Empty it completely, one connection at a time.
  for (auto & [name, count] : model) {
    GNIO_ClientKey k;
    std::memcpy(k.b, name.data(), sizeof k.b);
    for (uint64_t i = 0; i < count; i++) {
      gnio_cap_table_give(&t, &k);
    }
    ASSERT_TRUE(gnio_cap_table_valid(&t));
  }
  EXPECT_EQ(t.keys, 0u);
  EXPECT_EQ(t.root, nullptr);
}

TEST(CapTable, AFailedAllocationCountsNothing) {
  GNIO_Allocator none = *gnio_allocator_default();
  none.malloc_fn = [](void *, size_t) -> void * { return nullptr; };
  GNIO_CapTable t;
  gnio_cap_table_init(&t, &none);
  GNIO_ClientKey a = numbered(1);
  EXPECT_EQ(gnio_cap_table_take(&t, &a, 5), GNIO_ERR_OOM);
  EXPECT_EQ(t.keys, 0u);
  EXPECT_EQ(gnio_cap_table_count(&t, &a), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

namespace {

GNIO_AddressPrefix prefix(const char * text, unsigned bits) {
  GNIO_AddressPrefix p = {};
  EXPECT_EQ(gcu_socket_address_parse(&p.address, text, 0), GCU_SOCKET_OK);
  p.bits = bits;
  return p;
}

bool in(const GNIO_AddressPrefix & p, const char * text) {
  GCU_Socket_Address a = {};
  EXPECT_EQ(gcu_socket_address_parse(&a, text, 1234), GCU_SOCKET_OK);
  return gnio_prefix_match(&p, 1, &a);
}

} // namespace

TEST(PrefixMatch, AnIPv4PrefixMatchesItsAddressesAndTheirMappedForm) {
  GNIO_AddressPrefix p = prefix("192.0.2.0", 24);
  EXPECT_TRUE(in(p, "192.0.2.200"));
  EXPECT_TRUE(in(p, "::ffff:192.0.2.200"));
  EXPECT_FALSE(in(p, "192.0.3.1"));
  EXPECT_FALSE(in(p, "::ffff:192.0.3.1"));
  EXPECT_FALSE(in(p, "2001:db8::c000:2c8"));
}

TEST(PrefixMatch, TheLengthIsComparedToTheBit) {
  GNIO_AddressPrefix nine = prefix("10.128.0.0", 9);
  EXPECT_TRUE(in(nine, "10.255.255.255"));
  EXPECT_FALSE(in(nine, "10.127.0.1"));
  EXPECT_TRUE(in(prefix("192.0.2.1", 32), "192.0.2.1"));
  EXPECT_FALSE(in(prefix("192.0.2.1", 32), "192.0.2.2"));
  EXPECT_TRUE(in(prefix("2001:db8::", 33), "2001:db8:7fff::1"));
  EXPECT_FALSE(in(prefix("2001:db8::", 33), "2001:db8:8000::1"));
  EXPECT_TRUE(in(prefix("::1", 128), "::1"));
  EXPECT_FALSE(in(prefix("::1", 128), "::2"));
}

TEST(PrefixMatch, AnIPv6PrefixDoesNotMatchAnIPv4Address) {
  EXPECT_FALSE(in(prefix("::", 0), "192.0.2.1"));
  // Nor when it came to a dual-stack listener: whom it trusts is the same.
  for (unsigned bits : {0u, 1u, 64u, 80u}) {
    EXPECT_FALSE(in(prefix("::", bits), "::ffff:192.0.2.1")) << bits;
  }
  EXPECT_FALSE(in(prefix("::ffff:0.0.0.0", 95), "::ffff:192.0.2.1"));
  EXPECT_TRUE(in(prefix("::ffff:0.0.0.0", 95), "::fffe:192.0.2.1"));
  EXPECT_TRUE(in(prefix("::", 0), "2001:db8::1"));
  EXPECT_TRUE(in(prefix("::", 64), "::192.0.2.1"));
  EXPECT_TRUE(in(prefix("0.0.0.0", 0), "192.0.2.1"));
  EXPECT_FALSE(in(prefix("0.0.0.0", 0), "2001:db8::1"));
}

// Built by a program, since gnio_prefix_parse() does not read one.
TEST(PrefixMatch, APrefixOfMappedAddressesIsTheIPv4Prefix) {
  GNIO_AddressPrefix p = prefix("::ffff:192.0.2.0", 120);
  EXPECT_TRUE(in(p, "::ffff:192.0.2.200"));
  EXPECT_TRUE(in(p, "192.0.2.200"));
  EXPECT_FALSE(in(p, "192.0.3.1"));
  EXPECT_FALSE(in(p, "::ffff:192.0.3.1"));
  EXPECT_TRUE(in(prefix("::ffff:0.0.0.0", 96), "192.0.2.1"));
  EXPECT_FALSE(in(prefix("::ffff:0.0.0.0", 96), "2001:db8::1"));
}

TEST(PrefixMatch, AnyOfTheListMatches) {
  GNIO_AddressPrefix list[2] = {prefix("10.0.0.0", 8), prefix("2001:db8::", 32)};
  GCU_Socket_Address a = {};
  ASSERT_EQ(gcu_socket_address_parse(&a, "2001:db8::9", 0), GCU_SOCKET_OK);
  EXPECT_TRUE(gnio_prefix_match(list, 2, &a));
  EXPECT_FALSE(gnio_prefix_match(list, 1, &a));
}

TEST(PrefixMatch, WhatCannotBeAPrefixMatchesNothing) {
  GCU_Socket_Address a = {};
  ASSERT_EQ(gcu_socket_address_parse(&a, "::1", 0), GCU_SOCKET_OK);
  GNIO_AddressPrefix too_long = prefix("::1", 160);
  EXPECT_FALSE(gnio_prefix_match(&too_long, 1, &a));
  GNIO_AddressPrefix none = prefix("::1", 0);
  none.address.family = static_cast<GCU_Socket_Family>(99);
  EXPECT_FALSE(gnio_prefix_match(&none, 1, &a));
  EXPECT_FALSE(gnio_prefix_match(nullptr, 1, &a));
  EXPECT_FALSE(gnio_prefix_match(nullptr, 0, &a));
  GNIO_AddressPrefix all = prefix("::", 0);
  EXPECT_FALSE(gnio_prefix_match(&all, 1, nullptr));
}
