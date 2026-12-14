/**
 * @file
 *
 * Destination address selection: RFC 6724's default policy table (section
 * 2.1), its scopes (section 3.1) and each rule of section 6, with the
 * examples of section 10.2.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/dial/sort_internal.h"

#include <cstring>
#include <string>
#include <vector>

namespace {

GCU_Socket_Address at(const char * text) {
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_parse(&a, text, 80), GCU_SOCKET_OK) << text;
  return a;
}

struct Dest {
  const char * to;
  const char * from = nullptr; // no source query was answered
  bool deprecated = false;
  bool home = false;
  bool care_of = false;
  bool encapsulated = false;
  unsigned prefix = 0;
  bool unreachable = false;
};

// The destinations, sorted, as their texts.
std::vector<std::string> sorted(const std::vector<Dest> & dests) {
  std::vector<GNIO_SortEntry> entries;
  std::vector<uint16_t> order;
  for (size_t i = 0; i < dests.size(); i++) {
    const Dest & d = dests[i];
    GNIO_SortEntry e;
    std::memset(&e, 0, sizeof e);
    e.destination = at(d.to);
    e.order = static_cast<uint32_t>(i);
    if (d.from) {
      e.source.known = true;
      e.source.available = true;
      e.source.address = at(d.from);
    }
    if (d.unreachable) {
      e.source.known = true;
    }
    e.source.deprecated = d.deprecated;
    e.source.home = d.home;
    e.source.care_of = d.care_of;
    e.source.encapsulated = d.encapsulated;
    e.source.prefix_length = d.prefix;
    entries.push_back(e);
    order.push_back(static_cast<uint16_t>(i));
  }
  gnio_dial_sort(nullptr, 0, entries.data(), order.data(), order.size());
  std::vector<std::string> out;
  for (uint16_t i : order) {
    out.push_back(dests[i].to);
  }
  return out;
}

// `first` comes ahead of `second` whichever way round they are given: a
// rule decides it, not their order.
void expect_first(const Dest & first, const Dest & second) {
  std::vector<std::string> want = {first.to, second.to};
  EXPECT_EQ(sorted({first, second}), want);
  EXPECT_EQ(sorted({second, first}), want);
}

} // namespace

TEST(DialSort, ThePolicyTableOfSection21) {
  struct Row {
    const char * a;
    unsigned precedence;
    unsigned label;
  } rows[] = {
    {"::1", 50, 0},
    {"2001:db8::1", 40, 1},
    {"192.0.2.1", 35, 4},
    {"::ffff:192.0.2.1", 35, 4},
    {"2002:c000:201::1", 30, 2},
    {"2001:0:c000:201::1", 5, 5},
    {"fc00::1", 3, 13},
    {"fd12::1", 3, 13},
    {"::c000:201", 1, 3},
    {"fec0::1", 1, 11},
    {"3ffe::1", 1, 12},
    {"fe80::1", 40, 1},
  };
  std::vector<GNIO_AddressPolicy> table(gnio_address_policy_default(nullptr, 0));
  ASSERT_EQ(table.size(), 9u);
  ASSERT_EQ(gnio_address_policy_default(table.data(), table.size()), 9u);
  std::vector<GNIO_PolicyRow> given(table.size());
  for (size_t i = 0; i < table.size(); i++) {
    ASSERT_TRUE(gnio_dial_policy_row(&table[i], &given[i]));
  }
  for (const Row & r : rows) {
    GCU_Socket_Address a = at(r.a);
    unsigned p = 99;
    unsigned l = 99;
    gnio_dial_policy(nullptr, 0, &a, &p, &l);
    EXPECT_EQ(p, r.precedence) << r.a;
    EXPECT_EQ(l, r.label) << r.a;
    // The table a caller is given to change is the same one.
    gnio_dial_policy(given.data(), given.size(), &a, &p, &l);
    EXPECT_EQ(p, r.precedence) << r.a;
    EXPECT_EQ(l, r.label) << r.a;
  }
}

TEST(DialSort, TheScopesOfSection31) {
  struct Row {
    const char * a;
    unsigned scope;
  } rows[] = {
    {"::1", 0x2}, {"fe80::1", 0x2}, {"fec0::1", 0x5}, {"2001:db8::1", 0xe},
    {"fc00::1", 0xe}, {"ff02::1", 0x2}, {"ff05::2", 0x5}, {"ff0e::1", 0xe},
    {"127.0.0.1", 0x2}, {"169.254.1.1", 0x2}, {"10.1.2.3", 0xe},
    {"192.0.2.1", 0xe},
  };
  for (const Row & r : rows) {
    GCU_Socket_Address a = at(r.a);
    EXPECT_EQ(gnio_dial_scope(&a), r.scope) << r.a;
  }
}

TEST(DialSort, AnUnreachableDestinationComesLast) {
  // Rule 1, ahead of the precedence that would put it first.
  expect_first({"192.0.2.1", "192.0.2.9"},
      {"2001:db8::1", nullptr, false, false, false, false, 0, true});
}

TEST(DialSort, MatchingScopeComesFirst) {
  // Rule 2 (RFC 6724, section 10.2, its first two examples).
  expect_first({"2001:db8:1::1", "2001:db8:1::2"},
      {"198.51.100.121", "169.254.13.78"});
  expect_first({"198.51.100.121", "198.51.100.117"},
      {"2001:db8:1::1", "fe80::1"});
}

TEST(DialSort, ADeprecatedSourceComesLast) {
  // Rule 3 (section 10.2: fe80::2 deprecated).
  expect_first({"2001:db8:1::1", "2001:db8:1::2"},
      {"fe80::1", "fe80::2", true});
}

TEST(DialSort, AHomeAddressComesFirst) {
  // Rule 4 (section 10.2). No platform reports a care-of address to the
  // dialer; the rule is kept whole in the comparison.
  Dest home = {"2001:db8:1::1", "2001:db8:3::1", false, true};
  Dest care = {"fe80::1", "fe80::2", false, false, true};
  expect_first(home, care);
  // Both home and care-of beats one that is not.
  expect_first({"2001:db8:1::1", "2001:db8:1::2", false, true, true},
      {"fe80::1", "fe80::2"});
}

TEST(DialSort, AMatchingLabelComesFirst) {
  // Rule 5 (section 10.2: a 6to4 source).
  expect_first({"2002:c633:6401::1", "2002:c633:6401::2"},
      {"2001:db8:1::1", "2002:c633:6401::2"});
}

TEST(DialSort, HigherPrecedenceComesFirst) {
  // Rule 6 (section 10.2's third and ninth examples).
  expect_first({"2001:db8:1::1", "2001:db8:1::2"}, {"10.1.2.3", "10.1.2.4"});
  expect_first({"2001:db8:1::1", "2001:db8:1::2"},
      {"2002:c633:6401::1", "2002:c633:6401::2"});
}

TEST(DialSort, NativeIpv6PrecedesIpv4) {
  expect_first({"2001:db8::1"}, {"192.0.2.1"});
}

TEST(DialSort, TeredoFollowsIpv4) {
  expect_first({"192.0.2.1"}, {"2001:0:c000:201::1"});
  expect_first({"192.0.2.1"}, {"fd00::1"});
}

TEST(DialSort, NativeTransportComesFirst) {
  // Rule 7, between two of one precedence.
  expect_first({"2001:db8:1::1", "2001:db8:1::2"},
      {"2001:db8:2::1", "2001:db8:2::2", false, false, false, true});
}

TEST(DialSort, SmallerScopeFirst) {
  // Rule 8 (section 10.2's fourth example), with and without sources.
  expect_first({"fe80::1", "fe80::2"}, {"2001:db8:1::1", "2001:db8:1::2"});
  expect_first({"fe80::1"}, {"2001:db8:1::1"});
}

// The rules are taken in their order: each of these pairs is split by two of
// them, which disagree.
TEST(DialSort, AnEarlierRuleDecidesOverALaterOne) {
  // Rule 2's matching scope over rule 3's deprecated source.
  expect_first({"2001:db8:1::1", "2001:db8:1::2", true},
      {"198.51.100.121", "169.254.13.78"});
  // Rule 7's native transport over rule 8's smaller scope.
  expect_first({"2001:db8:1::1", "2001:db8:1::2"},
      {"fe80::1", "fe80::2", false, false, false, true});
}

TEST(DialSort, TheLongestMatchingPrefixComesFirst) {
  // Rule 9 (section 10.2's seventh example): IPv6 with no prefix told is a
  // /64.
  expect_first({"2001:db8:1::1", "2001:db8:1::2"},
      {"2001:db8:3ffe::1", "2001:db8:3f44::2"});
  // Bounded by the source's prefix: within /48, the two share it alike and
  // the order given stands.
  std::vector<Dest> alike = {{"2001:db8:3ffe::1", "2001:db8:3f44::2", false,
                                 false, false, false, 32},
      {"2001:db8:1::1", "2001:db8:1::2", false, false, false, false, 32}};
  EXPECT_EQ(sorted(alike),
      (std::vector<std::string>{"2001:db8:3ffe::1", "2001:db8:1::1"}));
  // IPv4, only when the prefix is told.
  expect_first({"198.51.100.9", "198.51.100.1", false, false, false, false, 24},
      {"198.51.99.9", "198.51.100.1", false, false, false, false, 24});
  std::vector<Dest> untold = {{"198.51.99.9", "198.51.100.1"},
      {"198.51.100.9", "198.51.100.1"}};
  EXPECT_EQ(sorted(untold),
      (std::vector<std::string>{"198.51.99.9", "198.51.100.9"}));
}

TEST(DialSort, OtherwiseTheOrderGivenStands) {
  // Rule 10.
  std::vector<Dest> d = {{"2001:db8::3"}, {"2001:db8::1"}, {"2001:db8::2"}};
  EXPECT_EQ(sorted(d),
      (std::vector<std::string>{"2001:db8::3", "2001:db8::1", "2001:db8::2"}));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
