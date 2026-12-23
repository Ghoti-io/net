/**
 * @file
 *
 * The default limits and timeouts.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstdint>
#include <cstring>

// Every field is a uint64_t, so the struct has no padding and these sizes say
// how many fields there are. A field added without a line below changes the
// size and fails to compile here, which is what keeps the next test complete.
static_assert(sizeof(GNIO_Limits) == 12 * sizeof(uint64_t),
    "GNIO_Limits gained or lost a field: update LimitsDefault below");
static_assert(sizeof(GNIO_Timeouts) == 6 * sizeof(uint64_t),
    "GNIO_Timeouts gained or lost a field: update TimeoutsDefault below");

// The accepted defaults, each with its reason in documentation/design.md.
TEST(LimitsDefault, EveryFieldHoldsTheAcceptedDefault) {
  GNIO_Limits limits;
  std::memset(&limits, 0xA5, sizeof limits);
  gnio_limits_default(&limits);
  EXPECT_EQ(limits.max_connections, 10000u);
  EXPECT_EQ(limits.max_connections_per_address, 256u);
  EXPECT_EQ(limits.max_connections_per_proxy, 10000u);
  EXPECT_EQ(limits.max_handshakes_per_loop, 256u);
  EXPECT_EQ(limits.hold_bytes, 16u * 1024u);
  EXPECT_EQ(limits.max_output_bytes, 64u * 1024u);
  EXPECT_EQ(limits.max_unsent_bytes, 128u * 1024u);
  EXPECT_EQ(limits.max_unread_bytes, 2u * 1024u * 1024u);
  EXPECT_EQ(limits.budget_bytes, 512ull * 1024u * 1024u);
  EXPECT_EQ(limits.budget_pressure_permille, 875u);
  EXPECT_EQ(limits.budget_pressure_permille,
      static_cast<uint64_t>(GNIO_BUDGET_PRESSURE_DEFAULT));
  EXPECT_EQ(limits.max_dial_lookups, 256u);
  EXPECT_EQ(limits.first_address_family_count, 1u);
}

// A field _default() forgets keeps whatever was in the struct before. Filling
// it with two different patterns first and comparing the results finds such a
// field even if the expected values above were edited to match it. memcmp is
// sound here because the struct has no padding (the static_assert above).
TEST(LimitsDefault, SetsEveryFieldWhateverTheStructHeldBefore) {
  GNIO_Limits a;
  GNIO_Limits b;
  std::memset(&a, 0x00, sizeof a);
  std::memset(&b, 0xFF, sizeof b);
  gnio_limits_default(&a);
  gnio_limits_default(&b);
  EXPECT_EQ(std::memcmp(&a, &b, sizeof a), 0);
}

TEST(LimitsDefault, NullIsIgnored) {
  gnio_limits_default(nullptr);
}

TEST(TimeoutsDefault, EveryFieldHoldsTheAcceptedDefault) {
  GNIO_Timeouts timeouts;
  std::memset(&timeouts, 0xA5, sizeof timeouts);
  gnio_timeouts_default(&timeouts);
  EXPECT_EQ(timeouts.handshake_ms, 10000u);
  EXPECT_EQ(timeouts.proxy_header_ms, 10000u);
  EXPECT_EQ(timeouts.dial_ms, 30000u);
  EXPECT_EQ(timeouts.resolution_delay_ms, 50u);
  EXPECT_EQ(timeouts.connection_attempt_delay_ms, 250u);
  EXPECT_EQ(timeouts.hop_ms, 10000u);
}

TEST(TimeoutsDefault, SetsEveryFieldWhateverTheStructHeldBefore) {
  GNIO_Timeouts a;
  GNIO_Timeouts b;
  std::memset(&a, 0x00, sizeof a);
  std::memset(&b, 0xFF, sizeof b);
  gnio_timeouts_default(&a);
  gnio_timeouts_default(&b);
  EXPECT_EQ(std::memcmp(&a, &b, sizeof a), 0);
}

TEST(TimeoutsDefault, NullIsIgnored) {
  gnio_timeouts_default(nullptr);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
