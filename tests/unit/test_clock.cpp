/**
 * @file
 *
 * The clock interface and the virtual clock.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstdint>

namespace {

struct Clock {
  GNIO_VirtualClock * vc = nullptr;
  Clock(uint64_t ms, int64_t unix_s) {
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, ms, unix_s, &vc), GNIO_OK);
  }
  ~Clock() {
    gnio_virtual_clock_destroy(vc);
  }
  uint64_t ms() const {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  }
  int64_t unix_s() const {
    return gnio_clock_unix_s(gnio_virtual_clock_clock(vc));
  }
};

} // namespace

TEST(VirtualClock, StartsWhereItWasToldAndMovesOnlyWhenTold) {
  Clock c(5000, 1700000000);
  EXPECT_EQ(c.ms(), 5000u);
  EXPECT_EQ(c.unix_s(), 1700000000);
  EXPECT_EQ(c.ms(), 5000u);
}

TEST(VirtualClock, AdvancingMovesBothClocks) {
  Clock c(0, 1700000000);
  ASSERT_EQ(gnio_virtual_clock_advance(c.vc, 2500), GNIO_OK);
  EXPECT_EQ(c.ms(), 2500u);
  EXPECT_EQ(c.unix_s(), 1700000002);
}

// The Unix second follows the accumulated milliseconds, so a thousand
// one-millisecond steps move it as one 1000 ms step does.
TEST(VirtualClock, SmallAdvancesAccumulateIntoWholeSeconds) {
  Clock c(0, 100);
  for (int i = 0; i < 999; i++) {
    ASSERT_EQ(gnio_virtual_clock_advance(c.vc, 1), GNIO_OK);
  }
  EXPECT_EQ(c.unix_s(), 100);
  ASSERT_EQ(gnio_virtual_clock_advance(c.vc, 1), GNIO_OK);
  EXPECT_EQ(c.unix_s(), 101);
  EXPECT_EQ(c.ms(), 1000u);
}

// Setting the wall time is what a system clock being set looks like: the
// Unix second jumps, either way, and the monotonic clock does not move.
TEST(VirtualClock, SettingTheWallTimeLeavesTheMonotonicClockAlone) {
  Clock c(7000, 1700000000);
  ASSERT_EQ(gnio_virtual_clock_set_unix(c.vc, 1600000000), GNIO_OK);
  EXPECT_EQ(c.unix_s(), 1600000000);
  EXPECT_EQ(c.ms(), 7000u);
  ASSERT_EQ(gnio_virtual_clock_set_unix(c.vc, 1800000000), GNIO_OK);
  EXPECT_EQ(c.ms(), 7000u);
}

TEST(VirtualClock, AdvanceToMovesForwardOnly) {
  Clock c(1000, 0);
  ASSERT_EQ(gnio_virtual_clock_advance_to(c.vc, 4000), GNIO_OK);
  EXPECT_EQ(c.ms(), 4000u);
  EXPECT_EQ(c.unix_s(), 3);
  EXPECT_EQ(gnio_virtual_clock_advance_to(c.vc, 3999), GNIO_ERR_INVALID);
  EXPECT_EQ(c.ms(), 4000u);
  EXPECT_EQ(gnio_virtual_clock_advance_to(c.vc, 4000), GNIO_OK);
}

TEST(VirtualClock, NeverIsNeverReached) {
  Clock c(GNIO_NEVER - 10, 0);
  EXPECT_EQ(gnio_virtual_clock_advance(c.vc, 10), GNIO_ERR_INVALID);
  EXPECT_EQ(c.ms(), GNIO_NEVER - 10);
  EXPECT_EQ(gnio_virtual_clock_advance(c.vc, 9), GNIO_OK);
  EXPECT_EQ(gnio_virtual_clock_advance_to(c.vc, GNIO_NEVER), GNIO_ERR_INVALID);
  GNIO_VirtualClock * vc = nullptr;
  EXPECT_EQ(gnio_virtual_clock_create(nullptr, GNIO_NEVER, 0, &vc),
      GNIO_ERR_INVALID);
  EXPECT_EQ(vc, nullptr);
}

TEST(VirtualClock, TheUnixSecondSaturatesInsteadOfOverflowing) {
  Clock c(0, INT64_MAX - 1);
  ASSERT_EQ(gnio_virtual_clock_advance(c.vc, 5000), GNIO_OK);
  EXPECT_EQ(c.unix_s(), INT64_MAX);
  Clock d(0, -10);
  ASSERT_EQ(gnio_virtual_clock_advance(d.vc, 20000), GNIO_OK);
  EXPECT_EQ(d.unix_s(), 10);
}

TEST(VirtualClock, NullArgumentsAreRefused) {
  EXPECT_EQ(gnio_virtual_clock_create(nullptr, 0, 0, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_virtual_clock_advance(nullptr, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_virtual_clock_advance_to(nullptr, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_virtual_clock_set_unix(nullptr, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_virtual_clock_clock(nullptr), nullptr);
  gnio_virtual_clock_destroy(nullptr);
}

TEST(VirtualClock, ItsAllocationGoesThroughTheAllocatorGiven) {
  GNIO_Budget * b = nullptr;
  ASSERT_EQ(gnio_budget_create(nullptr, 1 << 20, &b), GNIO_OK);
  GNIO_VirtualClock * vc = nullptr;
  ASSERT_EQ(gnio_virtual_clock_create(gnio_budget_allocator(b), 0, 0, &vc),
      GNIO_OK);
  EXPECT_GT(gnio_budget_in_use(b), 0u);
  gnio_virtual_clock_destroy(vc);
  EXPECT_EQ(gnio_budget_in_use(b), 0u);
  EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
