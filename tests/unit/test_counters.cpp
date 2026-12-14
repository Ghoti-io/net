/**
 * @file
 *
 * The counts: atomic, aligned for the atomics, and exact under several
 * threads. That nothing changes one another way is the source gate
 * `make check-counters`.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/server/server_internal.h"

#include <cstddef>
#include <thread>
#include <vector>

TEST(Counters, FourThreadsLoseNoIncrement) {
  GNIO_Counter c{};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; t++) {
    threads.emplace_back([&c] {
      for (int i = 0; i < 200000; i++) {
        gnio_counter_add(&c, 3);
        gnio_counter_sub(&c, 2);
      }
    });
  }
  for (auto & t : threads) {
    t.join();
  }
  EXPECT_EQ(gnio_counter_read(&c), 800000u);
}

TEST(Counters, EveryCounterIsEightByteAligned) {
  static_assert(alignof(GNIO_Counter) == 8, "the atomics need 8");
  static_assert(sizeof(GNIO_Counter) == 8, "a count is its value");
  struct AfterAChar {
    char c;
    GNIO_Counter count;
  };
  static_assert(offsetof(AfterAChar, count) == 8, "8 on every host");
  EXPECT_EQ(alignof(GNIO_ConnCounters) % 8, 0u);
  EXPECT_EQ(alignof(GNIO_ServerCounters) % 8, 0u);
  EXPECT_EQ(offsetof(GNIO_ServerCounters, conns) % 8, 0u);
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
