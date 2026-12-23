/**
 * @file
 *
 * The memory budget: counting, the limit, reallocation deltas, threads.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../../src/memory/budget_internal.h"

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

namespace {

struct Budget {
  GNIO_Budget * b = nullptr;
  explicit Budget(uint64_t limit, const GNIO_Allocator * base = nullptr) {
    EXPECT_EQ(gnio_budget_create(base, limit, &b), GNIO_OK);
  }
  ~Budget() {
    EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);
  }
  const GNIO_Allocator * a() const {
    return gnio_budget_allocator(b);
  }
};

// An underlying allocator that refuses on demand, to see that a failure
// below the budget gives back what the budget reserved.
struct Failing {
  bool fail = false;
  static void * m(void * ctx, size_t n) {
    return static_cast<Failing *>(ctx)->fail ? nullptr : std::malloc(n);
  }
  static void * c(void * ctx, size_t k, size_t n) {
    return static_cast<Failing *>(ctx)->fail ? nullptr : std::calloc(k, n);
  }
  static void * r(void * ctx, void * p, size_t n) {
    return static_cast<Failing *>(ctx)->fail ? nullptr : std::realloc(p, n);
  }
  static void f(void *, void * p) {
    std::free(p);
  }
  GNIO_Allocator alloc{this, m, c, r, f};
};

const size_t H = gnio_budget_overhead();

} // namespace

TEST(Budget, CreateRejectsANullOutput) {
  EXPECT_EQ(gnio_budget_create(nullptr, 100, nullptr), GNIO_ERR_INVALID);
}

TEST(Budget, AnAllocationIsCountedWithItsHeaderUntilItIsFreed) {
  Budget b(1 << 20);
  void * p = b.a()->malloc_fn(b.a()->ctx, 100);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 100 + H);
  void * q = b.a()->calloc_fn(b.a()->ctx, 10, 7);
  ASSERT_NE(q, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 100 + H + 70 + H);
  for (int i = 0; i < 70; i++) {
    EXPECT_EQ(static_cast<unsigned char *>(q)[i], 0) << i;
  }
  b.a()->free_fn(b.a()->ctx, q);
  EXPECT_EQ(gnio_budget_in_use(b.b), 100 + H);
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  EXPECT_EQ(gnio_budget_peak(b.b), 100 + H + 70 + H);
}

// A free that is not counted leaves bytes "held" that nothing holds, and the
// budget then refuses allocations it has room for.
TEST(Budget, FreeingEveryBlockReturnsTheCountToZero) {
  Budget b(4096);
  for (int round = 0; round < 100; round++) {
    void * p = b.a()->malloc_fn(b.a()->ctx, 1000);
    ASSERT_NE(p, nullptr) << "round " << round;
    b.a()->free_fn(b.a()->ctx, p);
  }
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  EXPECT_EQ(gnio_budget_refused(b.b), 0u);
}

TEST(Budget, FreeOfNullDoesNothing) {
  Budget b(4096);
  b.a()->free_fn(b.a()->ctx, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
}

TEST(Budget, ReallocationCountsTheDifferenceBothWays) {
  Budget b(1 << 20);
  auto * p = static_cast<unsigned char *>(b.a()->malloc_fn(b.a()->ctx, 10));
  ASSERT_NE(p, nullptr);
  std::memcpy(p, "0123456789", 10);
  p = static_cast<unsigned char *>(b.a()->realloc_fn(b.a()->ctx, p, 5000));
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 5000 + H);
  EXPECT_EQ(std::memcmp(p, "0123456789", 10), 0);
  p = static_cast<unsigned char *>(b.a()->realloc_fn(b.a()->ctx, p, 3));
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 3 + H);
  EXPECT_EQ(std::memcmp(p, "012", 3), 0);
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  EXPECT_EQ(gnio_budget_peak(b.b), 5000 + H);
}

TEST(Budget, ReallocationOfNullAllocates) {
  Budget b(1 << 20);
  void * p = b.a()->realloc_fn(b.a()->ctx, nullptr, 64);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 64 + H);
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
}

// The limit is the most the budget holds: an allocation that fits exactly is
// granted, and one byte more is refused without the count moving.
TEST(Budget, AnAllocationPastTheLimitFailsAndChangesNothing) {
  Budget b(1000 + H);
  void * p = b.a()->malloc_fn(b.a()->ctx, 1000);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 1000 + H);
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, 0), nullptr);
  EXPECT_EQ(b.a()->calloc_fn(b.a()->ctx, 1, 1), nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 1000 + H);
  EXPECT_EQ(gnio_budget_refused(b.b), 2u);
  b.a()->free_fn(b.a()->ctx, p);
  p = b.a()->malloc_fn(b.a()->ctx, 1001);
  EXPECT_EQ(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  EXPECT_EQ(gnio_budget_peak(b.b), 1000 + H);
}

TEST(Budget, AGrowthPastTheLimitFailsAndLeavesTheBlockAsItWas) {
  Budget b(2 * (100 + H));
  auto * p = static_cast<unsigned char *>(b.a()->malloc_fn(b.a()->ctx, 100));
  ASSERT_NE(p, nullptr);
  std::memset(p, 0x5A, 100);
  EXPECT_EQ(b.a()->realloc_fn(b.a()->ctx, p, 300 + H), nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 100 + H);
  EXPECT_EQ(p[99], 0x5A);
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
}

TEST(Budget, AZeroLimitRefusesEverything) {
  Budget b(0);
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, 0), nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
}

// A request too large to count is refused, and counted as a refusal like
// one past the limit; it never reaches the allocator underneath.
TEST(Budget, ARequestTooLargeToCountIsRefusedAndCounted) {
  Budget b(UINT64_MAX);
  EXPECT_EQ(b.a()->calloc_fn(b.a()->ctx, SIZE_MAX / 2, 3), nullptr);
  EXPECT_EQ(gnio_budget_refused(b.b), 1u);
  EXPECT_EQ(b.a()->calloc_fn(b.a()->ctx, 1, SIZE_MAX), nullptr);
  EXPECT_EQ(gnio_budget_refused(b.b), 2u);
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, SIZE_MAX), nullptr);
  EXPECT_EQ(gnio_budget_refused(b.b), 3u);
  void * p = b.a()->malloc_fn(b.a()->ctx, 8);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(b.a()->realloc_fn(b.a()->ctx, p, SIZE_MAX), nullptr);
  EXPECT_EQ(gnio_budget_refused(b.b), 4u);
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  EXPECT_EQ(gnio_budget_peak(b.b), 8 + H);
}

// The peak is memory the process held: a request the allocator underneath
// refused, though the budget had reserved room for it, never raises it.
TEST(Budget, ThePeakCountsOnlyBytesTheAllocatorHandedOut) {
  Failing f;
  Budget b(1 << 20, &f.alloc);
  void * p = b.a()->malloc_fn(b.a()->ctx, 100);
  ASSERT_NE(p, nullptr);
  f.fail = true;
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, 5000), nullptr);
  EXPECT_EQ(b.a()->calloc_fn(b.a()->ctx, 10, 500), nullptr);
  EXPECT_EQ(b.a()->realloc_fn(b.a()->ctx, p, 9000), nullptr);
  EXPECT_EQ(gnio_budget_peak(b.b), 100 + H);
  f.fail = false;
  b.a()->free_fn(b.a()->ctx, p);
}

// A lowered limit applies to the next allocation; what is held stays valid,
// and allocations are refused until frees bring the bytes under it.
TEST(Budget, ALoweredLimitAppliesToTheNextAllocation) {
  Budget b(1 << 20);
  void * p = b.a()->malloc_fn(b.a()->ctx, 1000);
  ASSERT_NE(p, nullptr);
  gnio_budget_set_limit(b.b, 500);
  EXPECT_EQ(gnio_budget_limit(b.b), 500u);
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, 1), nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 1000 + H);
  b.a()->free_fn(b.a()->ctx, p);
  void * q = b.a()->malloc_fn(b.a()->ctx, 100);
  EXPECT_NE(q, nullptr);
  gnio_budget_set_limit(b.b, UINT64_MAX);
  EXPECT_EQ(gnio_budget_limit(b.b), SIZE_MAX);
  void * r = b.a()->malloc_fn(b.a()->ctx, 4000);
  EXPECT_NE(r, nullptr);
  b.a()->free_fn(b.a()->ctx, q);
  b.a()->free_fn(b.a()->ctx, r);
  gnio_budget_set_limit(nullptr, 5);
}

// Destroying a budget with a live block would leave its holder freeing
// through a destroyed budget: it is refused, and the budget still works.
TEST(Budget, DestroyIsRefusedWhileABlockIsLive) {
  GNIO_Budget * b = nullptr;
  ASSERT_EQ(gnio_budget_create(nullptr, 1 << 20, &b), GNIO_OK);
  const GNIO_Allocator * a = gnio_budget_allocator(b);
  void * p = a->malloc_fn(a->ctx, 10);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_destroy(b), GNIO_ERR_REFUSED);
  EXPECT_EQ(gnio_budget_in_use(b), 10 + H);
  a->free_fn(a->ctx, p);
  EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);
}

TEST(Budget, ALimitAboveSizeMaxIsSizeMax) {
  Budget b(UINT64_MAX);
  EXPECT_EQ(gnio_budget_limit(b.b), SIZE_MAX);
}

// When the allocator underneath fails, the budget gives back what it
// reserved: otherwise each failure would shrink the budget for good.
TEST(Budget, AFailureUnderneathGivesBackTheReservation) {
  Failing f;
  Budget b(1 << 20, &f.alloc);
  void * p = b.a()->malloc_fn(b.a()->ctx, 100);
  ASSERT_NE(p, nullptr);
  f.fail = true;
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, 100), nullptr);
  EXPECT_EQ(b.a()->calloc_fn(b.a()->ctx, 1, 100), nullptr);
  EXPECT_EQ(b.a()->realloc_fn(b.a()->ctx, p, 1000), nullptr);
  EXPECT_EQ(b.a()->realloc_fn(b.a()->ctx, p, 10), nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 100 + H);
  f.fail = false;
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  // Failures underneath are not the limit's refusals.
  EXPECT_EQ(gnio_budget_refused(b.b), 0u);
}

TEST(Budget, BlocksAreAlignedForAnyType) {
  Budget b(1 << 20);
  for (size_t n : {1u, 3u, 17u, 100u}) {
    void * p = b.a()->malloc_fn(b.a()->ctx, n);
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(p) % alignof(std::max_align_t), 0u);
    b.a()->free_fn(b.a()->ctx, p);
  }
}

TEST(Budget, NullBudgetQueriesGiveZero) {
  EXPECT_EQ(gnio_budget_allocator(nullptr), nullptr);
  EXPECT_EQ(gnio_budget_in_use(nullptr), 0u);
  EXPECT_EQ(gnio_budget_peak(nullptr), 0u);
  EXPECT_EQ(gnio_budget_limit(nullptr), 0u);
  EXPECT_EQ(gnio_budget_refused(nullptr), 0u);
  EXPECT_EQ(gnio_budget_destroy(nullptr), GNIO_OK);
}

// Many threads allocating at once against a limit they press on: the peak
// never passes the limit, and every byte comes back. A reservation split into
// a check and a separate add would let two threads both pass a check only one
// fits under; this test sees that only when threads meet in the gap, which the
// plant for it (budget-reservation-split) makes sure of.
TEST(Budget, ConcurrentAllocationsNeverPassTheLimit) {
  const size_t block = 1000;
  const size_t limit = 20 * (block + H);
  Budget b(limit);
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; t++) {
    threads.emplace_back([&b, t] {
      std::vector<void *> held;
      for (int i = 0; i < 2000; i++) {
        if (((i * 7 + t) % 3) != 0 || held.empty()) {
          void * p = b.a()->malloc_fn(b.a()->ctx, block);
          if (p) {
            held.push_back(p);
          }
        } else {
          b.a()->free_fn(b.a()->ctx, held.back());
          held.pop_back();
        }
      }
      for (void * p : held) {
        b.a()->free_fn(b.a()->ctx, p);
      }
    });
  }
  for (auto & th : threads) {
    th.join();
  }
  EXPECT_LE(gnio_budget_peak(b.b), limit);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
  EXPECT_GT(gnio_budget_refused(b.b), 0u) << "the limit was never pressed";
}

/* ---- Pressure ----------------------------------------------------------------- */

TEST(Budget, PressureDefaultsToSevenEighths) {
  Budget b(1000);
  EXPECT_EQ(gnio_budget_pressure(b.b), 875u);
  EXPECT_EQ(gnio_budget_pressure(b.b),
      static_cast<uint64_t>(GNIO_BUDGET_PRESSURE_DEFAULT));
  EXPECT_EQ(gnio_budget_pressure(nullptr), 0u);
  EXPECT_FALSE(gnio_budget_pressed(nullptr));
}

// What a socket holds after its connection counts against the limit and presses
// nobody, and is at most half of what the share leaves.
TEST(Budget, WhatLingersDoesNotPressIt) {
  GNIO_Budget * b = nullptr;
  ASSERT_EQ(gnio_budget_create(nullptr, 100000, &b), GNIO_OK);
  ASSERT_EQ(gnio_budget_set_pressure(b, 800), GNIO_OK);
  const GNIO_Allocator * a = gnio_budget_allocator(b);
  void * p = a->malloc_fn(a->ctx, 75000);
  void * q = a->malloc_fn(a->ctx, 8000);
  ASSERT_NE(p, nullptr);
  ASSERT_NE(q, nullptr);
  EXPECT_TRUE(gnio_budget_pressed(b));
  EXPECT_GE(gnio_budget_excess(b), 3000u);
  EXPECT_TRUE(gnio_budget_linger_begin(b, 8000));
  EXPECT_FALSE(gnio_budget_pressed(b)) << "by what lingers";
  EXPECT_FALSE(gnio_budget_linger_begin(b, 2001));
  EXPECT_TRUE(gnio_budget_linger_begin(b, 2000));
  gnio_budget_linger_end(b, 2000);
  a->free_fn(a->ctx, q);
  gnio_budget_linger_end(b, 8000);
  EXPECT_EQ(gnio_budget_excess(b), 0u);
  a->free_fn(a->ctx, p);
  EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);

  ASSERT_EQ(gnio_budget_create(nullptr, uint64_t{1} << 30, &b), GNIO_OK);
  EXPECT_FALSE(gnio_budget_linger_begin(b, GNIO_BUDGET_LINGER_MOST + 1));
  EXPECT_TRUE(gnio_budget_linger_begin(nullptr, 1));
  EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);
}

// Pressed once the bytes held reach the share of the limit, not a byte
// before, and no longer once they fall below it.
TEST(Budget, IsPressedFromTheShareOfTheLimitAndNotBefore) {
  Budget b(1000);
  ASSERT_EQ(gnio_budget_set_pressure(b.b, 500), GNIO_OK);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  void * p = b.a()->malloc_fn(b.a()->ctx, 499 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 499u);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  p = b.a()->realloc_fn(b.a()->ctx, p, 500 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_TRUE(gnio_budget_pressed(b.b));
  p = b.a()->realloc_fn(b.a()->ctx, p, 499 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  b.a()->free_fn(b.a()->ctx, p);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
}

// The share of 999 bytes at 875 thousandths is 874.125 bytes: 874 held has
// not reached it, and a share truncated to 874 would say it had.
TEST(Budget, PressureIsReachedAtTheShareRoundedUp) {
  Budget b(999);
  void * p = b.a()->malloc_fn(b.a()->ctx, 874 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  p = b.a()->realloc_fn(b.a()->ctx, p, 875 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_TRUE(gnio_budget_pressed(b.b));
  b.a()->free_fn(b.a()->ctx, p);
}

// At 1000 thousandths the budget is pressed only when it is full.
TEST(Budget, AtAThousandItIsPressedOnlyWhenFull) {
  Budget b(1000);
  ASSERT_EQ(gnio_budget_set_pressure(b.b, 1000), GNIO_OK);
  void * p = b.a()->malloc_fn(b.a()->ctx, 999 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  p = b.a()->realloc_fn(b.a()->ctx, p, 1000 - H);
  ASSERT_NE(p, nullptr);
  EXPECT_TRUE(gnio_budget_pressed(b.b));
  b.a()->free_fn(b.a()->ctx, p);
}

// The share of a large limit is computed without the product limit *
// permille, which wraps: each pair below wraps to exactly 0 (a budget
// pressed by any block), where the true share is above 10^16 bytes.
TEST(Budget, PressureIsComputedWithoutOverflow) {
  static_assert(sizeof(size_t) == 8 || sizeof(size_t) == 4, "size_t");
  if (sizeof(size_t) < 8) {
    GTEST_SKIP() << "the limits below pass a 32-bit size_t";
  }
  const struct {
    uint64_t limit;
    uint64_t permille;
  } cases[] = {{uint64_t{1} << 61, 8}, {uint64_t{1} << 62, 4},
      {uint64_t{1} << 63, 2}, {uint64_t{1} << 63, 500}};
  for (const auto & k : cases) {
    Budget b(k.limit);
    ASSERT_EQ(gnio_budget_set_pressure(b.b, k.permille), GNIO_OK);
    void * p = b.a()->malloc_fn(b.a()->ctx, 4096);
    ASSERT_NE(p, nullptr);
    EXPECT_FALSE(gnio_budget_pressed(b.b)) << k.limit << " " << k.permille;
    b.a()->free_fn(b.a()->ctx, p);
  }
}

TEST(Budget, AZeroLimitIsAlwaysPressed) {
  Budget b(0);
  EXPECT_TRUE(gnio_budget_pressed(b.b));
}

// A lowered limit presses the budget at once, with nothing allocated anew.
TEST(Budget, ALoweredLimitPressesAtOnce) {
  Budget b(10000);
  void * p = b.a()->malloc_fn(b.a()->ctx, 1000);
  ASSERT_NE(p, nullptr);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  gnio_budget_set_limit(b.b, 1000 + H);
  EXPECT_TRUE(gnio_budget_pressed(b.b));
  gnio_budget_set_limit(b.b, 10000);
  EXPECT_FALSE(gnio_budget_pressed(b.b));
  b.a()->free_fn(b.a()->ctx, p);
}

TEST(Budget, PressureOutsideOneToAThousandIsRefused) {
  Budget b(1000);
  ASSERT_EQ(gnio_budget_set_pressure(b.b, 600), GNIO_OK);
  EXPECT_EQ(gnio_budget_set_pressure(b.b, 0), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_budget_set_pressure(b.b, 1001), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_budget_set_pressure(b.b, UINT64_MAX), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_budget_pressure(b.b), 600u);
  EXPECT_EQ(gnio_budget_set_pressure(nullptr, 500), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_budget_set_pressure(b.b, 1), GNIO_OK);
  EXPECT_EQ(gnio_budget_pressure(b.b), 1u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
