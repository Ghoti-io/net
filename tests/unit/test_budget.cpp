/**
 * @file
 *
 * The memory budget: counting, the limit, reallocation deltas, threads.
 *
 * Copyright 2026 by Corey Pennycuff
 */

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
    gnio_budget_destroy(b);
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

TEST(Budget, CallocWhoseProductOverflowsIsRefused) {
  Budget b(UINT64_MAX);
  EXPECT_EQ(b.a()->calloc_fn(b.a()->ctx, SIZE_MAX / 2, 3), nullptr);
  EXPECT_EQ(b.a()->malloc_fn(b.a()->ctx, SIZE_MAX), nullptr);
  EXPECT_EQ(gnio_budget_in_use(b.b), 0u);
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
  gnio_budget_destroy(nullptr);
}

// Many threads allocating at once against a limit they press on: the peak
// never passes the limit (a check-then-add would let two threads both pass a
// check only one fits under), and every byte comes back. This runs without a
// race detector here; the thread sanitizer pass covers it with one.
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

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
