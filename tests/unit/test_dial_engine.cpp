/**
 * @file
 *
 * The dialer's Happy Eyeballs (RFC 8305) under a virtual clock: every order
 * the two answers and the first attempt can complete in, the stagger, the
 * one deadline, the winner and the losers, cancel, and every refusal.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "dial_fixture.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#define E_REFUSED WSAECONNREFUSED
#define E_UNREACH WSAENETUNREACH
#else
#define E_REFUSED ECONNREFUSED
#define E_UNREACH ENETUNREACH
#endif

using dialfx::FakeSocket;
using dialfx::Outcome;
using dialfx::World;
using dialfx::at;

namespace {

const char * const A6 = "2001:db8::1";
const char * const A4 = "192.0.2.1";
const char * const B6 = "2001:db8::2";
const char * const B4 = "192.0.2.2";

// AS_WINNING: the first succeeds as late as the second would, and the second's
// connection, made at the same instant, is the loser.
enum class First { AT_ONCE, LATE, HANG, SUCCEEDS, BOTH_CONNECT };

struct Order {
  const char * name;
  uint64_t aaaa_ms;
  uint64_t a_ms;
  First first;
  // The attempts, the time of the outcome and the address it connected to.
  const char * attempts;
  uint64_t done_ms;
  const char * winner;
};

#define AT6 "2001:db8::1@"
#define AT4 "192.0.2.1@"

// Each row: RFC 8305's clause in its name. Section 3 gives when the first
// attempt starts and to which family; section 5 when the next one does.
const Order ORDERS[] = {
  // AAAA first: section 3, start at once; A joins at 10.
  {"aaaa-first, s5: fails at once", 0, 10, First::AT_ONCE,
      AT6 "0 " AT4 "10", 15, A4},
  {"aaaa-first, s5: fails late", 0, 10, First::LATE, AT6 "0 " AT4 "100", 105,
      A4},
  {"aaaa-first, s5: hangs", 0, 10, First::HANG, AT6 "0 " AT4 "250", 255, A4},
  {"aaaa-first, s5: succeeds", 0, 10, First::SUCCEEDS, AT6 "0", 30, A6},
  {"aaaa-first, s5: both connect", 0, 10, First::BOTH_CONNECT,
      AT6 "0 " AT4 "250", 255, A6},
  // AAAA first and A after the delay: section 3, the first attempt does not
  // wait for A, which joins when it comes.
  {"a-after-delay, s5: fails at once", 0, 100, First::AT_ONCE,
      AT6 "0 " AT4 "100", 105, A4},
  {"a-after-delay, s5: fails late", 0, 100, First::LATE, AT6 "0 " AT4 "100",
      105, A4},
  {"a-after-delay, s5: hangs", 0, 100, First::HANG, AT6 "0 " AT4 "250", 255,
      A4},
  {"a-after-delay, s5: succeeds", 0, 100, First::SUCCEEDS, AT6 "0", 30, A6},
  {"a-after-delay, s5: both connect", 0, 100, First::BOTH_CONNECT,
      AT6 "0 " AT4 "250", 255, A6},
  // AAAA inside the Resolution Delay: section 3, start when it comes, IPv6
  // first (section 4).
  {"aaaa-inside-delay, s5: fails at once", 20, 0, First::AT_ONCE,
      AT6 "20 " AT4 "30", 35, A4},
  {"aaaa-inside-delay, s5: fails late", 20, 0, First::LATE,
      AT6 "20 " AT4 "120", 125, A4},
  {"aaaa-inside-delay, s5: hangs", 20, 0, First::HANG, AT6 "20 " AT4 "270",
      275, A4},
  {"aaaa-inside-delay, s5: succeeds", 20, 0, First::SUCCEEDS, AT6 "20", 50,
      A6},
  {"aaaa-inside-delay, s5: both connect", 20, 0, First::BOTH_CONNECT,
      AT6 "20 " AT4 "270", 275, A6},
  // AAAA after the delay: section 3, IPv4 starts at 50, and the late AAAA
  // is added to the list (section 6).
  {"aaaa-after-delay, s5: fails at once", 100, 0, First::AT_ONCE,
      AT4 "50 " AT6 "100", 105, A6},
  {"aaaa-after-delay, s5: fails late", 100, 0, First::LATE,
      AT4 "50 " AT6 "150", 155, A6},
  {"aaaa-after-delay, s5: hangs", 100, 0, First::HANG, AT4 "50 " AT6 "300",
      305, A6},
  {"aaaa-after-delay, s5: succeeds", 100, 0, First::SUCCEEDS, AT4 "50", 80,
      A4},
  {"aaaa-after-delay, s5: both connect", 100, 0, First::BOTH_CONNECT,
      AT4 "50 " AT6 "300", 305, A4},
};

} // namespace

TEST(DialEngine, EveryCompletionOrder) {
  for (const Order & row : ORDERS) {
    SCOPED_TRACE(row.name);
    World w;
    bool v6_first = row.aaaa_ms <= 50;
    const char * first = v6_first ? A6 : A4;
    const char * second = v6_first ? A4 : A6;
    if (row.aaaa_ms <= row.a_ms) {
      w.v6(row.aaaa_ms, {A6});
      w.v4(row.a_ms, {A4}, true);
    } else {
      w.v4(row.a_ms, {A4});
      w.v6(row.aaaa_ms, {A6}, true);
    }
    FakeSocket * won = nullptr;
    FakeSocket * lost = nullptr;
    switch (row.first) {
    case First::AT_ONCE:
      (void)w.plan(first, 0, E_REFUSED);
      break;
    case First::LATE:
      (void)w.plan(first, 100, E_REFUSED);
      break;
    case First::HANG:
      w.hang(first);
      break;
    case First::SUCCEEDS:
      won = w.plan(first, 30);
      break;
    case First::BOTH_CONNECT:
      won = w.plan(first, 255);
      lost = w.plan(second, 5);
      break;
    }
    if (!won) {
      won = w.plan(second, 5);
    }
    ASSERT_EQ(w.create(), GNIO_OK);
    Outcome * out = w.dial("host.example");
    w.run(5000);
    EXPECT_EQ(w.attempts(), row.attempts);
    ASSERT_EQ(out->calls, 1);
    EXPECT_EQ(out->result, GNIO_OK);
    EXPECT_EQ(out->report.duration_ms, row.done_ms);
    EXPECT_EQ(out->peer, row.winner);
    EXPECT_EQ(won->closes, 0) << "the winner's socket is the connection's";
    if (lost) {
      EXPECT_EQ(lost->closes, 1) << "the loser's socket is closed";
      EXPECT_FALSE(lost->abortive);
    }
    // Every attempt that did not complete by itself was told to stop, and
    // has: nothing of the dial is left.
    for (size_t i = 0; i < gnio_script_connector_attempts(w.sc); i++) {
      GNIO_ScriptAttempt a = gnio_script_connector_attempt(w.sc, i);
      EXPECT_NE(a.completed_ms, GNIO_NEVER) << i;
    }
    EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
  }
}

TEST(DialEngine, AaaaFirstStartsWithIpv6) {
  // Both in hand at once: IPv6 leads, whichever answer came first.
  World w;
  w.v4(0, {A4});
  w.v6(0, {A6}, true);
  (void)w.plan(A6, 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT6 "0");
  EXPECT_EQ(out->peer, A6);
}

TEST(DialEngine, AaaaAloneStartsWithoutWaitingForA) {
  World w;
  w.v6(0, {A6});
  w.hang(A6);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(0);
  EXPECT_EQ(w.attempts(), AT6 "0");
}

TEST(DialEngine, AFirstWaitsTheResolutionDelay) {
  World w;
  w.v4(0, {A4});
  w.hang(A4);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(49);
  EXPECT_EQ(w.attempts(), "");
  w.run(50);
  EXPECT_EQ(w.attempts(), AT4 "50");
}

TEST(DialEngine, AnEmptyAaaaAnswerEndsTheWait) {
  World w;
  w.v4(0, {A4});
  w.v6(5, {});
  w.hang(A4);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT4 "5");
}

TEST(DialEngine, LateAnswerIsSortedIntoTheUntriedList) {
  World w;
  w.v6(0, {A6});
  w.v4(10, {A4, B4});
  w.v6(300, {B6}, true);
  w.hang(A6);
  w.hang(A4);
  w.hang(B6);
  w.hang(B4);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(1000);
  // The families keep alternating: the late IPv6 address goes ahead of the
  // IPv4 one still waiting.
  EXPECT_EQ(w.attempts(), AT6 "0 " AT4 "250 2001:db8::2@500 192.0.2.2@750");
}

TEST(DialEngine, FirstAddressFamilyCountTriesThatManyFirst) {
  World w;
  w.config.limits.first_address_family_count = 2;
  w.v6(0, {A6, B6, "2001:db8::3"});
  w.v4(0, {A4, B4}, true);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(1200);
  EXPECT_EQ(w.attempts(),
      AT6 "0 2001:db8::2@250 " AT4 "500 2001:db8::3@750 192.0.2.2@1000");
}

TEST(DialEngine, AttemptsAreStaggeredByTheConnectionAttemptDelay) {
  World w;
  w.v6(0, {A6, B6});
  w.v4(0, {A4}, true);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(249);
  EXPECT_EQ(w.attempts(), AT6 "0");
  w.run(2000);
  EXPECT_EQ(w.attempts(), AT6 "0 " AT4 "250 2001:db8::2@500");
}

TEST(DialEngine, FailureStartsTheNextAttemptAtOnce) {
  World w;
  w.v6(0, {A6, B6}, true);
  (void)w.plan(A6, 40, E_REFUSED);
  w.hang(B6);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT6 "0 2001:db8::2@40");
}

TEST(DialEngine, NoAttemptStartsWithinTenMilliseconds) {
  World w;
  w.v6(0, {A6, B6, "2001:db8::3"}, true);
  (void)w.plan(A6, 0, E_UNREACH);
  (void)w.plan(B6, 0, E_UNREACH);
  (void)w.plan("2001:db8::3", 0, E_UNREACH);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT6 "0 2001:db8::2@10 2001:db8::3@20");
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->result, GNIO_ERR_IO);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_UNREACHABLE);
  EXPECT_EQ(out->report.os_error, E_UNREACH);
  EXPECT_EQ(out->report.attempts, 3u);
  EXPECT_EQ(out->report.duration_ms, 20u);
}

TEST(DialEngine, AnOlderAttemptsFailureDoesNotHurryTheNext) {
  World w;
  w.v6(0, {A6, B6, "2001:db8::3"}, true);
  (void)w.plan(A6, 300, E_REFUSED); // fails while the second is in progress
  w.hang(B6);
  w.hang("2001:db8::3");
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT6 "0 2001:db8::2@250 2001:db8::3@500");
}

TEST(DialEngine, DeadlineIsOneForTheWholeDial) {
  World w;
  w.config.timeouts.dial_ms = 600;
  w.v6(0, {A6, B6, "2001:db8::3"});
  w.v4(0, {A4, B4}, true);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(599);
  EXPECT_EQ(out->calls, 0);
  w.run(2000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->result, GNIO_ERR_IO);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_DEADLINE);
  EXPECT_EQ(out->report.duration_ms, 600u);
  // Every attempt was canceled at it.
  for (size_t i = 0; i < gnio_script_connector_attempts(w.sc); i++) {
    EXPECT_EQ(gnio_script_connector_attempt(w.sc, i).canceled_ms,
        World::START + 600) << i;
  }
}

// A dial given its own time has that, shorter or longer than the dialer's,
// and the next one given none has the dialer's.
TEST(DialEngine, ADialsOwnTimeReplacesTheDialers) {
  World w;
  w.config.timeouts.dial_ms = 700;
  ASSERT_EQ(w.create(), GNIO_OK);
  uint64_t until = 0;
  for (uint64_t own : {uint64_t{100}, uint64_t{900}, uint64_t{0}}) {
    SCOPED_TRACE(own);
    GNIO_DialOptions o = w.options();
    Outcome * out = &w.outcomes.back();
    o.dial_ms = own;
    ASSERT_EQ(gnio_dial_name(w.dialer, nullptr, "host.example", 12, 80, &o,
                  &out->dial),
        GNIO_OK);
    until += 10000; // the script's time, from its start
    w.run(until);
    ASSERT_EQ(out->calls, 1);
    EXPECT_EQ(out->report.failure, GNIO_DIAL_DEADLINE);
    EXPECT_EQ(out->report.duration_ms, own != 0 ? own : 700u);
  }
}

TEST(DialEngine, TheDeadlineCoversTheLookup) {
  World w;
  w.config.timeouts.dial_ms = 700;
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(10000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_DEADLINE);
  EXPECT_EQ(w.resolver().cancels, 1u);
  EXPECT_EQ(w.stats().lookups_in_flight, 0u);
}

TEST(DialEngine, WinnerCancelsAndClosesEveryOtherAttempt) {
  World w;
  w.v6(0, {A6, B6});
  w.v4(0, {A4}, true);
  w.hang(A6, 40);
  w.hang(A4, 40);
  FakeSocket * won = w.plan(B6, 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(505);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->peer, B6);
  EXPECT_EQ(won->closes, 0);
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(gnio_script_connector_attempt(w.sc, i).canceled_ms,
        World::START + 505) << i;
    EXPECT_EQ(gnio_script_connector_attempt(w.sc, i).completed_ms,
        GNIO_NEVER) << i;
  }
  // The dial is held until both have completed.
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 1u);
  w.run(545);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
}

TEST(DialEngine, ALoserThatConnectedIsClosedInOrder) {
  World w;
  w.v6(0, {A6});
  w.v4(0, {A4}, true);
  // Both decided at 260.
  FakeSocket * first = w.plan(A6, 260);
  FakeSocket * second = w.plan(A4, 10);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->peer, A6);
  EXPECT_EQ(first->closes, 0);
  EXPECT_EQ(second->closes, 1);
  EXPECT_FALSE(second->abortive);
}

TEST(DialEngine, AFailedDialsAddressesAreNeverTriedTwice) {
  World w;
  w.v6(0, {A6}, false);
  w.v4(0, {A4}, true);
  (void)w.plan(A6, 0, E_REFUSED);
  (void)w.plan(A4, 0, E_REFUSED);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT6 "0 " AT4 "10");
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_REFUSED);
  EXPECT_EQ(out->conn, nullptr);
  EXPECT_EQ(w.stats().failures[GNIO_DIAL_REFUSED], 1u);
}

TEST(DialEngine, AFailedDialWaitsForTheAnswerStillToCome) {
  World w;
  w.v6(0, {A6});
  w.v4(400, {A4}, true);
  (void)w.plan(A6, 0, E_REFUSED);
  (void)w.plan(A4, 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT6 "0 " AT4 "400");
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->result, GNIO_OK);
}

TEST(DialEngine, WinCancelsPendingLookups) {
  World w;
  w.v4(0, {A4});
  w.v6(1000, {A6}, true);
  (void)w.plan(A4, 30);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(200);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(w.resolver().cancels, 1u);
  EXPECT_EQ(w.stats().lookups_in_flight, 0u);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
}

TEST(DialEngine, TheSourcesDecideTheOrder) {
  World w;
  w.v4(0, {A4});
  w.v6(0, {A6}, true);
  // No route from any IPv6 source: rule 1 puts IPv4 first.
  GCU_Socket_Source none;
  std::memset(&none, 0, sizeof none);
  none.size = sizeof none;
  GCU_Socket_Source yes = none;
  yes.available = true;
  yes.address = at("192.0.2.200");
  GCU_Socket_Address d6 = at(A6);
  GCU_Socket_Address d4 = at(A4);
  ASSERT_EQ(gnio_script_connector_source(w.sc, &d6, &none), GNIO_OK);
  ASSERT_EQ(gnio_script_connector_source(w.sc, &d4, &yes), GNIO_OK);
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial("host.example");
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT4 "0 " AT6 "250");
}

// What the system says of each source reaches the sort: of two addresses
// that would be tried as listed, the rule each attribute feeds puts the second
// first. A home address has no case: rule 4 decides only beside a care-of
// address, which no system reports.
TEST(DialEngine, EachAttributeOfASourceReachesTheSort) {
  struct Row {
    const char * name;
    uint32_t first_flags;
    uint32_t second_flags;
    uint8_t first_prefix;
    uint8_t second_prefix;
  } rows[] = {
    {"deprecated", GCU_SOCKET_SOURCE_DEPRECATED, 0, 24, 24},
    {"encapsulated", GCU_SOCKET_SOURCE_ENCAPSULATED, 0, 24, 24},
    {"prefix length", 0, 0, 8, 24},
  };
  for (const Row & r : rows) {
    SCOPED_TRACE(r.name);
    World w;
    w.v4(0, {"198.51.100.1", "203.0.113.1"});
    w.v6(0, {}, true);
    GCU_Socket_Source first;
    std::memset(&first, 0, sizeof first);
    first.size = sizeof first;
    first.available = true;
    GCU_Socket_Source second = first;
    first.address = at("198.51.100.200");
    first.flags = r.first_flags;
    first.prefix_length = r.first_prefix;
    second.address = at("203.0.113.200");
    second.flags = r.second_flags;
    second.prefix_length = r.second_prefix;
    GCU_Socket_Address one = at("198.51.100.1");
    GCU_Socket_Address other = at("203.0.113.1");
    ASSERT_EQ(gnio_script_connector_source(w.sc, &one, &first), GNIO_OK);
    ASSERT_EQ(gnio_script_connector_source(w.sc, &other, &second), GNIO_OK);
    ASSERT_EQ(w.create(), GNIO_OK);
    (void)w.dial("host.example");
    w.run(1000);
    EXPECT_EQ(w.attempts(), "203.0.113.1@0 198.51.100.1@250");
  }
}

TEST(DialEngine, WhatTheResolverSaysWhenNoAddressCame) {
  struct Row {
    GNIO_ResolveStatus v6;
    GNIO_ResolveStatus v4;
    GNIO_Result result;
    GNIO_DialFailure failure;
  } rows[] = {
    {GNIO_RESOLVE_NOT_FOUND, GNIO_RESOLVE_NOT_FOUND, GNIO_ERR_IO,
        GNIO_DIAL_NOT_FOUND},
    {GNIO_RESOLVE_OK, GNIO_RESOLVE_OK, GNIO_ERR_IO, GNIO_DIAL_NOT_FOUND},
    {GNIO_RESOLVE_NOT_FOUND, GNIO_RESOLVE_TRY_AGAIN, GNIO_ERR_IO,
        GNIO_DIAL_TRY_AGAIN},
    {GNIO_RESOLVE_FAILED, GNIO_RESOLVE_NOT_FOUND, GNIO_ERR_IO,
        GNIO_DIAL_RESOLVER},
    {GNIO_RESOLVE_OOM, GNIO_RESOLVE_NOT_FOUND, GNIO_ERR_OOM,
        GNIO_DIAL_NONE},
  };
  for (const Row & r : rows) {
    SCOPED_TRACE(std::to_string(r.v6) + " " + std::to_string(r.v4));
    World w;
    w.answer(0, GCU_SOCKET_IPV6, {}, false, r.v6);
    w.answer(10, GCU_SOCKET_IPV4, {}, true, r.v4);
    ASSERT_EQ(w.create(), GNIO_OK);
    Outcome * out = w.dial("host.example");
    w.run(1000);
    ASSERT_EQ(out->calls, 1);
    EXPECT_EQ(out->result, r.result);
    EXPECT_EQ(out->report.failure, r.failure);
    EXPECT_EQ(out->report.attempts, 0u);
    EXPECT_EQ(out->report.duration_ms, 10u);
  }
}

TEST(DialEngine, AnswersFromInsideTheStartAreTakenUpLater) {
  World w;
  w.v6(GNIO_SCRIPT_IN_START, {A6});
  w.v4(GNIO_SCRIPT_IN_START, {A4}, true);
  (void)w.plan(A6, 0);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  EXPECT_EQ(out->calls, 0) << "nothing is told from inside the dial call";
  EXPECT_EQ(w.attempts(), "");
  w.run(0);
  EXPECT_EQ(out->calls, 1);
  EXPECT_EQ(out->peer, A6);
}

// No memory is not an unreachable address.
TEST(DialEngine, AnAttemptOutOfMemoryIsNotANetworkFailure) {
  World w;
  w.v6(0, {A6}, true);
  GNIO_ScriptAttemptPlan p;
  std::memset(&p, 0, sizeof p);
  p.address = at(A6);
  p.after_ms = 5;
  p.result = GNIO_ERR_OOM;
  ASSERT_EQ(gnio_script_connector_plan(w.sc, &p), GNIO_OK);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->result, GNIO_ERR_OOM);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_NONE);
}

// An address never tried for want of memory may have been the good one, so a
// refusal that comes after does not decide the dial.
TEST(DialEngine, ARefusalAfterAnAttemptOutOfMemoryIsStillNoMemory) {
  World w;
  w.v6(0, {A6});
  w.v4(0, {A4}, true);
  GNIO_ScriptAttemptPlan p;
  std::memset(&p, 0, sizeof p);
  p.address = at(A6);
  p.after_ms = 5;
  p.result = GNIO_ERR_OOM;
  ASSERT_EQ(gnio_script_connector_plan(w.sc, &p), GNIO_OK);
  (void)w.plan(A4, 500, E_REFUSED);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(5000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(gnio_script_connector_attempts(w.sc), 2u);
  EXPECT_EQ(out->result, GNIO_ERR_OOM);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_NONE);
}

// The same for a family the resolver had no memory to answer.
TEST(DialEngine, ARefusalBesideAResolverOutOfMemoryIsNoMemory) {
  World w;
  GNIO_ResolveAnswer a;
  std::memset(&a, 0, sizeof a);
  a.family = GCU_SOCKET_IPV6;
  a.status = GNIO_RESOLVE_OOM;
  ASSERT_EQ(gnio_script_resolver_answer(w.sr, 0, &a), GNIO_OK);
  w.v4(0, {A4}, true);
  (void)w.plan(A4, 5, E_REFUSED);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(5000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(gnio_script_connector_attempts(w.sc), 1u);
  EXPECT_EQ(out->result, GNIO_ERR_OOM);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_NONE);
}

// And for addresses there was no memory to keep: nine are one more than the
// dial's first room holds.
TEST(DialEngine, ARefusalAfterAddressesWereDroppedIsNoMemory) {
  struct Refusing {
    GNIO_Allocator a;
    bool on = false;
  } memory;
  memory.a = *gnio_allocator_default();
  memory.a.ctx = &memory;
  memory.a.malloc_fn = [](void * ctx, size_t n) -> void * {
    return static_cast<Refusing *>(ctx)->on ? nullptr : std::malloc(n ? n : 1);
  };
  memory.a.calloc_fn = [](void * ctx, size_t n, size_t size) -> void * {
    return static_cast<Refusing *>(ctx)->on ? nullptr
                                            : std::calloc(n ? n : 1, size);
  };
  memory.a.realloc_fn = [](void * ctx, void * p, size_t n) -> void * {
    return static_cast<Refusing *>(ctx)->on ? nullptr
                                            : std::realloc(p, n ? n : 1);
  };
  memory.a.free_fn = [](void *, void * p) { std::free(p); };
  World w;
  w.config.allocator = &memory.a;
  w.v6(0, {A6});
  std::vector<std::string> more;
  for (int i = 1; i <= 9; i++) {
    more.push_back("192.0.2." + std::to_string(i));
  }
  GNIO_ResolveAnswer a;
  std::memset(&a, 0, sizeof a);
  GCU_Socket_Address list[9];
  for (int i = 0; i < 9; i++) {
    list[i] = at(more[static_cast<size_t>(i)]);
  }
  a.family = GCU_SOCKET_IPV4;
  a.addresses = list;
  a.count = 9;
  a.final = true;
  ASSERT_EQ(gnio_script_resolver_answer(w.sr, 10, &a), GNIO_OK);
  (void)w.plan(A6, 50, E_REFUSED);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(5);
  // No memory while the nine are taken in, and then plenty.
  memory.on = true;
  w.run(15);
  memory.on = false;
  w.run(100000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->result, GNIO_ERR_OOM);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_NONE);
}

// A resolver that delivers after it was told to cancel is not heard.
TEST(DialEngine, AnAnswerAfterACancelIsIgnored) {
  struct Keeping {
    GNIO_Lookup * lookup = nullptr;
  } keeping;
  GNIO_Resolver resolver;
  std::memset(&resolver, 0, sizeof resolver);
  resolver.ctx = &keeping;
  resolver.start = [](void * ctx, GNIO_Lookup * lookup, GCU_Loop *,
                       const char *, size_t, uint16_t) {
    static_cast<Keeping *>(ctx)->lookup = lookup;
    return GNIO_OK;
  };
  resolver.cancel = [](void *, GNIO_Lookup *) {};
  World w;
  w.config.resolver = &resolver;
  // An attempt that takes its time to stop keeps the dial after the cancel.
  w.hang(A6, 500);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  ASSERT_NE(keeping.lookup, nullptr);
  GCU_Socket_Address six = at(A6);
  GCU_Socket_Address four = at(A4);
  GNIO_ResolveAnswer a;
  std::memset(&a, 0, sizeof a);
  a.family = GCU_SOCKET_IPV6;
  a.status = GNIO_RESOLVE_OK;
  a.addresses = &six;
  a.count = 1;
  gnio_lookup_deliver(keeping.lookup, &a);
  w.run(10);
  ASSERT_EQ(w.attempts(), AT6 "0");
  ASSERT_EQ(gnio_dial_cancel(out->dial), GNIO_OK);
  out->dial = nullptr;
  EXPECT_EQ(w.stats().lookups_in_flight, 0u);
  a.family = GCU_SOCKET_IPV4;
  a.addresses = &four;
  a.final = true;
  gnio_lookup_deliver(keeping.lookup, &a);
  EXPECT_EQ(w.stats().lookups_in_flight, 0u);
  w.run(2000);
  EXPECT_EQ(out->calls, 0);
  EXPECT_EQ(w.attempts(), AT6 "0");
}

// An answer is of one family; an address of the other in it is not taken.
TEST(DialEngine, AnAddressOfAnotherFamilyInAnAnswerIsIgnored) {
  World w;
  w.v6(0, {});
  w.v4(0, {A6}, true);
  (void)w.plan(A6, 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_NOT_FOUND);
  EXPECT_EQ(w.attempts(), "");
}

TEST(DialEngine, AResolverThatCannotStartRefusesTheDial) {
  World w;
  gnio_script_resolver_fail_start(w.sr, GNIO_ERR_OOM);
  ASSERT_EQ(w.create(), GNIO_OK);
  GNIO_DialOptions o = w.options();
  GNIO_Dial * d = nullptr;
  EXPECT_EQ(gnio_dial_name(w.dialer, nullptr, "host.example", 12, 80, &o, &d),
      GNIO_ERR_OOM);
  EXPECT_EQ(d, nullptr);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
  EXPECT_EQ(w.stats().lookups_in_flight, 0u);
  EXPECT_EQ(w.stats().dials, 0u);
}

TEST(DialAddress, RacesInTheCallersOrder) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.dial_addresses({A4, B4, A6});
  w.run(1000);
  EXPECT_EQ(w.attempts(), AT4 "0 192.0.2.2@250 " AT6 "500");
  EXPECT_EQ(w.resolver().starts, 0u);
}

// Canceled from the connection's own on_open, before on_dialed has been
// called: it never is.
TEST(Dial, CancelFromOnOpenTellsNothing) {
  struct Seen {
    GNIO_Dial * dial = nullptr;
    GNIO_Result canceled = GNIO_RESULT_COUNT;
    GNIO_EndReason ended = GNIO_END_OPEN;
  } seen;
  World w;
  FakeSocket * s = w.plan(A4, 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  GNIO_DialOptions o = w.options();
  dialfx::Outcome * out = &w.outcomes.back();
  o.ctx = &seen;
  o.handler.on_open = [](GNIO_Conn *, void * ctx) {
    Seen * seen = static_cast<Seen *>(ctx);
    seen->canceled = gnio_dial_cancel(seen->dial);
  };
  o.handler.on_end = [](GNIO_Conn *, void * ctx, GNIO_EndReason reason) {
    static_cast<Seen *>(ctx)->ended = reason;
  };
  GCU_Socket_Address a = at(A4);
  ASSERT_EQ(gnio_dial_address(w.dialer, nullptr, &a, 1, &o, &seen.dial),
      GNIO_OK);
  w.run(100);
  EXPECT_EQ(seen.canceled, GNIO_OK);
  EXPECT_EQ(out->calls, 0);
  EXPECT_EQ(seen.ended, GNIO_END_LOCAL);
  EXPECT_EQ(s->closes, 1);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
}

TEST(Dial, CancelStopsEverythingAndTellsNothing) {
  World w;
  w.v6(0, {A6, B6});
  w.hang(A6, 30);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(100);
  ASSERT_EQ(gnio_dial_cancel(out->dial), GNIO_OK);
  out->dial = nullptr;
  EXPECT_EQ(w.resolver().cancels, 1u);
  EXPECT_EQ(gnio_script_connector_attempt(w.sc, 0).canceled_ms,
      World::START + 100);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 1u);
  w.run(1000);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
  EXPECT_EQ(out->calls, 0);
  EXPECT_EQ(w.attempts(), AT6 "0");
  EXPECT_EQ(w.stats().canceled, 1u);
}

TEST(Dial, CancelAfterTheOutcomeIsInvalid) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.plan(A4, 5);
  Outcome * out = w.dial_addresses({A4});
  GNIO_Result canceled = GNIO_OK;
  out->inside = [&](GNIO_Dial * d, GNIO_Conn *) {
    canceled = gnio_dial_cancel(d);
  };
  w.run(100);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(canceled, GNIO_ERR_INVALID);
  EXPECT_EQ(w.stats().canceled, 0u);
}

// A dial made from an outcome waits for the next tick, so that a redial that
// fails at once cannot keep one tick going.
TEST(Dial, ADialMadeFromAnOutcomeWaitsForTheNextTick) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  for (int i = 0; i < 2; i++) {
    (void)w.plan(A4, 0, 111);
  }
  Outcome * first = w.dial_addresses({A4});
  Outcome * again = nullptr;
  first->inside = [&](GNIO_Dial *, GNIO_Conn *) {
    again = w.dial_addresses({A4});
  };
  ASSERT_EQ(gnio_dialer_tick(w.dialer), GNIO_OK);
  ASSERT_EQ(first->calls, 1);
  ASSERT_NE(again, nullptr);
  EXPECT_EQ(again->calls, 0);
  ASSERT_EQ(gnio_dialer_tick(w.dialer), GNIO_OK);
  EXPECT_EQ(again->calls, 1);
}

// The addresses a dial takes are bounded family by family, so that many of one
// never crowd out the other.
TEST(Dial, EachFamilyHasItsOwnBoundOnAddresses) {
  World w;
  w.config.timeouts.dial_ms = 120000;
  std::vector<std::string> four;
  std::vector<std::string> six;
  for (int i = 0; i < 130; i++) {
    four.push_back("192.0.2." + std::to_string(i));
    six.push_back("2001:db8::" + std::to_string(i + 1));
  }
  w.v4(0, four);
  w.v6(10, six, true);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("many.test");
  w.run(130000); // no attempt answers: each is started, a delay apart
  ASSERT_EQ(out->calls, 1);
  size_t tried[2] = {0, 0};
  for (size_t i = 0; i < gnio_script_connector_attempts(w.sc); i++) {
    tried[gnio_script_connector_attempt(w.sc, i).address.family
        == GCU_SOCKET_IPV6]++;
  }
  EXPECT_EQ(tried[0], 128u);
  EXPECT_EQ(tried[1], 128u);
}

// One family alone, past its bound.
TEST(Dial, AddressesPastTheBoundAreIgnored) {
  World w;
  w.config.timeouts.dial_ms = 120000;
  ASSERT_EQ(w.create(), GNIO_OK);
  std::vector<std::string> four;
  for (int i = 0; i < 130; i++) {
    four.push_back("192.0.2." + std::to_string(i));
  }
  Outcome * out = w.dial_addresses(four);
  w.run(130000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(gnio_script_connector_attempts(w.sc), 128u);
}

TEST(Dial, AnotherDialMayBeCanceledFromInsideTheOutcome) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.plan(A4, 5);
  Outcome * a = w.dial_addresses({A4});
  Outcome * b = w.dial_addresses({B4});
  a->inside = [&](GNIO_Dial *, GNIO_Conn *) {
    EXPECT_EQ(gnio_dial_cancel(b->dial), GNIO_OK);
    b->dial = nullptr;
  };
  w.run(1000);
  EXPECT_EQ(a->calls, 1);
  EXPECT_EQ(b->calls, 0);
}

TEST(Dial, TheConnectionMayBeDestroyedInItsOutcomeOrItsOnOpen) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  FakeSocket * s = w.plan(A4, 5);
  Outcome * a = w.dial_addresses({A4});
  a->inside = [&](GNIO_Dial *, GNIO_Conn * c) {
    gnio_conn_destroy(c);
    EXPECT_FALSE(gnio_conn_is_tls(c)) << "still there until this returns";
  };
  w.run(100);
  a->conn = nullptr;
  EXPECT_EQ(s->closes, 1);
  FakeSocket * t = w.plan(B4, 5);
  Outcome * b = w.dial_addresses({B4});
  w.run(200);
  ASSERT_EQ(b->calls, 1);
  EXPECT_EQ(t->closes, 0);
}

TEST(Dialer, DestroyIsRefusedWhileALoserIsClosing) {
  World w;
  w.v6(0, {A6});
  w.v4(0, {A4}, true);
  w.hang(A6, 1000);
  (void)w.plan(A4, 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(300);
  ASSERT_EQ(out->calls, 1);
  size_t left = 0;
  GNIO_Result destroyed = gnio_dialer_destroy(w.dialer, &left);
  if (destroyed == GNIO_OK) {
    w.dialer = nullptr;
  }
  ASSERT_EQ(destroyed, GNIO_ERR_REFUSED);
  EXPECT_EQ(left, 1u);
  w.run(2000);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
}

TEST(Dialer, DestroyIsRefusedWhileALookupIsPending) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  size_t left = 0;
  EXPECT_EQ(gnio_dialer_destroy(w.dialer, &left), GNIO_ERR_REFUSED);
  EXPECT_EQ(left, 1u);
  ASSERT_EQ(gnio_dial_cancel(out->dial), GNIO_OK);
  out->dial = nullptr;
}

TEST(Dialer, DestroyInsideTheOutcomeIsRefused) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.plan(A4, 5);
  Outcome * out = w.dial_addresses({A4});
  GNIO_Result destroyed = GNIO_OK;
  out->inside = [&](GNIO_Dial *, GNIO_Conn *) {
    destroyed = gnio_dialer_destroy(w.dialer, nullptr);
    if (destroyed == GNIO_OK) {
      w.dialer = nullptr;
    }
  };
  w.run(100);
  EXPECT_EQ(destroyed, GNIO_ERR_REFUSED);
}

TEST(Dialer, ADialOnAPressedBudgetIsRefused) {
  GNIO_Budget * budget = nullptr;
  ASSERT_EQ(gnio_budget_create(nullptr, 1 << 20, &budget), GNIO_OK);
  {
    World w;
    w.config.budget = budget;
    ASSERT_EQ(w.create(), GNIO_OK);
    ASSERT_GT(gnio_budget_in_use(budget), 0u);
    (void)w.plan(A4, 5);
    Outcome * out = w.dial_addresses({A4});
    w.run(100);
    ASSERT_EQ(out->calls, 1);
    ASSERT_EQ(gnio_budget_set_pressure(budget, 1), GNIO_OK);
    GNIO_DialOptions o = w.options();
    GCU_Socket_Address a = at(B4);
    EXPECT_EQ(gnio_dial_address(w.dialer, nullptr, &a, 1, &o, nullptr),
        GNIO_ERR_REFUSED);
    EXPECT_EQ(gnio_dial_name(w.dialer, nullptr, "host.example", 12, 80, &o,
                  nullptr),
        GNIO_ERR_REFUSED);
    EXPECT_EQ(w.stats().refused_pressure, 2u);
    EXPECT_EQ(w.resolver().starts, 0u);
  }
  EXPECT_EQ(gnio_budget_in_use(budget), 0u);
  EXPECT_EQ(gnio_budget_destroy(budget), GNIO_OK);
}

TEST(Dialer, ItsConnectionsOutliveItAndStillReportTheirEnd) {
  struct Seen {
    std::vector<GNIO_EndReport> reports;
  } seen;
  World w;
  w.config.end_hook.user = &seen;
  w.config.end_hook.fn = [](void * user, const GNIO_EndReport * r) {
    static_cast<Seen *>(user)->reports.push_back(*r);
  };
  ASSERT_EQ(w.create(), GNIO_OK);
  (void)w.plan(A4, 5);
  Outcome * out = w.dial_addresses({A4});
  w.run(100);
  ASSERT_EQ(out->calls, 1);
  const GNIO_ConnInfo * info = gnio_conn_info(out->conn);
  ASSERT_NE(info, nullptr);
  EXPECT_EQ(dialfx::host_of(info->peer), A4);
  EXPECT_EQ(info->listener_name, nullptr);
  EXPECT_EQ(gnio_dialer_destroy(w.dialer, nullptr), GNIO_OK);
  w.dialer = nullptr;
  ASSERT_EQ(gnio_virtual_clock_advance(w.vc, 40), GNIO_OK);
  gnio_conn_destroy(out->conn);
  out->conn = nullptr;
  ASSERT_EQ(seen.reports.size(), 1u);
  EXPECT_TRUE(seen.reports[0].dialed);
  EXPECT_EQ(seen.reports[0].reason, GNIO_END_LOCAL);
  // From the connect at 5 ms to the end at 140.
  EXPECT_EQ(seen.reports[0].duration_ms, 135u);
  EXPECT_EQ(dialfx::host_of(seen.reports[0].peer), A4);
}

TEST(Dialer, CountsWhatItDid) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  w.v6(0, {A6});
  w.v4(0, {A4}, true);
  (void)w.plan(A6, 0, E_REFUSED);
  (void)w.plan(A4, 5);
  Outcome * out = w.dial("host.example");
  w.run(100);
  gnio_conn_destroy(out->conn);
  out->conn = nullptr;
  GNIO_DialerStats st = w.stats();
  EXPECT_EQ(st.dials, 1u);
  EXPECT_EQ(st.attempts, 2u);
  EXPECT_EQ(st.lookups, 1u);
  EXPECT_EQ(st.lookups_in_flight, 0u);
  EXPECT_EQ(st.connected, 1u);
  EXPECT_EQ(st.ends[GNIO_END_LOCAL], 1u);
}

TEST(DialerConfig, AttemptDelayIsBounded) {
  for (uint64_t ms : {0u, 9u, 2001u}) {
    World w;
    w.config.timeouts.connection_attempt_delay_ms = ms;
    EXPECT_EQ(w.create(), GNIO_ERR_INVALID) << ms;
  }
  for (uint64_t ms : {10u, 2000u}) {
    World w;
    w.config.timeouts.connection_attempt_delay_ms = ms;
    EXPECT_EQ(w.create(), GNIO_OK) << ms;
  }
}

TEST(DialerConfig, FirstFamilyCountIsAtLeastOne) {
  World w;
  w.config.limits.first_address_family_count = 0;
  EXPECT_EQ(w.create(), GNIO_ERR_INVALID);
}

TEST(DialerConfig, TheOtherSettingsAreValidated) {
  struct Row {
    const char * what;
    void (*set)(GNIO_DialerConfig *);
  } rows[] = {
    {"delay past the deadline",
        [](GNIO_DialerConfig * c) {
          c->timeouts.dial_ms = 40;
          c->timeouts.resolution_delay_ms = 41;
        }},
    {"no dial time", [](GNIO_DialerConfig * c) {
       c->timeouts.dial_ms = 0;
       c->timeouts.resolution_delay_ms = 0;
     }},
    {"no lookups",
        [](GNIO_DialerConfig * c) { c->limits.max_dial_lookups = 0; }},
    {"no hold", [](GNIO_DialerConfig * c) { c->limits.hold_bytes = 0; }},
    {"no output",
        [](GNIO_DialerConfig * c) { c->limits.max_output_bytes = 0; }},
  };
  for (const Row & r : rows) {
    World w;
    r.set(&w.config);
    EXPECT_EQ(w.create(), GNIO_ERR_INVALID) << r.what;
  }
}

/* ---- Names ------------------------------------------------------------------- */

namespace {

GNIO_Result try_name(World & w, const std::string & name) {
  GNIO_DialOptions o = w.options();
  GNIO_Dial * d = nullptr;
  GNIO_Result r = gnio_dial_name(w.dialer, nullptr, name.data(), name.size(),
      80, &o, &d);
  if (r == GNIO_OK) {
    EXPECT_EQ(gnio_dial_cancel(d), GNIO_OK);
  }
  return r;
}

} // namespace

TEST(DialName, NonAsciiNameIsRefusedBeforeAnyLookup) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  const std::string bad[] = {"b\xc3\xbc"
                             "cher.example",
    "host\x80", "a b.example", "host\x7f", std::string("ho\0st", 5),
    "host\n"};
  for (const std::string & name : bad) {
    EXPECT_EQ(try_name(w, name), GNIO_ERR_INVALID) << name;
  }
  EXPECT_EQ(w.resolver().starts, 0u);
  // An A-label is what such a name is dialed as (RFC 5890).
  EXPECT_EQ(try_name(w, "xn--bcher-kva.example"), GNIO_OK);
}

TEST(DialName, NameLengthIsBounded) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  EXPECT_EQ(try_name(w, ""), GNIO_ERR_INVALID);
  EXPECT_EQ(try_name(w, "."), GNIO_ERR_INVALID);
  EXPECT_EQ(try_name(w, std::string(253, 'a')), GNIO_OK);
  EXPECT_EQ(try_name(w, std::string(253, 'a') + "."), GNIO_OK);
  EXPECT_EQ(try_name(w, std::string(254, 'a')), GNIO_ERR_INVALID);
  EXPECT_EQ(w.resolver().starts, 2u);
}

TEST(DialName, TheResolverIsGivenTheNameWithoutItsTrailingDot) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  EXPECT_EQ(try_name(w, "Host.Example."), GNIO_OK);
  EXPECT_STREQ(w.resolver().last_name, "Host.Example");
  EXPECT_EQ(w.resolver().last_port, 80);
}

TEST(DialName, LiteralSkipsTheResolver) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  struct Row {
    const char * name;
    const char * to;
  } rows[] = {
    {"192.0.2.1", A4},
    {"192.0.2.1.", A4},
    {"[2001:db8::1]", A6},
  };
  for (const Row & r : rows) {
    FakeSocket * s = w.plan(r.to, 5);
    Outcome * out = w.dial(r.name);
    w.run(w.now() + 10);
    ASSERT_EQ(out->calls, 1) << r.name;
    EXPECT_EQ(out->peer, r.to);
    EXPECT_EQ(s->closes, 0);
  }
  EXPECT_EQ(w.resolver().starts, 0u);
  for (const char * bad : {"2001:db8::1", "[192.0.2.1]", "[host]", "[::1",
           "::1]", "[]", "host:80"}) {
    EXPECT_EQ(try_name(w, bad), GNIO_ERR_INVALID) << bad;
  }
}

TEST(DialOptions, HopsAreRefusedUntilProxies) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  GNIO_Hop hop{1};
  GNIO_DialOptions o = w.options();
  o.hops = &hop;
  o.hop_count = 1;
  GCU_Socket_Address a = at(A4);
  GNIO_PoolKey key;
  EXPECT_EQ(gnio_dial_name(w.dialer, nullptr, "host.example", 12, 80, &o,
                nullptr),
      GNIO_ERR_UNSUPPORTED);
  EXPECT_EQ(gnio_dial_address(w.dialer, nullptr, &a, 1, &o, nullptr),
      GNIO_ERR_UNSUPPORTED);
  EXPECT_EQ(gnio_dial_pool_key("http", "host.example", 12, 80, &o, &key),
      GNIO_ERR_UNSUPPORTED);
  o.hops = nullptr;
  EXPECT_EQ(gnio_dial_address(w.dialer, nullptr, &a, 1, &o, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
}

TEST(DialOptions, ADialNeedsItsCallbacks) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  GCU_Socket_Address a = at(A4);
  GNIO_DialOptions o = w.options();
  o.on_dialed = nullptr;
  EXPECT_EQ(gnio_dial_address(w.dialer, nullptr, &a, 1, &o, nullptr),
      GNIO_ERR_INVALID);
  o = w.options();
  o.handler.on_data = nullptr;
  EXPECT_EQ(gnio_dial_address(w.dialer, nullptr, &a, 1, &o, nullptr),
      GNIO_ERR_INVALID);
}

TEST(DialOptions, ANameWithAnEmptyLabelIsRefused) {
  World w;
  ASSERT_EQ(w.create(), GNIO_OK);
  GNIO_DialOptions o = w.options();
  for (const char * name : {"a..", ".a", "a..b", "..", "."}) {
    EXPECT_EQ(gnio_dial_name(w.dialer, nullptr, name, std::strlen(name), 80,
                  &o, nullptr),
        GNIO_ERR_INVALID)
        << name;
  }
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
}

// A key holds the name TLS would be given: the trailing dot is not part of it,
// and what a dial would refuse has no key.
TEST(PoolKey, HoldsTheNameTlsIsGiven) {
  int place = 0;
  GNIO_DialOptions o{};
  o.tls = reinterpret_cast<GNIO_TlsEndpoint *>(&place); // only compared
  GNIO_PoolKey a;
  GNIO_PoolKey b;
  auto key = [&](const std::string & host, GNIO_PoolKey * out) {
    o.tls_host = host.data();
    o.tls_host_len = host.size();
    return gnio_dial_pool_key("https", "example.com", 11, 443, &o, out);
  };
  ASSERT_EQ(key("sni.example", &a), GNIO_OK);
  ASSERT_EQ(key("SNI.example.", &b), GNIO_OK);
  EXPECT_STREQ(b.tls_host, "sni.example");
  EXPECT_TRUE(gnio_pool_key_equal(&a, &b));
  EXPECT_EQ(key(std::string("sni.example\0.other", 18), &b),
      GNIO_ERR_INVALID);
  EXPECT_EQ(key("sni.example..", &b), GNIO_ERR_INVALID);
}

// The caller's policy table orders a name's addresses: here one IPv4 prefix is
// preferred to everything. The table is copied.
TEST(DialOptions, ACallersPolicyTableOrdersTheAddresses) {
  World w;
  w.config.timeouts.dial_ms = 2000;
  std::vector<GNIO_AddressPolicy> table(
      gnio_address_policy_default(nullptr, 0) + 1);
  gnio_address_policy_default(table.data(), table.size() - 1);
  GNIO_AddressPolicy & mine = table.back();
  mine.prefix.address = at("192.0.2.0");
  mine.prefix.bits = 24;
  mine.precedence = 100;
  mine.label = 4;
  w.config.policy = table.data();
  w.config.policy_count = table.size();
  // IPv4 answers first, so that both are in hand before anything is tried.
  w.v4(0, {"198.51.100.1", "192.0.2.1"});
  w.v6(0, {"2001:db8::1"}, true);
  ASSERT_EQ(w.create(), GNIO_OK);
  std::memset(table.data(), 0, table.size() * sizeof table[0]);
  Outcome * out = w.dial("policy.test");
  w.run(3000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(w.attempts(), "192.0.2.1@0 2001:db8::1@250 198.51.100.1@500");
}

TEST(DialOptions, APolicyTableThatCannotBeUsedIsRefused) {
  World w;
  std::vector<GNIO_AddressPolicy> table(gnio_address_policy_default(nullptr, 0));
  gnio_address_policy_default(table.data(), table.size());
  w.config.policy = table.data();
  w.config.policy_count = table.size();
  // No row every address lies in: the second is ::/0.
  std::vector<GNIO_AddressPolicy> some = table;
  some.erase(some.begin() + 1);
  w.config.policy = some.data();
  w.config.policy_count = some.size();
  EXPECT_EQ(w.create(), GNIO_ERR_INVALID);
  w.config.policy_count = 0;
  EXPECT_EQ(w.create(), GNIO_ERR_INVALID);
  w.config.policy = table.data();
  w.config.policy_count = table.size();
  table[0].prefix.bits = 129;
  EXPECT_EQ(w.create(), GNIO_ERR_INVALID);
  table[0].prefix.address = at("192.0.2.0");
  table[0].prefix.bits = 33;
  EXPECT_EQ(w.create(), GNIO_ERR_INVALID);
  table[0].prefix.bits = 32;
  EXPECT_EQ(w.create(), GNIO_OK);
}

TEST(PoolKey, NamesTheSamePlaceByTheSameMeans) {
  GNIO_DialOptions o{};
  GNIO_PoolKey a;
  GNIO_PoolKey b;
  auto key = [&](const char * scheme, const char * name, uint16_t port,
                 GNIO_PoolKey * out) {
    EXPECT_EQ(gnio_dial_pool_key(scheme, name, std::strlen(name), port, &o,
                  out),
        GNIO_OK);
  };
  key("http", "Example.com", 80, &a);
  key("http", "example.COM", 80, &b);
  EXPECT_TRUE(gnio_pool_key_equal(&a, &b));
  key("https", "example.com", 80, &b);
  EXPECT_FALSE(gnio_pool_key_equal(&a, &b));
  key("http", "example.com", 81, &b);
  EXPECT_FALSE(gnio_pool_key_equal(&a, &b));
  key("http", "example.org", 80, &b);
  EXPECT_FALSE(gnio_pool_key_equal(&a, &b));
  GNIO_TlsEndpoint * endpoint = reinterpret_cast<GNIO_TlsEndpoint *>(&a);
  o.tls = endpoint; // only compared
  key("http", "example.com", 80, &b);
  EXPECT_FALSE(gnio_pool_key_equal(&a, &b));
  key("http", "example.com.", 443, &a);
  EXPECT_STREQ(a.tls_host, "example.com");
  o.tls_host = "other.example";
  o.tls_host_len = 13;
  key("http", "example.com.", 443, &b);
  EXPECT_FALSE(gnio_pool_key_equal(&a, &b));
}

/* ---- Reentrancy ------------------------------------------------------------- */

namespace {

// A resolver that dials by name on the dialer it serves, wherever it is
// called.
struct Recurser {
  World * w;
  std::vector<GNIO_Lookup *> pending;
  std::vector<GNIO_Result> answers;
  int depth = 0;
  GNIO_Resolver iface{this, start, cancel, destroy};

  void dial() {
    GNIO_DialOptions o = w->options();
    // Bounded, so that a guard that is missing fails rather than overflows.
    if (depth++ < 4) {
      answers.push_back(gnio_dial_name(w->dialer, nullptr, "again.example",
          13, 80, &o, nullptr));
    }
    depth--;
  }
  static GNIO_Result start(void * ctx, GNIO_Lookup * l, GCU_Loop *,
      const char *, size_t, uint16_t) {
    Recurser * r = static_cast<Recurser *>(ctx);
    r->pending.push_back(l);
    r->dial();
    return GNIO_OK;
  }
  static void cancel(void * ctx, GNIO_Lookup *) {
    static_cast<Recurser *>(ctx)->dial();
  }
  static void destroy(void * ctx) {
    static_cast<Recurser *>(ctx)->dial();
  }
};

} // namespace

TEST(Reentrancy, ResolverDialingByNameGetsInvalid) {
  Recurser r{nullptr, {}, {}}; // outlives the dialer
  World w;
  r.w = &w;
  w.config.resolver = &r.iface;
  w.config.own_resolver = true;
  ASSERT_EQ(w.create(), GNIO_OK);
  GNIO_DialOptions o = w.options();
  GNIO_Dial * d = nullptr;
  ASSERT_EQ(gnio_dial_name(w.dialer, nullptr, "host.example", 12, 80, &o, &d),
      GNIO_OK);
  ASSERT_EQ(gnio_dial_cancel(d), GNIO_OK);
  // From start and from cancel; then from destroy too.
  ASSERT_EQ(r.answers,
      (std::vector<GNIO_Result>{GNIO_ERR_INVALID, GNIO_ERR_INVALID}));
  ASSERT_EQ(gnio_dialer_destroy(w.dialer, nullptr), GNIO_OK);
  w.dialer = nullptr;
  EXPECT_EQ(r.answers,
      (std::vector<GNIO_Result>{
          GNIO_ERR_INVALID, GNIO_ERR_INVALID, GNIO_ERR_INVALID}));
}

TEST(Reentrancy, ADialByAddressIsAllowedInsideTheResolver) {
  // Only dialing by name asks a resolver.
  GNIO_Result from_start = GNIO_ERR_INTERNAL;
  struct Ctx {
    World * w;
    GNIO_Result * out;
  } ctx{nullptr, &from_start};
  GNIO_Resolver r{&ctx,
    [](void * c, GNIO_Lookup *, GCU_Loop *, const char *, size_t, uint16_t) {
      Ctx * x = static_cast<Ctx *>(c);
      GNIO_DialOptions o = x->w->options();
      GCU_Socket_Address a = at("192.0.2.9");
      *x->out =
          gnio_dial_address(x->w->dialer, nullptr, &a, 1, &o, nullptr);
      return GNIO_OK;
    },
    [](void *, GNIO_Lookup *) {}, [](void *) {}};
  World w;
  ctx.w = &w;
  w.config.resolver = &r;
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  EXPECT_EQ(from_start, GNIO_OK);
  ASSERT_EQ(gnio_dial_cancel(out->dial), GNIO_OK);
  out->dial = nullptr;
}

TEST(Reentrancy, AsyncRecursionEndsAtTheLookupCap) {
  World w;
  w.config.limits.max_dial_lookups = 3;
  ASSERT_EQ(w.create(), GNIO_OK);
  // Each lookup's completion, seen from no thread mark, dials again: the cap
  // is what stops it.
  GNIO_Result r = GNIO_OK;
  std::vector<GNIO_Dial *> dials;
  for (int i = 0; i < 8 && r == GNIO_OK; i++) {
    GNIO_DialOptions o = w.options();
    GNIO_Dial * d = nullptr;
    r = gnio_dial_name(w.dialer, nullptr, "host.example", 12, 80, &o, &d);
    if (r == GNIO_OK) {
      dials.push_back(d);
    }
  }
  EXPECT_EQ(r, GNIO_ERR_LIMIT);
  EXPECT_EQ(dials.size(), 3u);
  EXPECT_EQ(w.stats().refused_lookups, 1u);
  // A literal needs no lookup, and a lookup that ends makes room.
  EXPECT_EQ(try_name(w, "192.0.2.1"), GNIO_OK);
  ASSERT_EQ(gnio_dial_cancel(dials[0]), GNIO_OK);
  EXPECT_EQ(try_name(w, "host.example"), GNIO_OK);
  ASSERT_EQ(gnio_dial_cancel(dials[1]), GNIO_OK);
  ASSERT_EQ(gnio_dial_cancel(dials[2]), GNIO_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
