/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Net.
 *
 * Ghoti.io Net is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License version 3 as published by
 * the Free Software Foundation.
 *
 * Ghoti.io Net is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The connection pool (pool.h). Most tests drive pools without a loop, on a virtual
 * clock, with connections that are only names; the walks do so against a model
 * (pool_walk.h). The last ones run on loops, two of them on threads of their own.
 */

#include <gtest/gtest.h>

#include "loop_fixture.h"
#include "pool_walk.h"

#include <atomic>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

struct Total {
  GNIO_PoolTotal * t = nullptr;
  explicit Total(size_t places, size_t waits = 100) {
    EXPECT_EQ(gnio_pool_total_create(nullptr, places, waits, &t), GNIO_OK);
  }
  ~Total() {
    EXPECT_EQ(gnio_pool_total_destroy(t), GNIO_OK);
  }
};

struct Clock {
  GNIO_VirtualClock * vc = nullptr;
  Clock() {
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, 1000, 0, &vc), GNIO_OK);
  }
  ~Clock() {
    gnio_virtual_clock_destroy(vc);
  }
  void advance(uint64_t ms) {
    EXPECT_EQ(gnio_virtual_clock_advance(vc, ms), GNIO_OK);
  }
};

// A pool whose every event is a word in `said`: places are P1, P2 and so on in the
// order they were begun, waits have the names they were given.
struct Pool {
  GNIO_Pool * p = nullptr;
  std::vector<std::string> said;
  std::vector<GNIO_PoolPlace *> places{nullptr};
  std::vector<bool> alive{false};
  std::deque<std::pair<Pool *, std::string>> names;
  GNIO_Result begin = GNIO_OK;
  bool ends_at_once = true;
  uint64_t hold_back = 0;
  size_t max_places = 0;

  static std::string name(GNIO_PoolPlace * c) {
    return c ? "P" + std::to_string(
                   reinterpret_cast<uintptr_t>(gnio_pool_place_data(c)))
             : "none";
  }

  Pool(Total & total, Clock & clock,
      const std::function<void(GNIO_PoolConfig &)> & more = {}) {
    GNIO_PoolConfig c;
    gnio_pool_config_default(&c);
    c.clock = gnio_virtual_clock_clock(clock.vc);
    c.total = total.t;
    c.user = this;
    c.connect = [](void * u, GNIO_PoolPlace * place, const GNIO_PoolTarget * t,
                    void * who) {
      Pool * me = static_cast<Pool *>(u);
      const uintptr_t n = me->places.size();
      EXPECT_EQ(gnio_pool_place_set_data(place, reinterpret_cast<void *>(n)),
          GNIO_OK);
      me->places.push_back(place);
      me->alive.push_back(true);
      me->said.push_back("open P" + std::to_string(n) + " " + t->dial.host + " for "
          + static_cast<std::pair<Pool *, std::string> *>(who)->second);
      return me->begin;
    };
    c.close = [](void * u, GNIO_PoolPlace * place, GNIO_PoolClose why) {
      static const char * const kWhy[] = {"idle", "aged", "room", "drained"};
      Pool * me = static_cast<Pool *>(u);
      me->said.push_back("close " + name(place) + " " + kWhy[why]);
      if (me->ends_at_once) {
        EXPECT_EQ(gnio_pool_remove(place, GNIO_ERR_IO), GNIO_OK);
      }
    };
    c.gone = [](void * u, GNIO_PoolPlace * place) {
      Pool * me = static_cast<Pool *>(u);
      me->said.push_back("gone " + name(place));
      me->alive[reinterpret_cast<uintptr_t>(gnio_pool_place_data(place))] = false;
    };
    c.on_empty = [](void * u) {
      static_cast<Pool *>(u)->said.push_back("empty");
    };
    if (more) {
      more(c);
    }
    EXPECT_EQ(gnio_pool_create(&c, &p), GNIO_OK);
  }
  ~Pool() {
    ends_at_once = true;
    EXPECT_EQ(gnio_pool_drain(p), GNIO_OK);
    turn();
    for (size_t i = 1; i < places.size(); i++) {
      if (alive[i]) {
        EXPECT_EQ(gnio_pool_remove(places[i], GNIO_ERR_IO), GNIO_OK);
      }
    }
    turn();
    EXPECT_EQ(gnio_pool_destroy(p), GNIO_OK);
  }

  void turn() {
    EXPECT_EQ(gnio_pool_tick(p), GNIO_OK);
  }

  // One that was never begun is none, and every call refuses that.
  GNIO_PoolPlace * at(size_t n) const {
    return n < places.size() ? places[n] : nullptr;
  }

  GNIO_PoolWait * ask(const std::string & who, const char * host = "a.test",
      uint64_t wait_ms = GNIO_NEVER, GNIO_Result expect = GNIO_OK,
      GNIO_PoolUse use = GNIO_POOL_ANY) {
    GNIO_PoolTarget t = poolwalk::target(0);
    std::strcpy(t.dial.host, host);
    t.hold_back_ms = hold_back;
    t.max_places = max_places;
    names.emplace_back(this, who);
    GNIO_PoolWait * w = nullptr;
    EXPECT_EQ(gnio_pool_acquire(
                  p, &t, wait_ms, use,
                  [](void * u, GNIO_PoolWait *, GNIO_PoolOutcome o,
                      GNIO_PoolPlace * place, GNIO_Result r) {
                    auto * n = static_cast<std::pair<Pool *, std::string> *>(u);
                    std::string s = n->second;
                    s += o == GNIO_POOL_READY ? " has " + name(place)
                        : o == GNIO_POOL_FAILED
                        ? " failed " + name(place) + " "
                            + (r == GNIO_ERR_OOM ? "OOM"
                                    : r == GNIO_ERR_REFUSED ? "REFUSED" : "?")
                        : o == GNIO_POOL_TIMED_OUT ? " timed out"
                        : o == GNIO_POOL_NONE      ? " has none"
                                                   : " drained";
                    n->first->said.push_back(s);
                  },
                  &names.back(), &w),
        expect);
    return w;
  }

  // What was said since the last look.
  std::string heard() {
    std::string s;
    for (const std::string & x : said) {
      s += (s.empty() ? "" : ", ") + x;
    }
    said.clear();
    return s;
  }
  std::string next() {
    turn();
    return heard();
  }
  // One use of a connection for one at a time is over.
  void done(size_t n) {
    EXPECT_EQ(gnio_pool_set_room(at(n), 1), GNIO_OK);
    EXPECT_EQ(gnio_pool_release(at(n)), GNIO_OK);
  }
  GNIO_PoolStats stats() const {
    GNIO_PoolStats s;
    EXPECT_EQ(gnio_pool_stats(p, &s), GNIO_OK);
    return s;
  }
};

} // namespace

TEST(Pool, OpensAConnectionAndKeepsItForTheNext) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.ask("A");
  EXPECT_EQ(p.heard(), "") << "nothing is told from inside the call";
  EXPECT_EQ(p.next(), "open P1 a.test for A");
  EXPECT_EQ(gnio_pool_opened(p.at(1), 1), GNIO_OK);
  EXPECT_EQ(p.heard(), "");
  EXPECT_EQ(p.next(), "A has P1");
  p.done(1);
  p.ask("B");
  EXPECT_EQ(p.next(), "B has P1");
  EXPECT_EQ(gnio_pool_place_uses(p.at(1)), 2u);
  const GNIO_PoolStats s = p.stats();
  EXPECT_EQ(s.opened, 1u);
  EXPECT_EQ(s.given, 2u);
  EXPECT_EQ(s.reused, 1u);
  EXPECT_EQ(s.open, 1u);
  EXPECT_EQ(s.idle, 0u);
  EXPECT_EQ(s.waiting, 0u);
}

TEST(Pool, ServesAtOnceWhenAsked) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.ask("A");
  EXPECT_EQ(p.next(), "open P1 a.test for A");
  EXPECT_EQ(gnio_pool_opened(p.at(1), 1), GNIO_OK);
  EXPECT_EQ(p.heard(), "");
  EXPECT_EQ(gnio_pool_serve(p.p), GNIO_OK);
  EXPECT_EQ(p.heard(), "A has P1");
  EXPECT_EQ(gnio_pool_serve(p.p), GNIO_OK);
  EXPECT_EQ(p.heard(), "") << "told once";
  EXPECT_EQ(gnio_pool_serve(nullptr), GNIO_ERR_INVALID);
  p.done(1);
}

TEST(Pool, KeepsTargetsApart) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  auto fn = [](void * u, GNIO_PoolWait *, GNIO_PoolOutcome, GNIO_PoolPlace * place,
                GNIO_Result) { *static_cast<GNIO_PoolPlace **>(u) = place; };
  std::pair<Pool *, std::string> who{&p, "x"};
  // Each of these differs from the first in one part of the key.
  std::vector<GNIO_PoolTarget> all;
  for (size_t i = 0; i < 9; i++) {
    all.push_back(poolwalk::target(0));
  }
  all[1].dial.port = 81;
  std::strcpy(all[2].dial.host, "b.test");
  all[3].dial.scheme = "https";
  all[4].dial.tls = reinterpret_cast<const GNIO_TlsEndpoint *>(&who);
  std::strcpy(all[5].dial.tls_host, "other.test");
  GNIO_Hop hop;
  std::memset(&hop, 0, sizeof hop);
  hop.kind = GNIO_HOP_SOCKS5;
  hop.host = "proxy.test";
  hop.host_len = 10;
  hop.port = 1080;
  GNIO_Route * route = nullptr;
  ASSERT_EQ(gnio_route_create(nullptr, &hop, 1, &route), GNIO_OK);
  all[6].dial.route = route;
  all[7].partition = "public";
  all[7].partition_len = 6;
  all[8].partition = "publix";
  all[8].partition_len = 6;
  std::vector<GNIO_PoolPlace *> got(all.size());
  for (size_t i = 0; i < all.size(); i++) {
    // connect() reads the name of a wait, so this one is given by hand.
    GNIO_PoolWait * w = nullptr;
    std::pair<Pool *, std::string> * n = &p.names.emplace_back(&p, "x");
    ASSERT_EQ(gnio_pool_acquire(
                  p.p, &all[i], GNIO_NEVER, GNIO_POOL_ANY,
                  [](void *, GNIO_PoolWait *, GNIO_PoolOutcome, GNIO_PoolPlace *,
                      GNIO_Result) {},
                  n, &w),
        GNIO_OK);
    p.turn();
    ASSERT_EQ(p.places.size(), i + 2) << "target " << i << " shares a place";
    ASSERT_EQ(gnio_pool_opened(p.at(i + 1), 1), GNIO_OK);
    p.turn();
    p.done(i + 1);
    p.turn();
  }
  for (size_t i = all.size(); i-- > 0;) {
    ASSERT_EQ(gnio_pool_acquire(
                  p.p, &all[i], GNIO_NEVER, GNIO_POOL_ANY, fn, &got[i], nullptr),
        GNIO_OK);
    p.turn();
    EXPECT_EQ(got[i], p.at(i + 1)) << i;
  }
  gnio_route_release(route);
}

TEST(Pool, HoldsTheRouteOfItsTargets) {
  int released = 0;
  GNIO_Hop hop;
  std::memset(&hop, 0, sizeof hop);
  hop.kind = GNIO_HOP_EXCHANGE;
  hop.host = "proxy.test";
  hop.host_len = 10;
  hop.port = 3128;
  hop.exchange.ctx = &released;
  hop.exchange.begin = [](void *, GNIO_Conn *, const char *, uint16_t, void **) {
    return GNIO_HOP_REFUSED;
  };
  hop.exchange.feed = [](void *, GNIO_Conn *, const uint8_t *, size_t, size_t *) {
    return GNIO_HOP_REFUSED;
  };
  hop.exchange.end = [](void *) {};
  hop.exchange.release = [](void * ctx) { ++*static_cast<int *>(ctx); };
  GNIO_Route * route = nullptr;
  ASSERT_EQ(gnio_route_create(nullptr, &hop, 1, &route), GNIO_OK);
  {
    Total total(10);
    Clock clock;
    Pool p(total, clock);
    GNIO_PoolTarget target = poolwalk::target(0);
    target.dial.route = route;
    GNIO_PoolWait * w = nullptr;
    std::pair<Pool *, std::string> * n = &p.names.emplace_back(&p, "x");
    ASSERT_EQ(gnio_pool_acquire(
                  p.p, &target, GNIO_NEVER, GNIO_POOL_ANY,
                  [](void *, GNIO_PoolWait *, GNIO_PoolOutcome, GNIO_PoolPlace *,
                      GNIO_Result) {},
                  n, &w),
        GNIO_OK);
    p.turn();
    ASSERT_EQ(p.places.size(), 2u);
    gnio_route_release(route);
    EXPECT_EQ(released, 0);
    ASSERT_EQ(gnio_pool_opened(p.at(1), 1), GNIO_OK);
    p.turn();
    p.done(1);
  }
  EXPECT_EQ(released, 1);
}

TEST(Pool, WaitsInTurnAtTheCapForATarget) {
  Total total(10);
  Clock clock;
  Pool p(total, clock, [](GNIO_PoolConfig & c) { c.max_per_key = 2; });
  p.ask("A");
  p.ask("B");
  p.ask("C");
  p.ask("D");
  EXPECT_EQ(p.next(), "open P1 a.test for A, open P2 a.test for B");
  (void)gnio_pool_opened(p.at(1), 1);
  (void)gnio_pool_opened(p.at(2), 1);
  EXPECT_EQ(p.next(), "A has P2, B has P1");
  p.done(2);
  EXPECT_EQ(p.next(), "C has P2");
  p.done(2);
  p.done(1);
  EXPECT_EQ(p.next(), "D has P1") << "the one used last goes first";
}

TEST(Pool, ATargetMayHaveACapOfItsOwn) {
  Total total(10);
  Clock clock;
  Pool p(total, clock, [](GNIO_PoolConfig & c) { c.max_per_key = 2; });
  p.max_places = 3;
  for (const char * who : {"A", "B", "C", "D"}) {
    p.ask(who);
  }
  EXPECT_EQ(p.next(),
      "open P1 a.test for A, open P2 a.test for B, open P3 a.test for C");
  p.max_places = 1;
  p.ask("E", "b.test");
  p.ask("F", "b.test");
  EXPECT_EQ(p.next(), "open P4 b.test for E");
}

TEST(Pool, AnEarlierConnectionThatComesFreeIsUsedFirst) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.ask("A");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  p.turn();
  GNIO_PoolWait * b = p.ask("B");
  p.heard();
  EXPECT_EQ(p.next(), "open P2 a.test for B");
  EXPECT_EQ(gnio_pool_wait_place(b), p.at(2));
  GNIO_PoolWait * c = p.ask("C");
  EXPECT_EQ(gnio_pool_wait_place(c), nullptr);
  p.done(1);
  // B gets the free one, and what was being opened for it is C's now.
  EXPECT_EQ(p.next(), "B has P1");
  EXPECT_EQ(gnio_pool_wait_place(c), p.at(2));
  EXPECT_EQ(gnio_pool_cancel(c), GNIO_OK);
  (void)gnio_pool_opened(p.at(2), 1);
  EXPECT_EQ(p.next(), "") << "wanted by nobody, it is kept";
  EXPECT_EQ(p.stats().idle, 1u);
}

TEST(Pool, WhatNobodyWaitsForAnyMoreMakesRoom) {
  Total total(1);
  Clock clock;
  Pool p(total, clock);
  GNIO_PoolWait * a = p.ask("A", "a.test");
  p.ask("B", "b.test");
  EXPECT_EQ(p.next(), "open P1 a.test for A");
  EXPECT_EQ(p.stats().idle, 0u);
  EXPECT_EQ(gnio_pool_cancel(a), GNIO_OK);
  p.turn();
  p.turn();
  EXPECT_EQ(p.heard(), "close P1 room, open P2 b.test for B, gone P1");
}

TEST(Pool, WhatFailsForOneThatGaveUpDoesNotFailTheNext) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  GNIO_PoolWait * a = p.ask("A");
  EXPECT_EQ(p.next(), "open P1 a.test for A");
  EXPECT_EQ(gnio_pool_cancel(a), GNIO_OK);
  p.ask("B");
  EXPECT_EQ(p.next(), "") << "it may have the one that is coming";
  EXPECT_EQ(gnio_pool_remove(p.at(1), GNIO_ERR_OOM), GNIO_OK);
  EXPECT_EQ(p.next(), "gone P1, open P2 a.test for B");
  EXPECT_EQ(gnio_pool_remove(p.at(2), GNIO_ERR_OOM), GNIO_OK);
  EXPECT_EQ(p.next(), "B failed P2 OOM, gone P2, empty");
}

TEST(Pool, AWaitForANewConnectionGetsNoOther) {
  Total total(10);
  Clock clock;
  Pool p(total, clock, [](GNIO_PoolConfig & c) { c.max_per_key = 2; });
  p.ask("A");
  p.ask("B");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  (void)gnio_pool_opened(p.at(2), 1);
  p.turn();
  p.done(1);
  p.turn();
  p.done(2);
  p.turn();
  p.heard();
  // Two are idle, and the target may have two: the older one makes room, and the wait
  // behind is not held up.
  p.ask("C", "a.test", GNIO_NEVER, GNIO_OK, GNIO_POOL_NEW);
  p.ask("D");
  EXPECT_EQ(p.next(), "D has P2, close P1 room, open P3 a.test for C, gone P1");
  (void)gnio_pool_opened(p.at(3), 1);
  EXPECT_EQ(p.next(), "C has P3");
  EXPECT_EQ(p.stats().reused, 1u);
}

TEST(Pool, AWaitForAnOpenConnectionOpensNone) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  const auto open = [&](const char * who) {
    p.ask(who, "a.test", GNIO_NEVER, GNIO_OK, GNIO_POOL_OPEN);
  };
  open("A");
  EXPECT_EQ(p.next(), "A has none, empty");
  p.ask("B");
  open("C");
  EXPECT_EQ(p.next(), "C has none, open P1 a.test for B");
  open("D");
  EXPECT_EQ(p.next(), "D has none") << "one that is being opened is not open";
  (void)gnio_pool_opened(p.at(1), 2);
  open("E");
  open("F");
  EXPECT_EQ(p.next(), "B has P1, E has P1, F has none");
  p.ask("G");
  open("H");
  EXPECT_EQ(p.next(), "H has none, open P2 a.test for G")
      << "nor does it wait behind one that does";
}

TEST(Pool, ANewConnectionGetsItsPlaceWhateverTheTotalSays) {
  Total total(3);
  Clock clock;
  Pool p(total, clock, [](GNIO_PoolConfig & c) { c.max_per_key = 1; });
  p.ends_at_once = false;
  p.ask("A", "a.test");
  p.ask("B", "b.test");
  p.ask("C", "c.test");
  p.turn();
  for (size_t i = 1; i <= 3; i++) {
    (void)gnio_pool_opened(p.at(i), 1);
  }
  p.turn();
  for (size_t i = 1; i <= 3; i++) {
    p.done(i);
  }
  p.turn();
  p.heard();
  p.ask("D", "d.test");
  p.turn();
  p.turn();
  EXPECT_EQ(p.heard(), "close P1 room") << "for D, which waits until it has ended";
  p.ask("E", "c.test", GNIO_NEVER, GNIO_OK, GNIO_POOL_NEW);
  EXPECT_EQ(p.next(), "close P3 room");
}

TEST(Pool, AFailureIsToldToTheOneItWasOpenedFor) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.ask("A");
  p.ask("B");
  p.turn();
  p.heard();
  EXPECT_EQ(gnio_pool_remove(p.at(2), GNIO_ERR_OOM), GNIO_OK);
  EXPECT_EQ(p.next(), "B failed P2 OOM, gone P2");
  (void)gnio_pool_opened(p.at(1), 1);
  EXPECT_EQ(p.next(), "A has P1");
  // And one that could not be begun.
  p.begin = GNIO_ERR_REFUSED;
  p.ask("C");
  EXPECT_EQ(p.next(), "open P3 a.test for C, C failed P3 REFUSED, gone P3");
  EXPECT_EQ(gnio_pool_total_connections(total.t), 1u);
  EXPECT_EQ(p.stats().failed, 2u);
}

TEST(Pool, ManyUsesAtOnceShareAConnection) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.hold_back = 300;
  p.ask("A");
  p.ask("B");
  p.ask("C");
  EXPECT_EQ(p.next(), "open P1 a.test for A") << "the others hold back";
  EXPECT_EQ(gnio_pool_next_wakeup(p.p), 1300u);
  (void)gnio_pool_opened(p.at(1), 2);
  EXPECT_EQ(p.next(), "A has P1, B has P1, open P2 a.test for C");
  (void)gnio_pool_opened(p.at(2), 100);
  EXPECT_EQ(p.next(), "C has P2");
  EXPECT_EQ(gnio_pool_set_room(p.at(1), 1), GNIO_OK);
  p.ask("D");
  EXPECT_EQ(p.next(), "D has P1") << "the older one, so that the other comes free";
}

TEST(Pool, HoldsBackForItsTimeOnly) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.hold_back = 300;
  p.ask("A");
  p.ask("B");
  EXPECT_EQ(p.next(), "open P1 a.test for A");
  clock.advance(299);
  EXPECT_EQ(p.next(), "");
  clock.advance(1);
  EXPECT_EQ(p.next(), "open P2 a.test for B");
  // Once it is known that a connection takes one use at a time, nobody holds back.
  (void)gnio_pool_opened(p.at(1), 1);
  (void)gnio_pool_opened(p.at(2), 1);
  p.turn();
  p.heard();
  p.ask("C");
  p.ask("D");
  EXPECT_EQ(p.next(), "open P3 a.test for C, open P4 a.test for D");
}

TEST(Pool, AnIdleConnectionOfAnotherTargetMakesRoom) {
  Total total(2);
  Clock clock;
  Pool p(total, clock);
  p.ask("A", "a.test");
  p.ask("B", "b.test");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  (void)gnio_pool_opened(p.at(2), 1);
  p.turn();
  p.done(2);
  clock.advance(1);
  p.done(1);
  p.turn();
  p.heard();
  p.ask("C", "c.test");
  p.turn();
  p.turn();
  EXPECT_EQ(p.heard(), "close P2 room, open P3 c.test for C, gone P2")
      << "the one idle the longest";
  // With everything in use, it waits.
  p.ask("D", "d.test");
  p.turn();
  p.turn();
  EXPECT_EQ(p.heard(), "close P1 room, open P4 d.test for D, gone P1");
  p.ask("E", "e.test");
  p.turn();
  p.turn();
  EXPECT_EQ(p.heard(), "");
  EXPECT_EQ(gnio_pool_total_connections(total.t), 2u);
}

TEST(Pool, PoolsShareATotalAndTakeTurns) {
  Total total(1);
  Clock clock;
  Pool p(total, clock);
  Pool q(total, clock);
  Pool r(total, clock);
  p.ask("A");
  EXPECT_EQ(p.next(), "open P1 a.test for A");
  (void)gnio_pool_opened(p.at(1), 1);
  p.turn();
  p.heard();
  q.ask("B");
  r.ask("C");
  EXPECT_EQ(q.next(), "");
  EXPECT_EQ(r.next(), "");
  // p's connection is wanted by another loop's pool as soon as it is idle.
  p.done(1);
  EXPECT_EQ(p.next(), "close P1 room, gone P1, empty");
  EXPECT_EQ(gnio_pool_next_wakeup(q.p), 1000u) << "the first is woken";
  EXPECT_EQ(r.next(), "") << "and the second does not go before it";
  EXPECT_EQ(q.next(), "open P1 a.test for B");
  EXPECT_EQ(gnio_pool_remove(q.at(1), GNIO_ERR_IO), GNIO_OK);
  EXPECT_EQ(r.next(), "open P1 a.test for C");
}

TEST(Pool, ClosesWhatIsIdleOrOld) {
  Total total(10);
  Clock clock;
  Pool p(total, clock, [](GNIO_PoolConfig & c) {
    c.idle_ms = 100;
    c.life_ms = 150;
  });
  p.ask("A");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  p.turn();
  p.done(1);
  p.turn();
  p.heard();
  EXPECT_EQ(gnio_pool_next_wakeup(p.p), 1100u);
  clock.advance(99);
  EXPECT_EQ(gnio_pool_place_idle_ms(p.at(1)), 99u);
  EXPECT_EQ(p.next(), "");
  p.ask("B");
  EXPECT_EQ(p.next(), "B has P1");
  clock.advance(51); // 150 since it opened, and in use
  EXPECT_EQ(p.next(), "");
  (void)gnio_pool_set_room(p.at(1), 1);
  p.ask("C");
  EXPECT_EQ(p.next(), "open P2 a.test for C") << "too old to be given out";
  EXPECT_EQ(gnio_pool_release(p.at(1)), GNIO_OK);
  EXPECT_EQ(p.next(), "close P1 aged, gone P1");
  (void)gnio_pool_opened(p.at(2), 1);
  p.turn();
  EXPECT_EQ(gnio_pool_limit_idle(p.at(2), 1000), GNIO_OK);
  p.done(2);
  p.turn();
  EXPECT_EQ(gnio_pool_next_wakeup(p.p), 1250u) << "a server cannot lengthen it";
  EXPECT_EQ(gnio_pool_limit_idle(p.at(2), 30), GNIO_OK);
  p.turn();
  p.heard();
  EXPECT_EQ(gnio_pool_next_wakeup(p.p), 1180u);
  clock.advance(30);
  EXPECT_EQ(p.next(), "close P2 idle, gone P2, empty");
}

TEST(Pool, AWaitEndsWithItsTime) {
  Total total(1);
  Clock clock;
  Pool p(total, clock);
  p.ask("A", "a.test", 10);
  p.turn();
  p.ask("B", "a.test", 10);
  p.turn();
  p.heard();
  EXPECT_EQ(gnio_pool_next_wakeup(p.p), 1010u);
  clock.advance(10);
  EXPECT_EQ(p.next(), "B timed out") << "A's connection is being opened";
  (void)gnio_pool_opened(p.at(1), 1);
  EXPECT_EQ(p.next(), "A has P1");
  EXPECT_EQ(p.stats().timed_out, 1u);
}

TEST(Pool, RefusesMoreWaitsThanItMayHave) {
  Total total(1, 2);
  Clock clock;
  Pool p(total, clock);
  Pool q(total, clock);
  GNIO_PoolWait * a = p.ask("A");
  q.ask("B");
  p.ask("C", "a.test", GNIO_NEVER, GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_pool_cancel(a), GNIO_OK);
  p.ask("D");
  EXPECT_EQ(p.stats().refused, 1u);
  EXPECT_EQ(p.stats().canceled, 1u);
}

TEST(Pool, DrainsWhenWhatIsInUseHasEnded) {
  Total total(10);
  Clock clock;
  Pool p(total, clock, [](GNIO_PoolConfig & c) { c.max_per_key = 3; });
  p.ask("A");
  p.ask("B");
  p.ask("C");
  p.ask("D");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  (void)gnio_pool_opened(p.at(2), 1);
  p.turn();
  p.done(2);
  p.heard();
  EXPECT_EQ(gnio_pool_drain(p.p), GNIO_OK);
  EXPECT_EQ(p.next(),
      "C drained, D drained, close P3 drained, close P2 drained, gone P3, gone P2");
  p.ask("E", "a.test", GNIO_NEVER, GNIO_ERR_REFUSED);
  EXPECT_EQ(gnio_pool_destroy(p.p), GNIO_ERR_REFUSED);
  p.done(1);
  EXPECT_EQ(p.next(), "close P1 drained, gone P1, empty");
  EXPECT_EQ(p.next(), "") << "told once";
}

TEST(Pool, LetsGoOfIdleConnectionsWhenAsked) {
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  p.ask("A");
  p.ask("B");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  (void)gnio_pool_opened(p.at(2), 1);
  p.turn();
  p.done(1);
  p.turn();
  p.heard();
  EXPECT_EQ(gnio_pool_close_idle(p.p), GNIO_OK);
  EXPECT_EQ(p.next(), "close P1 drained, gone P1");
  p.done(2);
  EXPECT_EQ(p.next(), "") << "only what was idle then";
}

TEST(Pool, AConnectionBeingClosedStillCounts) {
  Total total(1);
  Clock clock;
  Pool p(total, clock);
  p.ends_at_once = false;
  p.ask("A", "a.test");
  p.turn();
  (void)gnio_pool_opened(p.at(1), 1);
  p.turn();
  p.done(1);
  p.turn();
  p.heard();
  p.ask("B", "b.test");
  p.turn();
  p.turn();
  p.turn();
  EXPECT_EQ(p.heard(), "close P1 room");
  EXPECT_EQ(gnio_pool_total_connections(total.t), 1u);
  EXPECT_EQ(gnio_pool_remove(p.at(1), GNIO_ERR_IO), GNIO_OK);
  EXPECT_EQ(p.next(), "gone P1, open P2 b.test for B");
}

TEST(Pool, RefusesWhatMakesNoSense) {
  GNIO_PoolTotal * t = nullptr;
  EXPECT_EQ(gnio_pool_total_create(nullptr, 0, 1, &t), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_pool_total_create(nullptr, 1, 0, &t), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_pool_total_create(nullptr, 1, 1, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_pool_total_destroy(nullptr), GNIO_OK);
  EXPECT_EQ(gnio_pool_destroy(nullptr), GNIO_OK);
  Total total(10);
  Clock clock;
  Pool p(total, clock);
  EXPECT_EQ(gnio_pool_total_destroy(total.t), GNIO_ERR_REFUSED);
  GNIO_PoolConfig c;
  gnio_pool_config_default(&c);
  GNIO_Pool * made = nullptr;
  EXPECT_EQ(gnio_pool_create(&c, &made), GNIO_ERR_INVALID);
  EXPECT_EQ(made, nullptr);
  p.ask("A");
  p.turn();
  GNIO_PoolPlace * c1 = p.at(1);
  EXPECT_EQ(gnio_pool_release(c1), GNIO_ERR_INVALID) << "not open";
  EXPECT_EQ(gnio_pool_set_room(c1, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_pool_remove(c1, GNIO_OK), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_pool_opened(c1, 1), GNIO_OK);
  EXPECT_EQ(gnio_pool_opened(c1, 1), GNIO_ERR_INVALID) << "twice";
  EXPECT_EQ(gnio_pool_release(c1), GNIO_ERR_INVALID) << "no use to end";
  p.turn();
  EXPECT_EQ(gnio_pool_cancel(nullptr), GNIO_ERR_INVALID);
  p.ask("B", "a.test", GNIO_NEVER, GNIO_ERR_INVALID,
      static_cast<GNIO_PoolUse>(GNIO_POOL_OPEN + 1));
  EXPECT_EQ(gnio_pool_destroy(p.p), GNIO_ERR_REFUSED);
}

// Every allocation refused in turn: the wait hears of it, or the call says so.
TEST(Pool, WithoutMemoryItSaysSo) {
  struct Memory {
    GNIO_Allocator a;
    size_t live = 0;
    size_t seen = 0;
    size_t fail_at = 0;
  } m;
  m.a = *gnio_allocator_default();
  m.a.ctx = &m;
  m.a.malloc_fn = [](void * c, size_t n) -> void * {
    Memory * x = static_cast<Memory *>(c);
    if (x->seen++ == x->fail_at) {
      return nullptr;
    }
    x->live++;
    return std::malloc(n);
  };
  m.a.free_fn = [](void * c, void * p) {
    static_cast<Memory *>(c)->live -= p != nullptr;
    std::free(p);
  };
  size_t failed = 0;
  for (m.fail_at = 0;; m.fail_at++) {
    m.seen = 0;
    GNIO_PoolTotal * t = nullptr;
    GNIO_Pool * p = nullptr;
    int told = 0;
    GNIO_Result r = gnio_pool_total_create(&m.a, 1, 1, &t);
    if (r == GNIO_OK) {
      GNIO_PoolConfig c;
      gnio_pool_config_default(&c);
      c.allocator = &m.a;
      c.total = t;
      c.connect = [](void *, GNIO_PoolPlace *, const GNIO_PoolTarget *, void *) {
        return GNIO_ERR_LIMIT;
      };
      c.close = [](void *, GNIO_PoolPlace *, GNIO_PoolClose) {};
      r = gnio_pool_create(&c, &p);
    }
    if (r == GNIO_OK) {
      const GNIO_PoolTarget target = poolwalk::target(3);
      r = gnio_pool_acquire(
          p, &target, GNIO_NEVER, GNIO_POOL_ANY,
          [](void * u, GNIO_PoolWait *, GNIO_PoolOutcome o, GNIO_PoolPlace * place,
              GNIO_Result why) {
            *static_cast<int *>(u) = o == GNIO_POOL_FAILED ? why : -1;
            EXPECT_EQ(place == nullptr, why == GNIO_ERR_OOM);
          },
          &told, nullptr);
    }
    if (r == GNIO_OK) {
      EXPECT_EQ(gnio_pool_tick(p), GNIO_OK);
      r = static_cast<GNIO_Result>(told);
    }
    if (t) {
      EXPECT_EQ(gnio_pool_total_connections(t), 0u) << m.fail_at;
    }
    EXPECT_EQ(gnio_pool_destroy(p), GNIO_OK) << m.fail_at;
    EXPECT_EQ(gnio_pool_total_destroy(t), GNIO_OK) << m.fail_at;
    EXPECT_EQ(m.live, 0u) << m.fail_at;
    if (m.seen <= m.fail_at) {
      EXPECT_EQ(r, GNIO_ERR_LIMIT) << "nothing was refused, so connect was asked";
      break;
    }
    EXPECT_EQ(r, GNIO_ERR_OOM) << m.fail_at;
    failed++;
  }
  EXPECT_EQ(failed, 5u);
}

TEST(PoolWalk, KeepsItsPromisesAtRandom) {
  static std::string first;
  first.clear();
  std::mt19937 random(20261223);
  for (int run = 0; run < 3000 && first.empty(); run++) {
    std::vector<uint8_t> bytes(2 + random() % 600);
    for (uint8_t & b : bytes) {
      b = static_cast<uint8_t>(random());
    }
    poolwalk::walk(bytes.data(), bytes.size(), [](const char * what) {
      if (first.empty()) {
        first = what;
      }
    });
    EXPECT_EQ(first, "") << "run " << run;
  }
}

// ---- On loops ---------------------------------------------------------------------

namespace {

// Requests that each take a connection for a moment, on one loop.
struct Busy {
  loopfx::Loop loop;
  GNIO_Pool * pool = nullptr;
  std::atomic<int> * places;
  int left;
  int given = 0;
  int wrong = 0;
  bool drained = false;
  std::vector<GNIO_PoolPlace *> opening;
  std::vector<GNIO_PoolPlace *> used;

  Busy(GNIO_PoolTotal * total, std::atomic<int> * n, int requests)
      : places(n), left(requests) {
    GNIO_PoolConfig c;
    gnio_pool_config_default(&c);
    c.loop = loop.gcu;
    c.total = total;
    c.max_per_key = 2;
    c.user = this;
    c.connect = [](void * u, GNIO_PoolPlace * p, const GNIO_PoolTarget *, void *) {
      Busy * b = static_cast<Busy *>(u);
      b->wrong += ++*b->places > 3;
      b->opening.push_back(p);
      return GNIO_OK;
    };
    c.close = [](void * u, GNIO_PoolPlace * p, GNIO_PoolClose) {
      Busy * b = static_cast<Busy *>(u);
      --*b->places;
      std::erase(b->opening, p);
      (void)gnio_pool_remove(p, GNIO_ERR_IO);
    };
    c.on_empty = [](void * u) {
      Busy * b = static_cast<Busy *>(u);
      if (!b->left) {
        b->drained = gnio_pool_destroy(b->pool) == GNIO_OK;
      }
    };
    EXPECT_EQ(gnio_pool_create(&c, &pool), GNIO_OK);
  }

  void ask() {
    const GNIO_PoolTarget t = poolwalk::target(static_cast<size_t>(left) % 3);
    left--;
    EXPECT_EQ(gnio_pool_acquire(
                  pool, &t, GNIO_NEVER, GNIO_POOL_ANY,
                  [](void * u, GNIO_PoolWait *, GNIO_PoolOutcome o,
                      GNIO_PoolPlace * p, GNIO_Result) {
                    Busy * b = static_cast<Busy *>(u);
                    b->wrong += o != GNIO_POOL_READY;
                    b->given++;
                    b->used.push_back(p);
                  },
                  this, nullptr),
        GNIO_OK);
  }

  void run() {
    const int all = left;
    for (int i = 0; i < 8; i++) {
      ask();
    }
    EXPECT_TRUE(loop.until([&] {
      for (GNIO_PoolPlace * p : std::exchange(opening, {})) {
        EXPECT_EQ(gnio_pool_opened(p, 1), GNIO_OK);
      }
      for (GNIO_PoolPlace * p : std::exchange(used, {})) {
        EXPECT_EQ(gnio_pool_set_room(p, 1), GNIO_OK);
        EXPECT_EQ(gnio_pool_release(p), GNIO_OK);
        if (left) {
          ask();
        }
      }
      return given == all && used.empty();
    }));
    EXPECT_EQ(gnio_pool_drain(pool), GNIO_OK);
    EXPECT_TRUE(loop.until([&] { return drained; }));
    loop.destroy();
  }
};

} // namespace

TEST(PoolLoop, ClosesAnIdleConnectionByItsTimer) {
  Total total(1);
  loopfx::Loop loop;
  struct Seen {
    GNIO_PoolPlace * place = nullptr;
    int given = 0;
    int closed = 0;
  } seen;
  GNIO_PoolConfig c;
  gnio_pool_config_default(&c);
  c.loop = loop.gcu;
  c.total = total.t;
  c.idle_ms = 30;
  c.max_per_key = 1;
  c.user = &seen;
  c.connect = [](void * u, GNIO_PoolPlace * p, const GNIO_PoolTarget *, void *) {
    static_cast<Seen *>(u)->place = p;
    return gnio_pool_opened(p, 1);
  };
  c.close = [](void * u, GNIO_PoolPlace * p, GNIO_PoolClose why) {
    static_cast<Seen *>(u)->closed += why == GNIO_POOL_CLOSE_IDLE;
    (void)gnio_pool_remove(p, GNIO_ERR_IO);
  };
  GNIO_Pool * p = nullptr;
  ASSERT_EQ(gnio_pool_create(&c, &p), GNIO_OK);
  const GNIO_PoolTarget t = poolwalk::target(0);
  for (int i = 0; i < 2; i++) {
    ASSERT_EQ(gnio_pool_acquire(
                  p, &t, 60000, GNIO_POOL_ANY,
                  [](void * u, GNIO_PoolWait *, GNIO_PoolOutcome, GNIO_PoolPlace *,
                      GNIO_Result) { static_cast<Seen *>(u)->given++; },
                  &seen, nullptr),
        GNIO_OK);
  }
  EXPECT_EQ(seen.given, 0);
  ASSERT_TRUE(loop.until([&] { return seen.given == 1; }));
  EXPECT_EQ(gnio_pool_tick(p), GNIO_ERR_INVALID) << "it has a loop";
  // The second waits a minute at most, and the timer is set for that. The connection
  // takes no more uses, so it is idle beside the wait, and the timer has to be set
  // to the earlier time.
  EXPECT_EQ(gnio_pool_release(seen.place), GNIO_OK);
  EXPECT_TRUE(loop.until([&] { return seen.closed == 1 && seen.given == 2; }));
  EXPECT_EQ(gnio_pool_release(seen.place), GNIO_OK);
  EXPECT_TRUE(loop.until([&] { return seen.closed == 2; }));
  EXPECT_EQ(gnio_pool_destroy(p), GNIO_OK);
}

// Whoever waits is told, what is open is closed, and the pool goes with the last of it.
TEST(PoolLoop, DrainsWhenItsLoopIsDestroyed) {
  Total total(2);
  loopfx::Loop loop;
  struct Seen {
    GNIO_Pool * pool = nullptr;
    GNIO_PoolPlace * place = nullptr;
    std::string said;
  } seen;
  GNIO_PoolConfig c;
  gnio_pool_config_default(&c);
  c.loop = loop.gcu;
  c.total = total.t;
  c.idle_ms = GNIO_NEVER;
  c.max_per_key = 1;
  c.user = &seen;
  c.connect = [](void * u, GNIO_PoolPlace * p, const GNIO_PoolTarget *, void *) {
    static_cast<Seen *>(u)->place = p;
    return gnio_pool_opened(p, 1);
  };
  c.close = [](void * u, GNIO_PoolPlace *, GNIO_PoolClose why) {
    static_cast<Seen *>(u)->said += why == GNIO_POOL_CLOSE_DRAINED ? "close " : "? ";
  };
  c.gone = [](void * u, GNIO_PoolPlace *) { static_cast<Seen *>(u)->said += "gone "; };
  c.on_empty = [](void * u) {
    Seen * s = static_cast<Seen *>(u);
    s->said += gnio_pool_destroy(s->pool) == GNIO_OK ? "destroyed" : "refused";
  };
  const auto told = [](void * u, GNIO_PoolWait *, GNIO_PoolOutcome o, GNIO_PoolPlace *,
                        GNIO_Result) {
    static_cast<Seen *>(u)->said += o == GNIO_POOL_READY ? "ready "
        : o == GNIO_POOL_DRAINING                       ? "drained "
                                                        : "? ";
  };
  const GNIO_PoolTarget t = poolwalk::target(0);
  ASSERT_EQ(gnio_pool_create(&c, &seen.pool), GNIO_OK);
  ASSERT_EQ(gnio_pool_acquire(
                seen.pool, &t, GNIO_NEVER, GNIO_POOL_ANY, told, &seen, nullptr),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return seen.said == "ready "; }));
  // One wait that has had its turn, and one place in use: nothing is due, ever.
  ASSERT_EQ(gnio_pool_acquire(
                seen.pool, &t, GNIO_NEVER, GNIO_POOL_ANY, told, &seen, nullptr),
      GNIO_OK);
  GNIO_PoolStats stats;
  int turns = 0;
  ASSERT_TRUE(loop.until([&] { return ++turns > 3; }));
  ASSERT_EQ(gnio_pool_stats(seen.pool, &stats), GNIO_OK);
  ASSERT_EQ(stats.waiting, 1u);
  seen.said.clear();
  loop.destroy();
  ASSERT_EQ(seen.said, "drained ");
  EXPECT_EQ(gnio_pool_acquire(
                seen.pool, &t, GNIO_NEVER, GNIO_POOL_ANY, told, &seen, nullptr),
      GNIO_ERR_REFUSED);
  EXPECT_EQ(gnio_pool_release(seen.place), GNIO_OK);
  EXPECT_EQ(seen.said, "drained close ");
  EXPECT_EQ(gnio_pool_remove(seen.place, GNIO_ERR_IO), GNIO_OK);
  EXPECT_EQ(seen.said, "drained close gone destroyed");
  EXPECT_EQ(gnio_pool_total_connections(total.t), 0u);
}

// Two loops on two threads, with fewer connections between them than either could
// use: each gets its turns, and the total is never passed.
TEST(PoolLoop, PoolsOnTwoThreadsShareATotal) {
  Total total(3);
  std::atomic<int> places{0};
  int given[2] = {};
  int wrong[2] = {};
  std::vector<std::thread> threads;
  for (int i = 0; i < 2; i++) {
    threads.emplace_back([&, i] {
      Busy b(total.t, &places, 400);
      b.run();
      given[i] = b.given;
      wrong[i] = b.wrong;
    });
  }
  for (std::thread & t : threads) {
    t.join();
  }
  EXPECT_EQ(given[0], 400);
  EXPECT_EQ(given[1], 400);
  EXPECT_EQ(wrong[0] + wrong[1], 0);
  EXPECT_EQ(places, 0);
  EXPECT_EQ(gnio_pool_total_connections(total.t), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
