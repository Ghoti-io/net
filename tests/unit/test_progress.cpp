/**
 * @file
 *
 * A connection's deadline and its read and write progress rates, under the
 * virtual clock.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "net_fixture.h"

#include <set>
#include <string>
#include <vector>

namespace {

// Records each timeout with the monotonic time it was reported at. The
// context handed to the connection is the Recorder base, which the recorded
// callbacks expect.
struct Timed : Recorder {
  std::vector<std::pair<GNIO_Timeout, uint64_t>> fired;
  bool close_on_timeout = false;

  GNIO_ConnHandler handler() {
    GNIO_ConnHandler h = Recorder::handler();
    h.on_timeout = [](GNIO_Conn * conn, void * ctx, GNIO_Timeout which) {
      Timed * t = static_cast<Timed *>(static_cast<Recorder *>(ctx));
      t->note(std::string("timeout:") + gnio_timeout_string(which));
      t->fired.emplace_back(which, gnio_conn_now_ms(conn));
      if (t->close_on_timeout) {
        gnio_conn_close(conn, GNIO_END_DEADLINE);
      }
    };
    return h;
  }
};

GNIO_Progress rule(uint64_t grace, uint64_t window, uint64_t min_bytes,
    uint64_t stall) {
  GNIO_Progress p;
  p.grace_ms = grace;
  p.window_ms = window;
  p.min_bytes = min_bytes;
  p.stall_ms = stall;
  return p;
}

} // namespace

TEST(Deadline, FiresAtItsTimeAndNotBefore) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  uint64_t t0 = n.now();
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, t0 + 3000), GNIO_OK);
  EXPECT_EQ(gnio_conn_deadline(n.conn), t0 + 3000);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), t0 + 3000);
  ASSERT_EQ(gnio_script_advance(n.script, 10000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_DEADLINE);
  // Fired at 3 s, inside the 10 s step, not at its end.
  EXPECT_EQ(t.fired[0].second, t0 + 3000);
  EXPECT_EQ(gnio_conn_deadline(n.conn), GNIO_NEVER);
  EXPECT_EQ(gnio_conn_end_reason(n.conn), GNIO_END_OPEN);
}

// E48: deadlines are on the monotonic clock. The wall clock jumping an hour
// forward - a clock being set - fires nothing, and jumping it back delays
// nothing.
TEST(Deadline, IsKeptOnTheMonotonicClockNotTheWallClock) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  uint64_t t0 = n.now();
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, t0 + 5000), GNIO_OK);
  ASSERT_EQ(gnio_script_call(n.script, [](void * ctx) {
    gnio_virtual_clock_set_unix(static_cast<Net *>(ctx)->vc,
        1700000000 + 3600);
  }, &n), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 4999), GNIO_OK);
  n.run();
  EXPECT_TRUE(t.fired.empty());
  ASSERT_EQ(gnio_script_call(n.script, [](void * ctx) {
    gnio_virtual_clock_set_unix(static_cast<Net *>(ctx)->vc, 1600000000);
  }, &n), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].second, t0 + 5000);
}

TEST(Deadline, WithNoTimeoutHandlerTheConnectionEndsWithTheReason) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() + 100), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 100), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_DEADLINE);
  EXPECT_TRUE(gnio_script_closed(n.script));
}

TEST(Deadline, ClearingItAndSettingNeverBothDisarmIt) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() + 100), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, GNIO_NEVER), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), GNIO_NEVER);
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  n.run();
  EXPECT_TRUE(t.fired.empty());
}

TEST(Deadline, ADeadlineAlreadyPastFiresAtTheNextTick) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() - 1), GNIO_OK);
  ASSERT_EQ(gnio_conn_tick(n.conn), GNIO_OK);
  ASSERT_EQ(t.fired.size(), 1u);
}

// The progress window runs from the window's start, never from the last
// byte: a peer that trickles one byte every 5 s against a 10 s window that
// asks for 100 bytes is caught at the window's end, however recently its
// last byte came.
TEST(ReadProgress, TheRateIsMeasuredOverAWindowFromItsStart) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  uint64_t t0 = n.now();
  GNIO_Progress p = rule(0, 10000, 100, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  for (int i = 0; i < 6; i++) {
    ASSERT_EQ(gnio_script_advance(n.script, 4999), GNIO_OK);
    n.send("x");
    ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  }
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_READ_RATE);
  EXPECT_EQ(t.fired[0].second, t0 + 10000);
}

TEST(ReadProgress, APeerAtTheRateIsNeverCaught) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 10000, 100, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  // 50 bytes at the start of each 5 s: 100 in every 10 s window.
  for (int i = 0; i < 12; i++) {
    n.send(std::string(50, 'y'));
    ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  }
  n.run();
  EXPECT_TRUE(t.fired.empty());
}

TEST(ReadProgress, NothingIsAskedDuringTheGrace) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  uint64_t t0 = n.now();
  GNIO_Progress p = rule(10000, 10000, 1024, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  // Bytes during the grace do not count toward the first window.
  n.send(std::string(2000, 'g'));
  ASSERT_EQ(gnio_script_advance(n.script, 30000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_READ_RATE);
  EXPECT_EQ(t.fired[0].second, t0 + 20000);
}

TEST(ReadProgress, AStallIsMeasuredFromTheLastByte) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 0, 0, 30000);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 20000), GNIO_OK);
  n.send("a");
  ASSERT_EQ(gnio_script_advance(n.script, 40000), GNIO_OK);
  uint64_t t0 = n.now();
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_READ_STALL);
  EXPECT_EQ(t.fired[0].second, t0 + 50000);
}

// The read rate measures the peer, so it is not running while the protocol
// itself has paused reading; on resume a new window starts.
TEST(ReadProgress, IsSuspendedWhileTheProtocolHasPausedReading) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 10, 2000);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 60000), GNIO_OK);
  n.run();
  EXPECT_TRUE(t.fired.empty());
  uint64_t resumed = n.now();
  ASSERT_EQ(gnio_conn_resume_read(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_READ_RATE);
  EXPECT_EQ(t.fired[0].second, resumed + 1000);
}

// A timeout fires once: a protocol that only notes it is not told again
// until it sets a rule again.
TEST(ReadProgress, ARuleFiresOnceAndIsSetAgainToRearm) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 10, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 10000), GNIO_OK);
  n.run();
  EXPECT_EQ(t.fired.size(), 1u);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  n.run();
  EXPECT_EQ(t.fired.size(), 2u);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, nullptr), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 10000), GNIO_OK);
  n.run();
  EXPECT_EQ(t.fired.size(), 2u);
}

TEST(ReadProgress, ARuleWithNeitherWindowNorStallIsRefused) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  GNIO_Progress p = rule(0, 0, 100, 0);
  EXPECT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_ERR_INVALID);
}

// A peer that does not read: the write rate counts what the transport takes,
// and runs only while there is output waiting.
TEST(WriteProgress, APeerThatDoesNotReadIsCaught) {
  Timed t;
  Net n(0);
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 1, 0);
  ASSERT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  EXPECT_TRUE(t.fired.empty()) << "no output, nothing to measure";
  uint64_t t0 = n.now();
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>("abc"), 3), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_WRITE_RATE);
  EXPECT_EQ(t.fired[0].second, t0 + 1000);
}

TEST(WriteProgress, APeerThatReadsSteadilyIsNotCaught) {
  Timed t;
  Net n(0);
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 100, 1500);
  ASSERT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_OK);
  std::string big(5000, 'w');
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>(big.data()), big.size()), GNIO_OK);
  for (int i = 0; i < 20; i++) {
    ASSERT_EQ(gnio_script_advance(n.script, 500), GNIO_OK);
    ASSERT_EQ(gnio_script_peer_read(n.script, 125), GNIO_OK);
  }
  n.run();
  EXPECT_TRUE(t.fired.empty());
  EXPECT_EQ(n.received().size(), 2500u);
}

TEST(WriteProgress, AStallWithOutputWaitingIsCaught) {
  Recorder r;
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 0, 0, 2000);
  ASSERT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>("abc"), 3), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 1), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1999), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_OPEN);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_WRITE_STALL);
}

// One wakeup per connection: the earliest of the deadline and both rates.
TEST(Wakeup, IsTheEarliestOfTheDeadlineAndTheRates) {
  Timed t;
  Net n(0);
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  uint64_t t0 = n.now();
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), GNIO_NEVER);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, t0 + 9000), GNIO_OK);
  GNIO_Progress rd = rule(0, 7000, 1, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &rd), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), t0 + 7000);
  GNIO_Progress wr = rule(0, 0, 0, 3000);
  ASSERT_EQ(gnio_conn_set_write_progress(n.conn, &wr), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), t0 + 7000) << "no output waiting";
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>("x"), 1), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), t0 + 3000);
}

TEST(Wakeup, AnEndedConnectionWantsNone) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() + 10), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(n.conn, GNIO_END_LOCAL), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), GNIO_NEVER);
  EXPECT_EQ(gnio_conn_tick(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_set_deadline(n.conn, 5), GNIO_ERR_INVALID);
}

TEST(Timeout, EveryKindHasItsOwnName) {
  std::set<std::string> seen;
  for (int i = 0; i < GNIO_TIMEOUT_COUNT; i++) {
    std::string s = gnio_timeout_string(static_cast<GNIO_Timeout>(i));
    EXPECT_NE(s, "unknown") << i;
    EXPECT_TRUE(seen.insert(s).second) << s;
  }
  EXPECT_STREQ(gnio_timeout_string(GNIO_TIMEOUT_COUNT), "unknown");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
