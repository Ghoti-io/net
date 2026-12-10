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

// Deadlines are on the monotonic clock. The wall clock jumping an hour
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

// A protocol that re-arms its deadline for "now" from on_timeout is told
// again at the next call, not again within this one: one call that re-fired
// it forever would never return. The handler stops re-arming after a bound,
// so a connection that does spin fails this test instead of hanging it.
TEST(Deadline, ReArmedForNowFiresOncePerCall) {
  struct Rearm : Recorder {
    int fired = 0;
  } t;
  Net n;
  GNIO_ConnHandler h = Recorder::handler();
  h.on_timeout = [](GNIO_Conn * conn, void * ctx, GNIO_Timeout) {
    Rearm * self = static_cast<Rearm *>(static_cast<Recorder *>(ctx));
    if (++self->fired < 100) {
      gnio_conn_set_deadline(conn, gnio_conn_now_ms(conn));
    }
  };
  ASSERT_EQ(n.open(h, static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now()), GNIO_OK);
  ASSERT_EQ(gnio_conn_tick(n.conn), GNIO_OK);
  EXPECT_EQ(t.fired, 1);
  ASSERT_EQ(gnio_conn_tick(n.conn), GNIO_OK);
  EXPECT_EQ(t.fired, 2);
  // The script gives each instant one tick, so it reaches its target.
  ASSERT_EQ(gnio_script_advance(n.script, 10), GNIO_OK);
  n.run();
  EXPECT_EQ(t.fired, 2 + 11);
}

TEST(ReadProgress, AWindowWithNoMinimumIsRefused) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 0, 0);
  EXPECT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_ERR_INVALID);
  GNIO_Progress stall_only = rule(0, 0, 0, 1000);
  EXPECT_EQ(gnio_conn_set_read_progress(n.conn, &stall_only), GNIO_OK);
}

// Bytes moved in the very call that makes a rule run are counted in its
// first window. Three ways a call does that: bytes already waiting when the
// connection starts, held and fresh bytes on resume, and output the
// transport takes in part during the write that queued it.
TEST(ReadProgress, BytesWaitingAtStartCountInTheFirstWindow) {
  Timed t;
  Net n;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  uint64_t t0 = n.now();
  GNIO_Progress p = rule(0, 1000, 5, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  n.send("0123456789");
  n.run(); // nothing happens before start
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(t.data, "0123456789");
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_READ_RATE);
  EXPECT_EQ(t.fired[0].second, t0 + 2000) << "the first window had 10 bytes";
}

TEST(ReadProgress, FreshBytesReadOnResumeCountInTheNewWindow) {
  Timed t;
  Net n;
  n.limits.hold_bytes = 4;
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 10, 0);
  ASSERT_EQ(gnio_conn_set_read_progress(n.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("abcd");       // held
  n.send("0123456789"); // waiting behind the full holding buffer
  n.run();
  ASSERT_EQ(gnio_conn_held(n.conn), 4u);
  uint64_t resumed = n.now();
  ASSERT_EQ(gnio_conn_resume_read(n.conn), GNIO_OK);
  ASSERT_EQ(t.data, "abcd0123456789");
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].second, resumed + 2000)
      << "the 10 fresh bytes fill the first window after resuming";
}

TEST(WriteProgress, BytesTakenByTheWriteThatQueuedThemCount) {
  Timed t;
  Net n(10);
  ASSERT_EQ(n.open(t.handler(), static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 5, 0);
  ASSERT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_OK);
  uint64_t t0 = n.now();
  std::string out(100, 'w');
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>(out.data()), out.size()), GNIO_OK);
  ASSERT_EQ(n.received().size(), 10u);
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].first, GNIO_TIMEOUT_WRITE_RATE);
  EXPECT_EQ(t.fired[0].second, t0 + 2000) << "the first window had 10 bytes";
}

// Once every byte is taken the write rule is suspended, and output written
// after that - here by on_drain, in the same call - starts a new window,
// rather than continuing the one the drained bytes were counted in.
TEST(WriteProgress, OutputWrittenFromOnDrainStartsANewWindow) {
  struct Refill : Timed {
    bool refilled = false;
  } t;
  Net n(10);
  GNIO_ConnHandler h = t.handler();
  h.on_drain = [](GNIO_Conn * conn, void * ctx) {
    Refill * self = static_cast<Refill *>(static_cast<Recorder *>(ctx));
    if (!self->refilled) {
      self->refilled = true;
      gnio_conn_write(conn, reinterpret_cast<const uint8_t *>("later"), 5);
    }
  };
  ASSERT_EQ(n.open(h, static_cast<Recorder *>(&t)), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  GNIO_Progress p = rule(0, 1000, 10, 0);
  ASSERT_EQ(gnio_conn_set_write_progress(n.conn, &p), GNIO_OK);
  uint64_t t0 = n.now();
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>("0123456789"), 10), GNIO_OK);
  ASSERT_TRUE(t.refilled);
  ASSERT_EQ(gnio_conn_output_buffered(n.conn), 5u);
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  n.run();
  ASSERT_EQ(t.fired.size(), 1u);
  EXPECT_EQ(t.fired[0].second, t0 + 1000)
      << "the window the refill started took nothing";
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
