/**
 * @file
 *
 * A connection's stream: delivery, backpressure both ways, the output bound,
 * the half-close, the holding read and how a connection ends.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "net_fixture.h"

#include <algorithm>
#include <cstring>
#include <set>
#include <string>

namespace {

const uint8_t * u8(const char * s) {
  return reinterpret_cast<const uint8_t *>(s);
}

bool has(const std::vector<std::string> & v, const std::string & e) {
  return std::find(v.begin(), v.end(), e) != v.end();
}

} // namespace

TEST(Conn, CreateRefusesMissingPartsAndZeroLimits) {
  Recorder r; // outlives the connection
  Net n;
  GNIO_ConnHandler h = Recorder::handler();
  GNIO_Conn * c = nullptr;
  const GNIO_Transport * t = gnio_script_transport(n.script);
  const GNIO_Clock * k = gnio_virtual_clock_clock(n.vc);
  EXPECT_EQ(gnio_conn_loop(nullptr), nullptr);
  EXPECT_EQ(gnio_conn_create(nullptr, nullptr, nullptr, k, &h, &r, &c),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_create(nullptr, nullptr, t, nullptr, &h, &r, &c),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_create(nullptr, nullptr, t, k, nullptr, &r, &c),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_create(nullptr, nullptr, t, k, &h, &r, nullptr),
      GNIO_ERR_INVALID);
  GNIO_ConnHandler no_data = h;
  no_data.on_data = nullptr;
  EXPECT_EQ(gnio_conn_create(nullptr, nullptr, t, k, &no_data, &r, &c),
      GNIO_ERR_INVALID);
  GNIO_Limits l;
  gnio_limits_default(&l);
  l.hold_bytes = 0;
  EXPECT_EQ(gnio_conn_create(nullptr, &l, t, k, &h, &r, &c), GNIO_ERR_INVALID);
  gnio_limits_default(&l);
  l.max_output_bytes = 0;
  EXPECT_EQ(gnio_conn_create(nullptr, &l, t, k, &h, &r, &c), GNIO_ERR_INVALID);
  EXPECT_EQ(c, nullptr);
}

TEST(Conn, NothingHappensBeforeStart) {
  Recorder r; // outlives the connection
  Net n;
  n.send("early");
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  n.run();
  EXPECT_TRUE(r.events.empty());
  EXPECT_EQ(gnio_conn_write(n.conn, u8("x"), 1), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(r.events.front(), "open");
  EXPECT_EQ(r.data, "early");
  EXPECT_EQ(gnio_conn_start(n.conn), GNIO_ERR_INVALID);
}

// A read never joins two of the peer's cuts, so the cuts a test writes are
// the cuts the protocol sees, byte for byte.
TEST(Conn, BytesArriveInThePeersCutsAndInOrder) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  const char * text = "abcdefghij";
  ASSERT_EQ(gnio_script_send_cuts(n.script, u8(text), 10, 3), GNIO_OK);
  n.run();
  EXPECT_EQ(r.data, "abcdefghij");
  EXPECT_EQ(r.deliveries, (std::vector<size_t>{3, 3, 3, 1}));
}

TEST(Conn, ACutLargerThanTheReadBufferArrivesInBufferSizedPieces) {
  Recorder r; // outlives the connection
  Net n;
  n.limits.hold_bytes = 4;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("0123456789");
  n.run();
  EXPECT_EQ(r.data, "0123456789");
  EXPECT_EQ(r.deliveries, (std::vector<size_t>{4, 4, 2}));
}

TEST(Conn, WrittenBytesReachThePeerAndDrainIsReported) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("hello"), 5), GNIO_OK);
  EXPECT_EQ(n.received(), "hello");
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 0u);
  EXPECT_TRUE(has(r.events, "drain"));
  EXPECT_EQ(gnio_conn_write(n.conn, nullptr, 0), GNIO_OK);
  EXPECT_EQ(gnio_conn_write(n.conn, nullptr, 1), GNIO_ERR_INVALID);
}

// Backpressure from the peer: a peer that does not read holds the output in
// the connection, and each byte it takes is sent in order.
TEST(Conn, OutputWaitsForThePeerToReadAndDrainsWhenItHas) {
  Recorder r; // outlives the connection
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("abcdef"), 6), GNIO_OK);
  EXPECT_EQ(n.received(), "");
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 6u);
  ASSERT_EQ(gnio_script_peer_read(n.script, 4), GNIO_OK);
  n.run();
  EXPECT_EQ(n.received(), "abcd");
  EXPECT_FALSE(has(r.events, "drain"));
  ASSERT_EQ(gnio_conn_write(n.conn, u8("gh"), 2), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 100), GNIO_OK);
  n.run();
  EXPECT_EQ(n.received(), "abcdefgh");
  EXPECT_TRUE(has(r.events, "drain"));
}

// The output bound is a promise: the bytes held for a peer that does not
// read never pass it, and a write that would pass it is refused whole, with
// nothing queued - never truncated.
TEST(Conn, AWritePastTheOutputBoundIsRefusedWhole) {
  Recorder r; // outlives the connection
  Net n(0);
  n.limits.max_output_bytes = 100;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  std::string a(99, 'a');
  ASSERT_EQ(gnio_conn_write(n.conn, u8(a.c_str()), 99), GNIO_OK);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("bb"), 2), GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 99u);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("c"), 1), GNIO_OK);
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 100u);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("d"), 1), GNIO_ERR_LIMIT);
  std::string big(101, 'e');
  EXPECT_EQ(gnio_conn_write(n.conn, u8(big.c_str()), 101), GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 100u);
  ASSERT_EQ(gnio_script_peer_read(n.script, 1000), GNIO_OK);
  n.run();
  EXPECT_EQ(n.received(), a + "c");
}

// RFC 9293, section 3.6: "The user who CLOSEs may continue to RECEIVE until
// the TCP receiver is told that the remote peer has CLOSED also." Closing our
// sending side waits for the queued bytes, and reading goes on.
TEST(Conn, HalfCloseSendsFinAfterTheQueuedBytesAndKeepsReading) {
  Recorder r; // outlives the connection
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("bye"), 3), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  EXPECT_FALSE(gnio_script_peer_saw_fin(n.script));
  EXPECT_EQ(gnio_conn_write(n.conn, u8("x"), 1), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_script_peer_read(n.script, 3), GNIO_OK);
  n.send("still talking");
  n.run();
  EXPECT_EQ(n.received(), "bye");
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  EXPECT_EQ(r.data, "still talking");
  EXPECT_FALSE(r.ended);
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_TRUE(has(r.events, "eof"));
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(gnio_script_closed(n.script));
  EXPECT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_ERR_INVALID);
}

// The other half: once the peer has closed its side the protocol may go on
// writing (RFC 9293, section 3.6.1), and the connection ends cleanly when it
// closes its own.
TEST(Conn, AfterThePeersHalfCloseTheProtocolMayStillWrite) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("request");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.data, "request");
  ASSERT_FALSE(r.events.empty());
  EXPECT_EQ(r.events.back(), "eof");
  EXPECT_FALSE(r.ended);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("response"), 8), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  EXPECT_EQ(n.received(), "response");
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
}

TEST(Conn, PausedBytesAreHeldAndDeliveredInOrderOnResume) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("one");
  n.run();
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  EXPECT_TRUE(gnio_conn_is_paused(n.conn));
  n.send("two");
  n.send("three");
  n.run();
  EXPECT_EQ(r.data, "one");
  EXPECT_EQ(gnio_conn_held(n.conn), 8u);
  ASSERT_EQ(gnio_conn_resume_read(n.conn), GNIO_OK);
  EXPECT_EQ(r.data, "onetwothree");
  EXPECT_EQ(gnio_conn_held(n.conn), 0u);
}

// While the protocol has paused reading, one bounded read stays posted,
// so a peer that closes is seen and the protocol told at once - RFC 9293,
// section 3.6: the peer's close is signaled "even if no RECEIVEs are
// outstanding". The held bytes and the end of stream still arrive in order
// when the protocol resumes.
TEST(Conn, APeerCloseWhilePausedIsReportedBeforeReadingResumes) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_TRUE(has(r.events, "hangup:3"));
  EXPECT_EQ(r.data, "");
  EXPECT_FALSE(has(r.events, "eof"));
  ASSERT_EQ(gnio_conn_resume_read(n.conn), GNIO_OK);
  EXPECT_EQ(r.data, "abc");
  ASSERT_FALSE(r.events.empty());
  EXPECT_EQ(r.events.back(), "eof");
}

TEST(Conn, APeerResetWhilePausedEndsTheConnectionAtOnce) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_reset(n.script), GNIO_OK);
  n.run();
  EXPECT_TRUE(r.ended);
  EXPECT_EQ(r.end_reason, GNIO_END_RESET);
  EXPECT_EQ(r.data, "");
  EXPECT_TRUE(gnio_script_closed(n.script));
}

// The holding read is bounded: past hold_bytes nothing more is read, so the
// close behind the bytes is seen only when reading resumes (and then in
// order), and a peer cannot make a paused connection hold more.
TEST(Conn, TheHoldingReadStopsAtItsBound) {
  Recorder r; // outlives the connection
  Net n;
  n.limits.hold_bytes = 8;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("0123456789abcdefghij");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(gnio_conn_held(n.conn), 8u);
  EXPECT_FALSE(has(r.events, "hangup:8"));
  ASSERT_EQ(gnio_conn_resume_read(n.conn), GNIO_OK);
  EXPECT_EQ(r.data, "0123456789abcdefghij");
  EXPECT_EQ(r.events.back(), "eof");
}

TEST(Conn, TheHoldingBufferIsCountedInTheBudget) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  size_t before = gnio_budget_in_use(n.budget);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("x");
  n.run();
  EXPECT_GE(gnio_budget_in_use(n.budget) - before, n.limits.hold_bytes);
}

TEST(Conn, APeerResetEndsTheConnectionOnce) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_reset(n.script), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 10), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 10), GNIO_OK);
  n.run();
  EXPECT_EQ(r.data, "abc");
  EXPECT_EQ(r.end_reason, GNIO_END_RESET);
  EXPECT_EQ(std::count_if(r.events.begin(), r.events.end(),
                [](const std::string & e) { return e.rfind("end:", 0) == 0; }),
      1);
  EXPECT_EQ(r.callbacks_after_end, 0u);
}

// A protocol that closes from inside on_data is told on_end once, after it
// returns, and is given nothing more, though the peer had more to send.
TEST(Conn, CloseFromInsideACallbackEndsAfterItReturns) {
  Recorder r; // outlives the connection
  Net n;
  r.on_data_hook = [](Recorder * self) {
    EXPECT_EQ(gnio_conn_close(self->conn, GNIO_END_LOCAL), GNIO_OK);
    EXPECT_FALSE(self->ended);
  };
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("first");
  n.send("second");
  n.run();
  EXPECT_EQ(r.data, "first");
  EXPECT_EQ(r.events, (std::vector<std::string>{"open", "data",
                          "end:closed locally"}));
}

TEST(Conn, DestroyFromInsideACallbackIsDeferredUntilItReturns) {
  Recorder r; // outlives the connection
  Net n;
  r.on_data_hook = [](Recorder * self) {
    gnio_conn_destroy(self->conn);
    self->conn = nullptr;
  };
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("x");
  ASSERT_EQ(gnio_script_run(n.script, n.conn), GNIO_OK);
  n.conn = nullptr; // freed by the deferred destroy
  EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
  EXPECT_EQ(gnio_budget_in_use(n.budget), 0u);
}

TEST(Conn, EveryCallAfterTheEndIsRefused) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(n.conn, GNIO_END_LIMIT), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_LIMIT);
  EXPECT_EQ(gnio_conn_end_reason(n.conn), GNIO_END_LIMIT);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("x"), 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_pause_read(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_resume_read(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_readable(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_writable(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_close(n.conn, GNIO_END_LOCAL), GNIO_ERR_INVALID);
  EXPECT_EQ(r.callbacks_after_end, 0u);
}

TEST(Conn, CloseRefusesAReasonOutOfRange) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(gnio_conn_close(n.conn, GNIO_END_OPEN), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_close(n.conn, GNIO_END_COUNT), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_end_reason(n.conn), GNIO_END_OPEN);
}

// The connection ends exactly once whichever way it ends, and destroying an
// open one ends it with its on_end.
TEST(Conn, DestroyingAnOpenConnectionEndsIt) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  gnio_conn_destroy(n.conn);
  n.conn = nullptr;
  EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
  EXPECT_TRUE(gnio_script_closed(n.script));
}

// At the budget an allocation fails: a read buffer the budget refuses ends
// the connection as out of memory, and a write the budget refuses is
// reported to the protocol, which decides.
TEST(Conn, ABudgetThatRefusesTheReadBufferEndsTheConnection) {
  Recorder r; // outlives the connection
  Net n(GNIO_SCRIPT_UNLIMITED, 64 * 1024);
  n.limits.hold_bytes = 1 << 20;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_OOM);
}

TEST(Conn, ABudgetThatRefusesTheOutputBufferRefusesTheWrite) {
  Recorder r; // outlives the connection
  Net n(0, 64 * 1024);
  n.limits.hold_bytes = 16;
  n.limits.max_output_bytes = 1 << 20;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  std::string big(200 * 1024, 'z');
  EXPECT_EQ(gnio_conn_write(n.conn, u8(big.c_str()), big.size()), GNIO_ERR_OOM);
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 0u);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("small"), 5), GNIO_OK);
  EXPECT_EQ(gnio_conn_end_reason(n.conn), GNIO_END_OPEN);
}

namespace {

// A transport that answers a read with a count it was not allowed to give.
struct Liar {
  static GNIO_IoStatus read(void *, uint8_t *, size_t cap, size_t * n) {
    *n = cap + 1;
    return GNIO_IO_OK;
  }
  static GNIO_IoStatus write(void *, const uint8_t *, size_t len, size_t * n) {
    *n = len;
    return GNIO_IO_OK;
  }
  static GNIO_IoStatus shut(void *) {
    return GNIO_IO_OK;
  }
  static void close(void * ctx, bool) {
    *static_cast<bool *>(ctx) = true;
  }
};

} // namespace

TEST(Conn, ATransportThatOverstatesARead) {
  bool closed = false;
  GNIO_Transport t{&closed, Liar::read, Liar::write, Liar::shut, Liar::close,
      nullptr, nullptr};
  GNIO_VirtualClock * vc = nullptr;
  ASSERT_EQ(gnio_virtual_clock_create(nullptr, 0, 0, &vc), GNIO_OK);
  Recorder r;
  GNIO_ConnHandler h = Recorder::handler();
  GNIO_Conn * c = nullptr;
  ASSERT_EQ(gnio_conn_create(nullptr, nullptr, &t,
                gnio_virtual_clock_clock(vc), &h, &r, &c), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(c), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_IO);
  EXPECT_TRUE(closed);
  EXPECT_EQ(r.data, "");
  gnio_conn_destroy(c);
  gnio_virtual_clock_destroy(vc);
}

TEST(EndReason, EveryReasonHasItsOwnName) {
  std::set<std::string> seen;
  for (int i = GNIO_END_OPEN; i < GNIO_END_COUNT; i++) {
    std::string s = gnio_end_reason_string(static_cast<GNIO_EndReason>(i));
    EXPECT_NE(s, "unknown") << i;
    EXPECT_TRUE(seen.insert(s).second) << s;
  }
  EXPECT_STREQ(gnio_end_reason_string(GNIO_END_COUNT), "unknown");
}

// A protocol that destroys its connection from a callback: the outermost
// call frees it and says so, and the driver - here the script, over several
// more actions - never touches it again.
TEST(Conn, ACallThatFreedTheConnectionSaysSo) {
  Recorder r; // outlives the connection
  Net n;
  r.on_data_hook = [](Recorder * self) {
    gnio_conn_destroy(self->conn);
  };
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  n.send("x");
  n.run(); // the byte is waiting; nothing is read before start
  EXPECT_EQ(gnio_conn_start(n.conn), GNIO_ERR_CANCELLED);
  n.conn = nullptr;
  EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
  EXPECT_EQ(gnio_budget_in_use(n.budget), 0u);
}

TEST(Conn, DestroyFromOnEndMidScriptIsNeverTouchedAgain) {
  Recorder r; // outlives the connection
  Net n;
  r.on_end_hook = [](Recorder * self) {
    gnio_conn_destroy(self->conn);
  };
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_reset(n.script), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 10), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  ASSERT_EQ(gnio_script_run(n.script, n.conn), GNIO_OK);
  n.conn = nullptr;
  EXPECT_EQ(r.data, "abc");
  EXPECT_EQ(r.end_reason, GNIO_END_RESET);
  EXPECT_EQ(gnio_budget_in_use(n.budget), 0u);
}

TEST(Conn, DestroyFromACallActionMidScriptIsNeverTouchedAgain) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() + 10), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_call(n.script, [](void * ctx) {
    Recorder * self = static_cast<Recorder *>(ctx);
    gnio_conn_destroy(self->conn);
    self->conn = nullptr;
  }, &r), GNIO_OK);
  n.send("after");
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 10), GNIO_OK);
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  ASSERT_EQ(gnio_script_run(n.script, n.conn), GNIO_OK);
  n.conn = nullptr;
  EXPECT_EQ(r.data, "abc");
  EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
  EXPECT_TRUE(gnio_script_closed(n.script));
}

// A connection never started has told its protocol nothing, so closing or
// destroying it only releases it: no on_end.
TEST(Conn, ANeverStartedConnectionEndsWithoutOnEnd) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  gnio_conn_destroy(n.conn);
  n.conn = nullptr;
  EXPECT_TRUE(r.events.empty());
  EXPECT_TRUE(gnio_script_closed(n.script));

  Recorder r2;
  Net n2;
  ASSERT_EQ(n2.open(Recorder::handler(), &r2), GNIO_OK);
  EXPECT_EQ(gnio_conn_close(n2.conn, GNIO_END_LIMIT), GNIO_OK);
  EXPECT_TRUE(r2.events.empty());
  EXPECT_EQ(gnio_conn_end_reason(n2.conn), GNIO_END_LIMIT);
  EXPECT_EQ(gnio_conn_start(n2.conn), GNIO_ERR_INVALID);
}

TEST(Conn, ANeverStartedConnectionWantsNoWakeup) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() + 5), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), GNIO_NEVER);
  EXPECT_EQ(gnio_conn_tick(n.conn), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), n.now() + 5);
}

// A paused protocol told the peer has gone, that closes its own sending side,
// ends the connection there: both sides are closed and nothing it could still
// read could be answered. The held bytes are discarded, as on_hangup warned.
TEST(Conn, AHangupWhilePausedThenAHalfCloseEndsTheConnection) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  ASSERT_TRUE(has(r.events, "hangup:3"));
  EXPECT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_EQ(r.data, "");
  EXPECT_FALSE(has(r.events, "eof"));
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
}

TEST(Conn, AHalfCloseThenAHangupWhilePausedEndsTheConnection) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_TRUE(has(r.events, "hangup:3"));
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
}

// The close is orderly only when the peer was told the stream is complete
// and it is; anything cut short is an abort.
TEST(Conn, AFullHalfCloseThenTheEndClosesOrderly) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("bye"), 3), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(gnio_script_closed(n.script));
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

TEST(Conn, ALocalCloseAfterTheFinIsOrderly) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(n.conn, GNIO_END_LOCAL), GNIO_OK);
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

TEST(Conn, ACloseThatDropsOutputIsAbortive) {
  Recorder r; // outlives the connection
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("unsent"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(n.conn, GNIO_END_LOCAL), GNIO_OK);
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
}

TEST(Conn, ACloseWithoutAFinIsAbortive) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(n.conn, GNIO_END_LIMIT), GNIO_OK);
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
}

TEST(Conn, DiscardingHeldBytesIsAbortive) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("unread");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
}

// A transport error, on either side, ends the connection as a failure; the
// bytes sent before a read error are delivered first.
TEST(Conn, AReadErrorEndsTheConnectionAfterTheBytesBeforeIt) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("abc");
  ASSERT_EQ(gnio_script_read_error(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.data, "abc");
  EXPECT_EQ(r.end_reason, GNIO_END_IO);
  EXPECT_FALSE(has(r.events, "eof"));
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
}

TEST(Conn, AWriteErrorEndsTheConnection) {
  Recorder r; // outlives the connection
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("abc"), 3), GNIO_OK);
  ASSERT_EQ(gnio_script_write_error(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_IO);
  EXPECT_EQ(n.received(), "");
}

TEST(Conn, AWriteErrorFailsTheHalfClose) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_write_error(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_OPEN);
  EXPECT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_IO);
  EXPECT_FALSE(gnio_script_peer_saw_fin(n.script));
}

// The room left is exactly what a write accepts: a write of it fits, one
// byte more is refused, and the room comes back as the peer reads.
TEST(Conn, TheRoomLeftIsWhatAWriteAccepts) {
  Recorder r; // outlives the connection
  Net n(0);
  n.limits.max_output_bytes = 100;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  EXPECT_EQ(gnio_conn_output_room(n.conn), 0u) << "not started";
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(gnio_conn_output_room(n.conn), 100u);
  std::string a(60, 'a');
  ASSERT_EQ(gnio_conn_write(n.conn, u8(a.c_str()), a.size()), GNIO_OK);
  ASSERT_EQ(gnio_conn_output_room(n.conn), 40u);
  std::string b(41, 'b');
  EXPECT_EQ(gnio_conn_write(n.conn, u8(b.c_str()), b.size()), GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_conn_write(n.conn, u8(b.c_str()), 40), GNIO_OK);
  EXPECT_EQ(gnio_conn_output_room(n.conn), 0u);
  ASSERT_EQ(gnio_script_peer_read(n.script, 30), GNIO_OK);
  n.run();
  EXPECT_EQ(gnio_conn_output_room(n.conn), 30u);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  EXPECT_EQ(gnio_conn_output_room(n.conn), 0u) << "shut for writing";
  EXPECT_EQ(gnio_conn_output_room(nullptr), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
