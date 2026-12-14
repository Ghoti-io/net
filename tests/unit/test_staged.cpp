/**
 * @file
 *
 * The staged (lingering) close, and a transport that holds bytes it has
 * taken (`unsent`): the FIN and `on_drain` wait for them.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "net_fixture.h"

#include <algorithm>
#include <string>

namespace {

const uint8_t * u8(const char * s) {
  return reinterpret_cast<const uint8_t *>(s);
}

bool has(const std::vector<std::string> & v, const std::string & e) {
  return std::find(v.begin(), v.end(), e) != v.end();
}

// What a script call checks at its instant.
struct Probe {
  Net * n;
  Recorder * r;
  bool ended_then = true;
  static void check(void * ctx) {
    Probe * p = static_cast<Probe *>(ctx);
    p->ended_then = p->r->ended;
  }
};

} // namespace

// In clear the truncated close is a staged close: the bytes, then a FIN.
TEST(TruncatedClose, InClearSendsTheBytesThenTheFin) {
  Recorder r;
  Net n(0); // the peer reads only when told
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("half an answer"), 14), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_truncated(n.conn, 1000, 1000, 65536), GNIO_OK);
  EXPECT_FALSE(gnio_script_peer_saw_fin(n.script));
  EXPECT_EQ(gnio_conn_write(n.conn, u8("more"), 4), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_script_peer_read(n.script, 14), GNIO_OK);
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(n.received(), "half an answer");
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

// A peer that does not read is let go of when the sending's bound passes,
// with nothing else armed.
TEST(TruncatedClose, APeerThatDoesNotReadIsLetGoAtTheBound) {
  Recorder r;
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  const uint64_t at = n.now();
  ASSERT_EQ(gnio_conn_close_truncated(n.conn, 1000, 1000, 65536), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), at + 1000);
  ASSERT_EQ(gnio_script_advance(n.script, 999), GNIO_OK);
  Probe almost{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &almost), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  Probe then{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &then), GNIO_OK);
  n.run();
  EXPECT_FALSE(almost.ended_then);
  EXPECT_TRUE(then.ended_then) << "still open at the sending's bound";
  EXPECT_EQ(r.end_reason, GNIO_END_DEADLINE);
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
}

// Once the FIN is out the sending's bound is spent: the linger has its own.
TEST(TruncatedClose, TheSendingsBoundEndsAtTheFin) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_truncated(n.conn, 100, 1000, 65536), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 500), GNIO_OK);
  Probe later{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &later), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 500), GNIO_OK);
  n.run();
  EXPECT_FALSE(later.ended_then) << "ended by the sending's bound after it";
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
}

TEST(TruncatedClose, IsRefusedOnceTheStreamIsDeclaredComplete) {
  Recorder r;
  Net n(0);
  EXPECT_EQ(gnio_conn_close_truncated(nullptr, 1, 1, 1), GNIO_ERR_INVALID);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  EXPECT_EQ(gnio_conn_close_truncated(n.conn, 1, 1, 1), GNIO_ERR_INVALID)
      << "not started";
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  EXPECT_EQ(gnio_conn_close_truncated(n.conn, 1, 1, 1), GNIO_ERR_INVALID);
}

// RFC 9293, sections 3.6 and 3.6.1: the answer and the end of the stream
// reach the peer in order, and what the peer sends after is read and
// discarded rather than left to reset the connection.
TEST(StagedClose, SendsTheQueuedOutputThenTheFinAndDiscardsWhatFollows) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 2000, 65536), GNIO_OK);
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  n.send("next request");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(n.received(), "answer");
  EXPECT_EQ(r.data, "") << "the protocol was told of bytes after it closed";
  EXPECT_FALSE(has(r.events, "eof"));
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

// The time bound runs from the FIN, not from the call, where the transport
// cannot tell what the peer has acknowledged (the scripted one, by
// default): a peer slow to take the answer is not cut short by time it spent
// reading it (the protocol's own write rule and deadline bound that).
TEST(StagedClose, TheTimeBoundRunsFromTheFin) {
  Recorder r;
  Net n(0); // the peer reads only when told
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 1000, 65536), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 5000), GNIO_OK);
  Probe before{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &before), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 6), GNIO_OK); // the FIN goes now
  ASSERT_EQ(gnio_script_advance(n.script, 999), GNIO_OK);
  Probe almost{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &almost), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  Probe at{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &at), GNIO_OK);
  n.run();
  EXPECT_FALSE(before.ended_then) << "ended while the answer was unsent";
  EXPECT_FALSE(almost.ended_then) << "ended before its time bound";
  EXPECT_TRUE(at.ended_then) << "still open at its time bound";
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  // The peer was given a complete stream; nothing it sent was left unread.
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

// Where the transport can tell what the peer has acknowledged, the time
// bound runs from the acknowledgment of the last byte and the FIN, not from
// the FIN: an answer still crossing to the peer does not use up the time it
// has to read it. The acknowledgment is noticed within one poll (10 ms).
TEST(StagedClose, TheTimeBoundRunsFromThePeersAcknowledgment) {
  Recorder r;
  Net n;
  ASSERT_EQ(gnio_script_track_acks(n.script), GNIO_OK);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 1000, 65536), GNIO_OK);
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  EXPECT_EQ(gnio_script_unacked(n.script), 7u) << "six bytes and the FIN";
  ASSERT_EQ(gnio_script_advance(n.script, 600), GNIO_OK);
  ASSERT_EQ(gnio_script_ack(n.script, GNIO_SCRIPT_UNLIMITED), GNIO_OK);
  // Past the FIN's time bound, within the acknowledgment's.
  ASSERT_EQ(gnio_script_advance(n.script, 999), GNIO_OK);
  Probe from_ack{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &from_ack), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 11), GNIO_OK);
  Probe after{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &after), GNIO_OK);
  n.run();
  EXPECT_FALSE(from_ack.ended_then) << "ended 1599 ms after the FIN, within"
                                       " the bound from the acknowledgment";
  EXPECT_TRUE(after.ended_then) << "still open past the acknowledgment's bound";
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

// The wait for an acknowledgment that never comes is bounded too, by the
// same time from the FIN.
TEST(StagedClose, TheWaitForTheAcknowledgmentIsBounded) {
  Recorder r;
  Net n;
  ASSERT_EQ(gnio_script_track_acks(n.script), GNIO_OK);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("answer"), 6), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 1000, 65536), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 999), GNIO_OK);
  Probe almost{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &almost), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  Probe at{&n, &r};
  ASSERT_EQ(gnio_script_call(n.script, Probe::check, &at), GNIO_OK);
  n.run();
  EXPECT_FALSE(almost.ended_then);
  EXPECT_TRUE(at.ended_then) << "an acknowledgment never sent held it open";
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
  EXPECT_EQ(gnio_script_unacked(n.script), 7u);
}

// An acknowledgment that arrives before the FIN leaves nothing to wait for.
TEST(StagedClose, NothingLeftToAcknowledgeStartsTheTimeAtTheFin) {
  Recorder r;
  Net n;
  ASSERT_EQ(gnio_script_track_acks(n.script), GNIO_OK);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_ack(n.script, GNIO_SCRIPT_UNLIMITED), GNIO_OK);
  n.run();
  uint64_t called = n.now();
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 500, 100), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), called + 500);
}

// From the FIN on the protocol has closed: its deadline passing calls no
// on_timeout, and the staged close's own bound ends the connection.
TEST(StagedClose, NoTimeoutReachesTheProtocolAfterTheFin) {
  Recorder r;
  Net n;
  GNIO_ConnHandler h = Recorder::handler();
  h.on_timeout = [](GNIO_Conn *, void * ctx, GNIO_Timeout which) {
    Recorder::self(ctx)->note("timeout:" + std::to_string(int(which)));
  };
  ASSERT_EQ(n.open(h, &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(n.conn, n.now() + 300), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 1000, 65536), GNIO_OK);
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), n.now() + 1000)
      << "the closed protocol's deadline still wakes the connection";
  // Bytes from the peer after the deadline wake the connection while the
  // staged close still reads.
  ASSERT_EQ(gnio_script_advance(n.script, 500), GNIO_OK);
  n.send("late");
  ASSERT_EQ(gnio_script_advance(n.script, 1500), GNIO_OK);
  n.run();
  for (const std::string & e : r.events) {
    EXPECT_NE(e.rfind("timeout:", 0), 0u) << "told " << e << " after its FIN";
  }
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
}

TEST(StagedClose, ATimeBoundOfZeroClosesOnceTheFinIsOut) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 0, 65536), GNIO_OK);
  EXPECT_TRUE(r.ended);
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
}

// Past the byte bound the peer is sending more than the protocol will wait
// for; the bytes left unread make it an abort (RFC 9293, section 3.6.1).
TEST(StagedClose, MoreThanTheByteBoundEndsItAbortively) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 60000, 10), GNIO_OK);
  n.send("123456");
  n.send("78901");
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_LIMIT);
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
  EXPECT_EQ(r.data, "");
}

TEST(StagedClose, ExactlyTheByteBoundIsWithinIt) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 60000, 10), GNIO_OK);
  n.send("1234567890");
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
}

// Bytes held while paused were never the protocol's; they count toward the
// bound like every byte after the call.
TEST(StagedClose, BytesHeldWhilePausedAreDiscardedAndCounted) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("12345678");
  n.run();
  ASSERT_EQ(gnio_conn_held(n.conn), 8u);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 60000, 5), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_LIMIT);
  EXPECT_EQ(r.data, "");
}

// The peer's close while paused is no news to a protocol that has closed:
// no on_hangup, and the connection ends as soon as both sides are closed.
TEST(StagedClose, APausedProtocolIsNotToldOfTheHangup) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 60000, 100), GNIO_OK);
  ASSERT_EQ(gnio_script_fin(n.script), GNIO_OK);
  n.run();
  for (const std::string & e : r.events) {
    EXPECT_NE(e.rfind("hangup", 0), 0u) << e;
  }
  EXPECT_EQ(r.end_reason, GNIO_END_CLOSED);
}

// A connection already half-closed has sent its FIN: the wait starts at the
// call.
TEST(StagedClose, AfterAHalfCloseTheTimeRunsFromTheCall) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 3000), GNIO_OK);
  n.run();
  uint64_t called = n.now();
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 500, 100), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), called + 500);
  ASSERT_EQ(gnio_script_advance(n.script, 500), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_LINGER_TIMEOUT);
}

TEST(StagedClose, IsRefusedTwiceAndBeforeStart) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  EXPECT_EQ(gnio_conn_close_staged(n.conn, 1, 1), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(n.conn, 1000, 1), GNIO_OK);
  EXPECT_EQ(gnio_conn_close_staged(n.conn, 1000, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_close_staged(nullptr, 1, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("x"), 1), GNIO_ERR_INVALID);
}

TEST(StagedClose, TheEndReasonsHaveNames) {
  EXPECT_STREQ(gnio_end_reason_string(GNIO_END_LINGER_TIMEOUT),
      "staged close timed out");
  EXPECT_STREQ(gnio_end_reason_string(GNIO_END_LINGER_LIMIT),
      "staged close limit exceeded");
}

namespace {

// A transport that takes bytes and passes them on only when the test says,
// as a socket transport does while its write is in flight.
struct Holding {
  std::string passed;
  size_t held = 0;
  bool fin = false;
  bool closed = false;
  bool abortive = false;
  static Holding * self(void * c) {
    return static_cast<Holding *>(c);
  }
  static GNIO_IoStatus read(void *, uint8_t *, size_t, size_t *) {
    return GNIO_IO_WOULD_BLOCK;
  }
  static GNIO_IoStatus write(void * c, const uint8_t * d, size_t len,
      size_t * out) {
    Holding * h = self(c);
    if (h->held > 0) {
      return GNIO_IO_WOULD_BLOCK;
    }
    h->passed.append(reinterpret_cast<const char *>(d), len);
    h->held = len;
    *out = len;
    return GNIO_IO_OK;
  }
  static GNIO_IoStatus shut(void * c) {
    Holding * h = self(c);
    EXPECT_EQ(h->held, 0u) << "the FIN went out ahead of bytes still held";
    h->fin = true;
    return GNIO_IO_OK;
  }
  static void close(void * c, bool abortive) {
    self(c)->closed = true;
    self(c)->abortive = abortive;
  }
  static size_t unsent(void * c) {
    return self(c)->held;
  }
  GNIO_Transport transport() {
    GNIO_Transport t{};
    t.ctx = this;
    t.read = read;
    t.write = write;
    t.shutdown_write = shut;
    t.close = close;
    t.unsent = unsent;
    return t;
  }
};

struct Held {
  Holding t;
  Recorder r;
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Conn * conn = nullptr;
  Held() {
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, 1000, 0, &vc), GNIO_OK);
    GNIO_Transport tr = t.transport();
    GNIO_ConnHandler h = Recorder::handler();
    EXPECT_EQ(gnio_conn_create(nullptr, nullptr, &tr,
        gnio_virtual_clock_clock(vc), &h, &r, &conn), GNIO_OK);
    EXPECT_EQ(gnio_conn_start(conn), GNIO_OK);
  }
  ~Held() {
    gnio_conn_destroy(conn);
    gnio_virtual_clock_destroy(vc);
  }
  // The transport passed its bytes on; the driver says so.
  void release() {
    t.held = 0;
    EXPECT_EQ(gnio_conn_writable(conn), GNIO_OK);
  }
};

} // namespace

TEST(Unsent, DrainWaitsForTheBytesTheTransportStillHolds) {
  Held h;
  ASSERT_EQ(gnio_conn_write(h.conn, u8("abc"), 3), GNIO_OK);
  EXPECT_EQ(h.t.passed, "abc");
  EXPECT_EQ(gnio_conn_output_buffered(h.conn), 0u);
  EXPECT_FALSE(has(h.r.events, "drain"));
  h.release();
  EXPECT_TRUE(has(h.r.events, "drain"));
}

// The FIN is the end of the stream: it follows the last byte, never a byte
// still in flight.
TEST(Unsent, TheFinWaitsForTheBytesTheTransportStillHolds) {
  Held h;
  ASSERT_EQ(gnio_conn_write(h.conn, u8("abc"), 3), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(h.conn), GNIO_OK);
  EXPECT_FALSE(h.t.fin);
  h.release();
  EXPECT_TRUE(h.t.fin);
}

TEST(Unsent, TheWriteRuleMeasuresWhileTheTransportHoldsBytes) {
  Held h;
  GNIO_Progress p{};
  p.stall_ms = 100;
  ASSERT_EQ(gnio_conn_set_write_progress(h.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(h.conn, u8("abc"), 3), GNIO_OK);
  EXPECT_EQ(gnio_conn_next_wakeup(h.conn), 1100u);
  ASSERT_EQ(gnio_virtual_clock_advance(h.vc, 100), GNIO_OK);
  ASSERT_EQ(gnio_conn_tick(h.conn), GNIO_OK);
  EXPECT_EQ(h.r.end_reason, GNIO_END_WRITE_STALL);
}

TEST(Unsent, OnceEverythingIsPassedOnTheWriteRuleRests) {
  Held h;
  GNIO_Progress p{};
  p.stall_ms = 100;
  ASSERT_EQ(gnio_conn_set_write_progress(h.conn, &p), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(h.conn, u8("abc"), 3), GNIO_OK);
  h.release();
  EXPECT_EQ(gnio_conn_next_wakeup(h.conn), GNIO_NEVER);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
