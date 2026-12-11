/**
 * @file
 *
 * TLS under a protocol: the record pump, the handshake under backpressure,
 * the output bound, close_notify, and the peer's end of stream.
 *
 * Copyright 2026 by Corey Pennycuff
 */

// TLS under a protocol: the record pump, the handshake under backpressure,
// the output bound, close_notify, and the peer's end of stream.

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <algorithm>

using namespace tlsfx;

namespace {

bool has(const std::vector<std::string> & v, const std::string & e) {
  return std::find(v.begin(), v.end(), e) != v.end();
}

// The connection and its client, after a completed handshake.
struct Session {
  Recorder r; // outlives the connection
  Endpoint e;
  Net n;
  Client c;
  explicit Session(size_t window = GNIO_SCRIPT_UNLIMITED,
      size_t alpn_count = 0, std::vector<const char *> offer = {},
      bool named = true)
      : e(named, alpn_count), n(window), c("toy.test", offer) {}
  void open(bool paused = false, bool handshake = true) {
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    if (paused) {
      ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
    }
    c.step(n);
    ASSERT_EQ(start_tls(n, e), GNIO_OK);
    if (handshake) {
      exchange(n, c);
      ASSERT_TRUE(c.connected());
    }
  }
  // Grant the peer exactly what the connection has queued, round by round,
  // so that its receive window is empty once the exchange settles.
  void exchange_granted() {
    for (int i = 0; i < 200; i++) {
      size_t pend = gnio_conn_output_buffered(n.conn);
      if (pend) {
        ASSERT_EQ(gnio_script_peer_read(n.script, pend), GNIO_OK);
      }
      n.run();
      if (!c.step(n) && gnio_conn_output_buffered(n.conn) == 0) {
        return;
      }
    }
    ADD_FAILURE() << "the exchange did not settle";
  }
};

} // namespace

TEST(TlsWrap, OnOpenComesWhenTheHandshakeCompletes) {
  Session s;
  s.open(false, false);
  EXPECT_TRUE(gnio_conn_is_tls(s.n.conn));
  EXPECT_TRUE(s.r.events.empty()) << "nothing before the handshake";
  exchange(s.n, s.c);
  ASSERT_TRUE(s.c.connected());
  ASSERT_EQ(s.r.events, std::vector<std::string>{"open"});
  s.c.write("hello");
  s.c.step(s.n);
  s.n.run();
  EXPECT_EQ(s.r.data, "hello");
  ASSERT_EQ(gnio_conn_write(s.n.conn, u8("world"), 5), GNIO_OK);
  s.n.run();
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, "world");
  EXPECT_EQ(gnio_conn_tls_version(s.n.conn), 0x0304);
  EXPECT_NE(gnio_conn_tls_suite(s.n.conn), 0);
  size_t id = 9;
  EXPECT_EQ(gnio_conn_tls_identity(s.n.conn, &id), GTLS_OK);
  EXPECT_EQ(id, 0u);
  const unsigned char * name = nullptr;
  size_t len = 0;
  EXPECT_EQ(gnio_conn_tls_server_name(s.n.conn, &name, &len), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(name), len),
      "toy.test");
  EXPECT_EQ(gnio_conn_tls_failure(s.n.conn), GTLS_OK);
  EXPECT_EQ(gnio_conn_tls_alert(s.n.conn), 0u);
}

TEST(TlsWrap, PlaintextConnectionsAnswerTheAccessorsWithInvalid) {
  Recorder r;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  const unsigned char * p = nullptr;
  size_t len = 0;
  EXPECT_FALSE(gnio_conn_is_tls(n.conn));
  EXPECT_FALSE(gnio_conn_is_tls(nullptr));
  EXPECT_EQ(gnio_conn_tls_alpn(n.conn, &p, &len), GTLS_ERR_INVALID);
  EXPECT_EQ(gnio_conn_tls_version(n.conn), 0);
  EXPECT_EQ(gnio_conn_tls_resume(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_start_tls(n.conn, nullptr, nullptr), GNIO_ERR_INVALID);
}

TEST(TlsWrap, TheProtocolsAlpnIsSelected) {
  Session s(GNIO_SCRIPT_UNLIMITED, 1, {"other", "toyline"});
  s.open();
  const unsigned char * p = nullptr;
  size_t len = 0;
  ASSERT_EQ(gnio_conn_tls_alpn(s.n.conn, &p, &len), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(p), len), "toyline");
}

TEST(TlsWrap, WriteBeforeTheHandshakeIsRefused) {
  Session s;
  s.open(false, false);
  EXPECT_EQ(gnio_conn_write(s.n.conn, u8("early"), 5), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_output_room(s.n.conn), 0u);
  exchange(s.n, s.c);
  ASSERT_TRUE(s.c.connected());
  EXPECT_EQ(gnio_conn_write(s.n.conn, u8("late"), 4), GNIO_OK);
  s.n.run();
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, "late");
}

// Until the handshake completes the transport is read whatever the
// protocol's pause. Plaintext sent meanwhile waits for the protocol.
TEST(TlsWrap, HandshakeCompletesWhileTheProtocolIsPaused) {
  Session s;
  s.open(true, false);
  exchange(s.n, s.c);
  ASSERT_TRUE(s.c.connected()) << "the handshake stalled behind the pause";
  EXPECT_EQ(s.r.events, std::vector<std::string>{"open"});
  s.c.write("queued");
  s.c.step(s.n);
  s.n.run();
  EXPECT_EQ(s.r.data, "") << "delivered while paused";
  ASSERT_EQ(gnio_conn_resume_read(s.n.conn), GNIO_OK);
  EXPECT_EQ(s.r.data, "queued");
}

TEST(TlsWrap, ShutdownSendsCloseNotifyBeforeFin) {
  Session s;
  s.open();
  ASSERT_EQ(gnio_conn_write(s.n.conn, u8("bye"), 3), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(s.n.conn), GNIO_OK);
  s.n.run();
  EXPECT_TRUE(gnio_script_peer_saw_fin(s.n.script));
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, "bye");
  EXPECT_EQ(gtls_conn_peer_closed(s.c.conn), 1)
      << "the FIN came without a close_notify";
  // The peer closes too: an orderly end on both sides.
  ASSERT_EQ(gtls_conn_close(s.c.conn), GTLS_OK);
  s.c.step(s.n);
  ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK);
  s.n.run();
  EXPECT_EQ(s.r.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(has(s.r.events, "eof"));
  EXPECT_FALSE(gnio_script_closed_abortively(s.n.script));
}

// tls keeps room in its output for a close_notify after any application
// data (its writes stop at max_output_bytes, and the output holds more than
// that), so gtls_conn_close's GTLS_ERR_LIMIT cannot be produced from here:
// the connection still retries on it, as tls's contract allows it. What this
// shows is the order: every plaintext byte is sealed and sent first.
TEST(TlsWrap, CloseNotifyComesAfterAFullOutput) {
  Recorder r;
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_output_bytes = 4096;
  Endpoint e(true, 0, false);
  e.sc->cfg.limits = &lim;
  ASSERT_EQ(e.make(), GNIO_OK);
  Net n(0);
  Client c;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  Session * none = nullptr;
  (void)none;
  for (int i = 0; i < 200 && !c.connected(); i++) {
    size_t pend = gnio_conn_output_buffered(n.conn);
    if (pend) {
      ASSERT_EQ(gnio_script_peer_read(n.script, pend), GNIO_OK);
    }
    n.run();
    c.step(n);
  }
  ASSERT_TRUE(c.connected());
  n.run();
  ASSERT_EQ(gnio_conn_output_buffered(n.conn), 0u);
  // One record that fills tls's output to its bound, which the peer does
  // not read yet.
  std::string big(4074, 'x');
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>(big.data()), big.size()), GNIO_OK);
  ASSERT_EQ(gnio_conn_output_buffered(n.conn), 4074u + 22u);
  // And plaintext tls does not take yet, which waits in the connection.
  std::string tail(100, 'y');
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>(tail.data()), tail.size()), GNIO_OK);
  ASSERT_EQ(gnio_conn_output_buffered(n.conn), 4074u + 22u + 100u);
  ASSERT_EQ(gtls_conn_close(c.conn), GTLS_OK); // unrelated: the client's own
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  n.run();
  EXPECT_FALSE(gnio_script_peer_saw_fin(n.script));
  ASSERT_EQ(gnio_script_peer_read(n.script, GNIO_SCRIPT_UNLIMITED), GNIO_OK);
  n.run();
  EXPECT_TRUE(gnio_script_peer_saw_fin(n.script));
  for (int i = 0; i < 20 && !gtls_conn_peer_closed(c.conn); i++) {
    c.step(n);
    ASSERT_EQ(gnio_script_peer_read(n.script, GNIO_SCRIPT_UNLIMITED), GNIO_OK);
    n.run();
  }
  EXPECT_EQ(c.plain, big + tail);
  EXPECT_EQ(gtls_conn_peer_closed(c.conn), 1) << "no close_notify";
  EXPECT_NE(r.end_reason, GNIO_END_TLS_FAILED) << "the connection failed";
}

TEST(TlsWrap, OutputBoundCountsPlaintextAndCiphertext) {
  Recorder r;
  Endpoint e;
  Net n(0);
  n.limits.max_output_bytes = 1000;
  Client c;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  for (int i = 0; i < 200 && !c.connected(); i++) {
    size_t pend = gnio_conn_output_buffered(n.conn);
    if (pend) {
      ASSERT_EQ(gnio_script_peer_read(n.script, pend), GNIO_OK);
    }
    n.run();
    c.step(n);
  }
  ASSERT_TRUE(c.connected());
  n.run();
  std::string a(900, 'a');
  ASSERT_EQ(gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>(a.data()), a.size()), GNIO_OK);
  // Sealed: 900 bytes of plaintext are 922 of ciphertext, all still here.
  EXPECT_EQ(gnio_conn_output_buffered(n.conn), 922u);
  EXPECT_EQ(gnio_conn_output_room(n.conn), 78u);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("0123456789"), 79), GNIO_ERR_LIMIT);
  EXPECT_EQ(gnio_conn_write(n.conn, u8("0123456789"), 10), GNIO_OK);
}

TEST(TlsWrap, PeerEofDeliversEveryPlaintextByteFirst) {
  for (bool paused : {false, true}) {
    SCOPED_TRACE(paused ? "paused" : "reading");
    Session s;
    s.open();
    if (paused) {
      ASSERT_EQ(gnio_conn_pause_read(s.n.conn), GNIO_OK);
    }
    s.c.write("abc");
    ASSERT_EQ(gtls_conn_close(s.c.conn), GTLS_OK);
    s.c.step(s.n);
    ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK);
    s.n.run();
    if (paused) {
      EXPECT_EQ(s.r.events, (std::vector<std::string>{"open", "hangup:3"}));
      EXPECT_EQ(gnio_conn_held(s.n.conn), 3u);
      ASSERT_EQ(gnio_conn_resume_read(s.n.conn), GNIO_OK);
    }
    EXPECT_EQ(s.r.data, "abc");
    ASSERT_FALSE(s.r.events.empty());
    EXPECT_EQ(s.r.events.back(), "eof");
    EXPECT_FALSE(s.r.ended);
  }
}

TEST(TlsWrap, TruncatedStreamEndsWithoutReadEof) {
  for (bool paused : {false, true}) {
    SCOPED_TRACE(paused ? "paused" : "reading");
    Session s;
    s.open();
    if (paused) {
      ASSERT_EQ(gnio_conn_pause_read(s.n.conn), GNIO_OK);
    }
    s.c.write("abc");
    s.c.step(s.n);
    ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK); // no close_notify
    s.n.run();
    if (paused) {
      EXPECT_EQ(s.r.events, (std::vector<std::string>{"open", "hangup:3"}));
      ASSERT_EQ(gnio_conn_resume_read(s.n.conn), GNIO_OK);
    }
    EXPECT_EQ(s.r.data, "abc");
    EXPECT_FALSE(has(s.r.events, "eof"));
    EXPECT_EQ(s.r.end_reason, GNIO_END_TLS_TRUNCATED);
    EXPECT_EQ(s.r.events.back(), "end:TLS stream truncated");
  }
}

// A reply to bytes that came just before a truncated end is sealed and
// sent, whether the protocol read them before the end was seen or only after
// it resumed: the peer gets the same bytes, and the end reason is the same.
TEST(TlsWrap, AReplyToTheLastBytesOfATruncatedStreamIsSent) {
  for (bool paused : {false, true}) {
    SCOPED_TRACE(paused ? "paused" : "reading");
    Session s;
    s.open();
    s.r.on_data_hook = [](Recorder * r) {
      std::string reply = "re:" + r->data;
      ASSERT_EQ(gnio_conn_write(r->conn, u8(reply.c_str()), reply.size()),
          GNIO_OK);
    };
    if (paused) {
      ASSERT_EQ(gnio_conn_pause_read(s.n.conn), GNIO_OK);
    }
    s.c.write("abc");
    s.c.step(s.n);
    ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK); // no close_notify
    s.n.run();
    if (paused) {
      EXPECT_FALSE(s.r.ended) << "nothing delivered yet";
      ASSERT_EQ(gnio_conn_resume_read(s.n.conn), GNIO_OK);
      s.n.run();
    }
    ASSERT_TRUE(s.r.ended);
    EXPECT_EQ(s.r.end_reason, GNIO_END_TLS_TRUNCATED);
    s.c.step(s.n);
    EXPECT_EQ(s.c.plain, "re:abc");
  }
}

// The reply waits for a peer that is slow to take it: the connection ends
// once it is sent, not before.
TEST(TlsWrap, ATruncatedStreamEndsOnlyOnceTheReplyIsSent) {
  Session s(0); // the peer reads only what it is granted
  s.open(false, false);
  s.exchange_granted();
  ASSERT_TRUE(s.c.connected());
  s.r.on_data_hook = [](Recorder * r) {
    std::string reply(3000, 'r');
    ASSERT_EQ(gnio_conn_write(r->conn, u8(reply.c_str()), reply.size()),
        GNIO_OK);
  };
  ASSERT_EQ(gnio_conn_pause_read(s.n.conn), GNIO_OK);
  s.c.write("abc");
  s.c.step(s.n);
  ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK);
  s.n.run();
  ASSERT_EQ(gnio_conn_resume_read(s.n.conn), GNIO_OK);
  s.n.run();
  EXPECT_FALSE(s.r.ended) << "the reply is still waiting";
  EXPECT_GT(gnio_conn_output_buffered(s.n.conn), 3000u);
  s.exchange_granted();
  ASSERT_TRUE(s.r.ended);
  EXPECT_EQ(s.r.end_reason, GNIO_END_TLS_TRUNCATED);
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, std::string(3000, 'r'));
}

TEST(TlsWrap, AbortiveEndSendsNoAlert) {
  Session s;
  s.open();
  size_t before = 0;
  gnio_script_received(s.n.script, &before);
  ASSERT_EQ(gnio_conn_close(s.n.conn, GNIO_END_LOCAL), GNIO_OK);
  s.n.run();
  size_t after = 0;
  gnio_script_received(s.n.script, &after);
  EXPECT_EQ(after, before);
  EXPECT_TRUE(gnio_script_closed_abortively(s.n.script));
  EXPECT_EQ(s.r.end_reason, GNIO_END_LOCAL);
}

// The holding read holds ciphertext: a reset while paused is still seen.
TEST(TlsWrap, AResetWhilePausedIsSeen) {
  Session s;
  s.open();
  ASSERT_EQ(gnio_conn_pause_read(s.n.conn), GNIO_OK);
  s.c.write(std::string(100, 'z'));
  s.c.step(s.n);
  ASSERT_EQ(gnio_script_reset(s.n.script), GNIO_OK);
  s.n.run();
  EXPECT_EQ(s.r.end_reason, GNIO_END_RESET);
  EXPECT_EQ(s.r.data, "");
}

TEST(TlsWrap, AFatalAlertFromThePeerEndsTlsFailed) {
  Session s(GNIO_SCRIPT_UNLIMITED, 1, {"nothing-shared"});
  s.open(false, false);
  exchange(s.n, s.c);
  EXPECT_FALSE(s.c.connected());
  EXPECT_EQ(s.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(gnio_conn_end_reason(s.n.conn), GNIO_END_TLS_FAILED);
  EXPECT_FALSE(has(s.r.events, "open"));
  // The client was told why (RFC 7301 section 3.2).
  EXPECT_EQ(gtls_conn_peer_alert(s.c.conn), 120u);
}

TEST(TlsWrap, ConnectionDestroyedInOnOpenCancelsTheCall) {
  Recorder r;
  Endpoint e;
  Net n;
  Client c;
  Gate g(gnio_script_transport(n.script));
  GNIO_ConnHandler h = Recorder::handler();
  h.on_open = [](GNIO_Conn * conn, void * ctx) {
    static_cast<Recorder *>(ctx)->note("open");
    gnio_conn_destroy(conn);
  };
  ASSERT_EQ(gnio_conn_create(gnio_budget_allocator(n.budget), &n.limits,
      &g.t, gnio_virtual_clock_clock(n.vc), &h, &r, &n.conn), GNIO_OK);
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  for (int i = 0; i < 50 && !c.connected(); i++) {
    n.run();
    c.step(n);
  }
  ASSERT_TRUE(c.connected());
  // The client's Finished is the peer's next cut: delivered by this read.
  g.closed = true;
  n.run();
  g.closed = false;
  EXPECT_FALSE(r.ended);
  EXPECT_EQ(gnio_conn_readable(n.conn), GNIO_ERR_CANCELLED);
  EXPECT_TRUE(r.ended);
  EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
  n.conn = nullptr;
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
