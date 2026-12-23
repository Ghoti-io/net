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

#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/tls/schedule.h>
#include <ghoti.io/tls/session.h>

#include <algorithm>
#include <cstdio>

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
  GTLS_ClientAuthStatus status;
  EXPECT_EQ(gnio_conn_tls_client_auth(n.conn, &status, nullptr),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gnio_conn_tls_client_auth(nullptr, &status, nullptr),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gnio_conn_tls_version(n.conn), 0);
  EXPECT_EQ(gnio_conn_tls_resume(n.conn), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_conn_start_tls(n.conn, nullptr, nullptr), GNIO_ERR_INVALID);
}

// The certificate served is read from the connection, so that it stays the
// one this connection presented when the endpoint's identities are replaced.
TEST(TlsWrap, TheCertificateServedIsReadFromTheConnection) {
  auto served = [](const GNIO_Conn * conn) {
    const unsigned char * der = nullptr;
    size_t len = 0;
    EXPECT_EQ(gnio_conn_tls_local_certificate(conn, &der, &len), GTLS_OK);
    return der ? std::vector<uint8_t>(der, der + len) : std::vector<uint8_t>();
  };
  Session s;
  s.open();
  EXPECT_EQ(served(s.n.conn), pki().toy);
  Session other(GNIO_SCRIPT_UNLIMITED, 0, {});
  ASSERT_EQ(other.n.open(Recorder::handler(), &other.r), GNIO_OK);
  Client asks("other.test");
  asks.step(other.n);
  ASSERT_EQ(start_tls(other.n, other.e), GNIO_OK);
  exchange(other.n, asks);
  ASSERT_TRUE(asks.connected());
  EXPECT_EQ(served(other.n.conn), pki().other);
  gnio_conn_destroy(other.n.conn);
  other.n.conn = nullptr;

  ServerConfig unnamed(false);
  GNIO_TlsSettings next;
  gnio_tls_settings_default(&next);
  next.config = &unnamed.cfg;
  ASSERT_EQ(gnio_tls_endpoint_swap(s.e.ep, &next), GNIO_OK);
  EXPECT_EQ(served(s.n.conn), pki().toy);

  const unsigned char * der = nullptr;
  size_t len = 0;
  EXPECT_EQ(gnio_conn_tls_local_certificate(nullptr, &der, &len),
      GTLS_ERR_INVALID);
  gnio_conn_destroy(s.n.conn);
  s.n.conn = nullptr;
}

// The outcome of client authentication, which an empty peer chain cannot
// tell: not asked, asked and declined, or a certificate accepted.
TEST(TlsWrap, TheClientAuthenticationOutcomeIsPassedThrough) {
  struct Case {
    GTLS_ClientAuthMode mode;
    bool with_cert;
    GTLS_ClientAuthStatus want;
  };
  const Case cases[] = {
      {GTLS_CLIENT_AUTH_NONE, false, GTLS_CLIENT_AUTH_NOT_REQUESTED},
      {GTLS_CLIENT_AUTH_REQUEST, false, GTLS_CLIENT_AUTH_DECLINED},
      {GTLS_CLIENT_AUTH_REQUIRE, true, GTLS_CLIENT_AUTH_AUTHENTICATED},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.want);
    Recorder r;
    Endpoint e(true, 0, false);
    Net n;
    Client c("toy.test", {}, nullptr, k.with_cert);
    GNIO_TlsRef * trust = nullptr;
    if (k.mode != GTLS_CLIENT_AUTH_NONE) {
      ASSERT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
          &trust), GNIO_OK);
      e.settings.trust = trust;
      e.sc->cfg.client_auth = k.mode;
    }
    ASSERT_EQ(e.make(), GNIO_OK);
    if (trust) {
      ASSERT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
    }
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    c.step(n);
    ASSERT_EQ(start_tls(n, e), GNIO_OK);
    exchange(n, c);
    ASSERT_TRUE(c.connected());
    GTLS_ClientAuthStatus status = GTLS_CLIENT_AUTH_PENDING;
    EXPECT_EQ(gnio_conn_tls_client_auth(n.conn, &status, nullptr), GTLS_OK);
    EXPECT_EQ(status, k.want);
    GTLS_PeerChain chain;
    std::memset(&chain, 0, sizeof chain);
    EXPECT_EQ(gnio_conn_tls_peer_chain(n.conn, &chain), GTLS_OK);
    EXPECT_EQ(chain.count > 0, k.with_cert);
    gnio_conn_destroy(n.conn);
    n.conn = nullptr;
  }
}

TEST(TlsWrap, TheProtocolsAlpnIsSelected) {
  Session s(GNIO_SCRIPT_UNLIMITED, 1, {"other", "toyline"});
  s.open();
  const unsigned char * p = nullptr;
  size_t len = 0;
  ASSERT_EQ(gnio_conn_tls_alpn(s.n.conn, &p, &len), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(p), len), "toyline");
}

// ALPN is negotiated only with a client that offers it: one that offers no
// list is served without a protocol selected (RFC 7301 section 3.2 leaves
// the choice to the server), and a protocol that needs ALPN refuses it
// itself, on reading that none was selected.
TEST(TlsWrap, AClientOfferingNoAlpnIsServedWithNoneSelected) {
  Session s(GNIO_SCRIPT_UNLIMITED, 1, {});
  s.open();
  ASSERT_TRUE(s.c.connected());
  const unsigned char * p = nullptr;
  size_t len = 7;
  EXPECT_EQ(gnio_conn_tls_alpn(s.n.conn, &p, &len), GTLS_OK);
  EXPECT_EQ(p, nullptr);
  EXPECT_EQ(len, 0u);
}

TEST(TlsWrap, WriteBeforeTheHandshakeIsRefused) {
  Session s;
  s.open(false, false);
  EXPECT_EQ(gnio_conn_write(s.n.conn, u8("early"), 5), GNIO_ERR_REFUSED);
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

// A staged close sends what was written, then the close_notify, then the
// FIN, and waits for the peer's end as a staged close does.
TEST(TlsWrap, StagedCloseOverTlsSendsCloseNotifyThenFin) {
  Session s;
  s.open();
  ASSERT_EQ(gnio_conn_write(s.n.conn, u8("bye"), 3), GNIO_OK);
  ASSERT_EQ(gnio_conn_close_staged(s.n.conn, 5000, 1 << 16), GNIO_OK);
  s.n.run();
  EXPECT_TRUE(gnio_script_peer_saw_fin(s.n.script));
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, "bye");
  EXPECT_EQ(gtls_conn_peer_closed(s.c.conn), 1)
      << "the FIN came without a close_notify";
  EXPECT_FALSE(s.r.ended) << "a staged close waits for the peer";
  ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK);
  s.n.run();
  EXPECT_TRUE(s.r.ended);
  EXPECT_FALSE(gnio_script_closed_abortively(s.n.script));
}

// With tls holding at most 1 KiB of plaintext for a paused protocol, the
// ciphertext it cannot take yet waits in the connection: none of it is
// lost, and every byte arrives once the protocol resumes.
TEST(TlsWrap, CiphertextTlsCannotTakeWaitsForThePausedProtocol) {
  Recorder r;
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_app_buffer = 1024;
  Endpoint e(true, 0, false);
  e.sc->cfg.limits = &lim;
  ASSERT_EQ(e.make(), GNIO_OK);
  Net n;
  Client c;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  exchange(n, c);
  ASSERT_TRUE(c.connected());
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  std::string sent;
  for (int i = 0; i < 5; i++) {
    std::string part(4000, static_cast<char>('a' + i));
    c.write(part);
    sent += part;
    c.step(n);
    n.run();
  }
  EXPECT_LT(r.data.size(), sent.size());
  ASSERT_EQ(gnio_conn_resume_read(n.conn), GNIO_OK);
  for (int i = 0; i < 100 && r.data.size() < sent.size(); i++) {
    n.run();
  }
  EXPECT_EQ(r.data.size(), sent.size());
  EXPECT_TRUE(r.data == sent) << "bytes lost or reordered";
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

// Small writes to a peer that reads nothing: they are counted against the
// bound by their bytes, not by a record each, so a bound of 1000 admits a
// little under 1000 bytes of 8-byte writes; and once the peer reads, every
// byte arrives, in order.
TEST(TlsWrap, SmallWritesFillTheBoundWithTheirBytes) {
  Session s(0);
  s.n.limits.max_output_bytes = 1000;
  s.open(false, false);
  s.exchange_granted();
  ASSERT_TRUE(s.c.connected());
  std::string sent;
  GNIO_Result w = GNIO_OK;
  for (int i = 0; i < 200; i++) {
    char chunk[16];
    std::snprintf(chunk, sizeof chunk, "%07d,", i);
    w = gnio_conn_write(s.n.conn, u8(chunk), 8);
    if (w != GNIO_OK) {
      break;
    }
    sent += chunk;
  }
  EXPECT_EQ(w, GNIO_ERR_LIMIT);
  // The first write went out sealed (about 30 bytes); the rest wait.
  EXPECT_GE(sent.size(), 950u) << "record framing counted as data";
  // Measured apart from the connection's own count: what was accepted.
  EXPECT_LE(sent.size(), 1000u) << "queued plaintext not counted";
  EXPECT_LE(gnio_conn_output_buffered(s.n.conn), 1000u);
  s.exchange_granted();
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, sent);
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

// A close inside on_open is an ordinary end: the connection ends, the
// protocol hears nothing more, and the call it came from is not cancelled.
TEST(TlsWrap, ConnectionClosedInOnOpenEndsIt) {
  Recorder r;
  Endpoint e;
  Net n;
  Client c;
  GNIO_ConnHandler h = Recorder::handler();
  h.on_open = [](GNIO_Conn * conn, void * ctx) {
    static_cast<Recorder *>(ctx)->note("open");
    EXPECT_EQ(gnio_conn_close(conn, GNIO_END_LOCAL), GNIO_OK);
  };
  ASSERT_EQ(n.open(h, &r), GNIO_OK);
  r.conn = n.conn;
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  exchange(n, c);
  EXPECT_TRUE(r.ended);
  EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
  ASSERT_EQ(r.events.size(), 2u);
  EXPECT_EQ(r.events[0], "open");
  EXPECT_EQ(r.events[1].rfind("end:", 0), 0u);
  EXPECT_EQ(gnio_conn_readable(n.conn), GNIO_ERR_INVALID);
}

namespace {

// The library asks to renegotiate in neither role, so a peer that does is made
// here: its records are sealed under its write key, derived from what the
// handshake left behind, the session's master secret and the two hellos'
// randoms (RFC 5246 sections 6.3 and 7.4.1; RFC 5288).
struct Tls12Records {
  std::vector<uint8_t> client_random, server_random;
  GTLS_Tls12Keys keys{};
  uint64_t seq = 1; // the Finished was record 0 under these keys

  static std::vector<uint8_t> random_of(const uint8_t * record, size_t len) {
    // The record's header, the message's header and the version come first.
    EXPECT_GE(len, 43u);
    return std::vector<uint8_t>(record + 11, record + 43);
  }
  // The keys, once both randoms are known.
  void derive_keys(const GTLS_Session * from) {
    size_t need = 0;
    (void)gtls_session_serialize(from, nullptr, 0, &need);
    std::vector<uint8_t> b(need);
    ASSERT_EQ(gtls_session_serialize(from, b.data(), b.size(), &need), GTLS_OK);
    // The serialized layout: version, protocol (2), suite (2), three times of
    // 4, a time of 8, a flag, the server name and protocol, the secret.
    const uint32_t suite = (uint32_t)b[3] << 8 | b[4];
    size_t at = 26;
    at += 1u + b[at]; // the server name
    at += 1u + b[at]; // the protocol
    ASSERT_EQ(b[at], 48u) << "the master secret";
    ASSERT_EQ(gtls_tls12_traffic_keys(suite, b.data() + at + 1,
                  client_random.data(), server_random.data(), &keys),
        GTLS_OK);
    ASSERT_EQ(keys.iv_len, 4u) << "an AES-GCM suite";
  }
  // One record, AES-GCM (RFC 5288 section 3).
  std::vector<uint8_t> seal_under(const uint8_t * key, const uint8_t * iv,
      unsigned type, const std::string & pt) {
    uint8_t nonce[12], aad[13];
    std::memcpy(nonce, iv, 4);
    for (int i = 0; i < 8; i++) {
      nonce[4 + i] = aad[i] = (uint8_t)(seq >> (56 - 8 * i));
    }
    seq++;
    const size_t body = 8 + pt.size() + 16;
    aad[8] = (uint8_t)type;
    aad[9] = 3;
    aad[10] = 3;
    aad[11] = (uint8_t)(pt.size() >> 8);
    aad[12] = (uint8_t)pt.size();
    std::vector<uint8_t> out(5 + body);
    out[0] = (uint8_t)type;
    out[1] = 3;
    out[2] = 3;
    out[3] = (uint8_t)(body >> 8);
    out[4] = (uint8_t)body;
    std::memcpy(&out[5], nonce + 4, 8);
    GSEC_Aes_Gcm gcm;
    EXPECT_EQ(gsec_aes_gcm_init(&gcm, key, keys.key_len), GSEC_OK);
    EXPECT_EQ(gsec_aes_gcm_seal(&gcm, nonce, sizeof nonce, aad, sizeof aad,
                  pt.data(), pt.size(), &out[13], &out[13 + pt.size()], 16),
        GSEC_OK);
    (void)gsec_aes_gcm_wipe(&gcm);
    return out;
  }
};

// A client that asks: a ClientHello after the handshake.
struct Tls12Peer : Tls12Records {
  GTLS_TicketKey ticket{};
  Recorder r;
  Endpoint e{true, 0, false};
  Net n;
  std::unique_ptr<Client> c;
  GTLS_Session * session = nullptr;

  Tls12Peer() {
    std::memset(ticket.name, 'k', sizeof ticket.name);
    std::memset(ticket.key, 's', sizeof ticket.key);
    ticket.not_before = 0;
    ticket.not_after = 1800000000;
    e.sc->cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    e.sc->cfg.ticket_keys = &ticket;
    e.sc->cfg.ticket_key_count = 1;
    EXPECT_EQ(e.make(), GNIO_OK);
  }
  ~Tls12Peer() {
    gtls_session_free(session);
  }
  static void only_tls12(GTLS_ContextConfig * cfg) {
    cfg->versions = GTLS_VERSION_TLS12;
  }
  // Start the client and the connection, as far as the client's hello.
  void hello(const GTLS_Session * resume = nullptr) {
    c.reset(new Client("toy.test", {}, only_tls12, false, resume));
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    const unsigned char * out = nullptr;
    size_t len = 0;
    gtls_conn_stream_output(c->conn, &out, &len);
    client_random = random_of(out, len);
    c->step(n);
    ASSERT_EQ(start_tls(n, e), GNIO_OK);
  }
  void derive(const GTLS_Session * from) {
    size_t len = 0;
    const uint8_t * got = gnio_script_received(n.script, &len);
    server_random = random_of(got, len);
    derive_keys(from);
  }
  void handshake() {
    hello();
    exchange(n, *c);
    ASSERT_TRUE(c->connected());
    ASSERT_EQ(gtls_conn_session(c->conn, 0, &session), GTLS_OK);
    derive(session);
  }
  std::vector<uint8_t> seal(unsigned type, const std::string & pt) {
    return seal_under(keys.client_key, keys.client_iv, type, pt);
  }
  // A ClientHello after the handshake; tls refuses it unread, so an empty
  // one does. 22 is the handshake content type, 23 application data.
  std::vector<uint8_t> attempt() {
    return seal(22, std::string("\x01\0\0\0", 4));
  }
  std::vector<uint8_t> data(const std::string & s) {
    return seal(23, s);
  }
  // Deliver the records in one read.
  void send(std::initializer_list<std::vector<uint8_t>> records) {
    std::vector<uint8_t> all;
    for (const std::vector<uint8_t> & x : records) {
      all.insert(all.end(), x.begin(), x.end());
    }
    ASSERT_EQ(gnio_script_send(n.script, all.data(), all.size()), GNIO_OK);
    n.run();
  }
};

// A server that asks: a HelloRequest, to a connection in the client role. The
// session is read from the client itself, whose `tls` connection its policy
// callback is shown; the connection does not hand one out.
struct Tls12ServerPeer : Tls12Records {
  GTLS_TicketKey ticket{};
  tlsfx::ServerConfig sc;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * server = nullptr;
  GTLS_ContextConfig cfg;
  GNIO_TlsSettings settings;
  GNIO_TlsRef * trust = nullptr;
  GNIO_TlsEndpoint * ep = nullptr;
  const GTLS_Conn * seen = nullptr;
  Recorder r;
  Net n;
  size_t taken = 0; // bytes of what the client sent, fed to the server
  std::string greeting; // written as soon as the handshake is over

  explicit Tls12ServerPeer(unsigned versions = GTLS_VERSION_TLS12) {
    std::memset(ticket.name, 'k', sizeof ticket.name);
    std::memset(ticket.key, 's', sizeof ticket.key);
    ticket.not_after = 1800000000;
    sc.cfg.versions = versions;
    sc.cfg.ticket_keys = &ticket;
    sc.cfg.ticket_key_count = 1;
    EXPECT_EQ(gtls_context_new(nullptr, &sc.cfg, &ctx), GTLS_OK);
    EXPECT_EQ(gtls_conn_new_server(ctx, &server), GTLS_OK);
    EXPECT_EQ(gtls_conn_start(server), GTLS_OK);
    gtls_context_config_default(&cfg);
    cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    cfg.peer_policy = [](void * user, const GTLS_Conn * conn,
                          const GTLS_PeerChain *) {
      *static_cast<const GTLS_Conn **>(user) = conn;
      return 1;
    };
    cfg.peer_policy_user = &seen;
    gnio_tls_settings_default(&settings);
    settings.config = &cfg;
    EXPECT_EQ(gnio_tls_ref_create(nullptr, tlsfx::pki().trust, nullptr,
                  nullptr, &trust),
        GNIO_OK);
    settings.trust = trust;
    GNIO_TlsEndpointConfig ec;
    std::memset(&ec, 0, sizeof ec);
    ec.role = GTLS_ROLE_CLIENT;
    ec.settings = &settings;
    EXPECT_EQ(gnio_tls_endpoint_create(&ec, &ep), GNIO_OK);
  }
  ~Tls12ServerPeer() {
    gnio_conn_destroy(n.conn);
    n.conn = nullptr;
    EXPECT_EQ(gnio_tls_endpoint_destroy(ep, nullptr), GNIO_OK);
    gnio_tls_ref_release(trust);
    gtls_conn_free(server);
    gtls_context_free(ctx);
  }
  // What the client has sent goes to the server, and what that has to say comes back,
  // in one read.
  void turn() {
    n.run();
    size_t len = 0;
    const uint8_t * got = gnio_script_received(n.script, &len);
    if (client_random.empty() && len > 0) {
      client_random = random_of(got, len);
    }
    if (len > taken) {
      size_t k = 0;
      ASSERT_EQ(gtls_conn_stream_feed(
                    server, got + taken, len - taken, 1700000000, &k),
          GTLS_OK);
      taken += k;
    }
    if (!greeting.empty() && gtls_conn_is_connected(server)) {
      size_t w = 0;
      ASSERT_EQ(gtls_conn_write(server, greeting.data(), greeting.size(), &w),
          GTLS_OK);
      greeting.clear();
    }
    const unsigned char * out = nullptr;
    size_t olen = 0;
    gtls_conn_stream_output(server, &out, &olen);
    if (olen > 0) {
      if (server_random.empty()) {
        server_random = random_of(out, olen);
      }
      ASSERT_EQ(gnio_script_send(n.script, out, olen), GNIO_OK);
      gtls_conn_stream_consume(server, olen);
    }
  }
  void start(const GNIO_ConnHandler & handler) {
    ASSERT_EQ(n.open(handler, &r), GNIO_OK);
    r.conn = n.conn;
    GNIO_TlsStart st;
    std::memset(&st, 0, sizeof st);
    st.host = "toy.test";
    st.host_len = 8;
    ASSERT_EQ(gnio_conn_start_tls(n.conn, ep, &st), GNIO_OK);
  }
  void handshake() {
    ASSERT_NO_FATAL_FAILURE(start(Recorder::handler()));
    for (int i = 0; i < 20 && r.events.empty(); i++) {
      ASSERT_NO_FATAL_FAILURE(turn());
    }
    ASSERT_EQ(r.events, (std::vector<std::string>{"open"}));
    ASSERT_EQ(gnio_conn_tls_version(n.conn), 0x0303);
    ASSERT_NE(seen, nullptr);
    GTLS_Session * session = nullptr;
    ASSERT_EQ(gtls_conn_session(seen, 0, &session), GTLS_OK);
    derive_keys(session);
    gtls_session_free(session);
  }
  std::vector<uint8_t> request() {
    return seal_under(keys.server_key, keys.server_iv, 22,
        std::string("\0\0\0\0", 4));
  }
  std::vector<uint8_t> data(const std::string & s) {
    return seal_under(keys.server_key, keys.server_iv, 23, s);
  }
  // Deliver the records in one read.
  void send(std::initializer_list<std::vector<uint8_t>> records) {
    std::vector<uint8_t> all;
    for (const std::vector<uint8_t> & x : records) {
      all.insert(all.end(), x.begin(), x.end());
    }
    ASSERT_EQ(gnio_script_send(n.script, all.data(), all.size()), GNIO_OK);
    n.run();
  }
};

using Events = std::vector<std::string>;

} // namespace

TEST(TlsRenegotiation, AnAttemptOnItsOwnIsTold) {
  Tls12Peer p;
  p.handshake();
  ASSERT_EQ(p.r.events, Events{"open"});
  p.send({p.attempt()});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation"}));
  // The connection goes on, and nothing more is told of the same attempt.
  p.send({p.data("after")});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation", "data"}));
  EXPECT_EQ(p.r.data, "after");
  EXPECT_FALSE(p.r.ended);
}

TEST(TlsRenegotiation, ItComesBeforeTheDataOfTheSameRead) {
  Tls12Peer p;
  p.handshake();
  p.send({p.data("ahead "), p.attempt(), p.data("behind")});
  EXPECT_EQ(p.r.data, "ahead behind");
  ASSERT_GE(p.r.events.size(), 3u);
  EXPECT_EQ(p.r.events[1], "renegotiation");
  EXPECT_EQ(std::count(p.r.events.begin(), p.r.events.end(), "renegotiation"),
      1);
}

TEST(TlsRenegotiation, EachReadThatRaisesTheCountTellsOnce) {
  Tls12Peer p;
  p.handshake();
  p.send({p.attempt(), p.attempt()});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation"}));
  p.send({p.attempt()});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation", "renegotiation"}));
}

TEST(TlsRenegotiation, ItComesWhileReadingIsPaused) {
  Tls12Peer p;
  p.handshake();
  ASSERT_EQ(gnio_conn_pause_read(p.n.conn), GNIO_OK);
  p.send({p.attempt(), p.data("held")});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation"}));
  ASSERT_EQ(gnio_conn_resume_read(p.n.conn), GNIO_OK);
  p.n.run();
  EXPECT_EQ(p.r.data, "held");
}

TEST(TlsRenegotiation, AReadThatAlsoFailsTheConnectionIsNotTold) {
  Tls12Peer p;
  p.handshake();
  // One past the default cap of four.
  p.send({p.attempt(), p.attempt(), p.attempt(), p.attempt(), p.attempt()});
  EXPECT_TRUE(p.r.ended);
  EXPECT_EQ(p.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(std::count(p.r.events.begin(), p.r.events.end(), "renegotiation"),
      0);
}

TEST(TlsRenegotiation, OneBehindTheFinishedFollowsOnOpen) {
  // A resumed handshake, where the client has the keys before it sends its
  // Finished: the attempt goes out in the same read as that flight.
  Tls12Peer first;
  first.handshake();
  Tls12Peer p;
  p.hello(first.session);
  p.n.run();
  size_t len = 0;
  const uint8_t * got = gnio_script_received(p.n.script, &len);
  ASSERT_GT(len, 0u);
  size_t k = 0;
  ASSERT_EQ(gtls_conn_stream_feed(p.c->conn, got, len, p.c->unix_s, &k),
      GTLS_OK);
  p.c->taken = k;
  ASSERT_EQ(k, len);
  const unsigned char * out = nullptr;
  size_t olen = 0;
  gtls_conn_stream_output(p.c->conn, &out, &olen);
  ASSERT_GT(olen, 0u) << "the client's ChangeCipherSpec and Finished";
  std::vector<uint8_t> flight(out, out + olen);
  p.derive(first.session);
  p.send({flight, p.attempt()});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation"}));
}

// The same rule in the client role, where the request is a HelloRequest: once
// for each read that carries one, ahead of that read's data.
TEST(TlsRenegotiation, AClientIsToldOfAHelloRequestOnceARead) {
  Tls12ServerPeer p;
  ASSERT_NO_FATAL_FAILURE(p.handshake());
  p.send({p.request()});
  EXPECT_EQ(p.r.events, (Events{"open", "renegotiation"}));
  p.send({p.data("ahead "), p.request(), p.request(), p.data("behind")});
  EXPECT_EQ(p.r.data, "ahead behind");
  ASSERT_GE(p.r.events.size(), 4u);
  EXPECT_EQ(p.r.events[2], "renegotiation");
  EXPECT_EQ(std::count(p.r.events.begin(), p.r.events.end(), "renegotiation"),
      2);
  p.send({p.data(" after")});
  EXPECT_EQ(p.r.data, "ahead behind after");
  EXPECT_EQ(std::count(p.r.events.begin(), p.r.events.end(), "renegotiation"),
      2);
  EXPECT_FALSE(p.r.ended);
}

TEST(TlsRenegotiation, AClientIsNotToldOfTheHelloRequestPastTheCap) {
  Tls12ServerPeer p;
  ASSERT_NO_FATAL_FAILURE(p.handshake());
  // The default cap of four, each told; the fifth ends the connection.
  for (int i = 0; i < 4; i++) {
    p.send({p.request()});
  }
  EXPECT_EQ(std::count(p.r.events.begin(), p.r.events.end(), "renegotiation"),
      4);
  EXPECT_FALSE(p.r.ended);
  p.send({p.request(), p.data("late")});
  EXPECT_TRUE(p.r.ended);
  EXPECT_EQ(p.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(std::count(p.r.events.begin(), p.r.events.end(), "renegotiation"),
      4);
  EXPECT_EQ(p.r.data, "");
}

// A server's tickets follow its handshake, with its first data behind them. A protocol
// that closes once it has its answer hears of them all the same.
TEST(TlsSession, OneThatComesWithDataIsToldFirst) {
  Tls12ServerPeer p(GTLS_VERSION_TLS13);
  p.greeting = "hello";
  GNIO_ConnHandler h = Recorder::handler();
  h.on_tls_session = [](GNIO_Conn *, void * ctx, GNIO_TlsSession * s) {
    static_cast<Recorder *>(ctx)->events.push_back("session");
    gnio_tls_session_release(s);
  };
  ASSERT_NO_FATAL_FAILURE(p.start(h));
  for (int i = 0; i < 20 && p.r.data.empty(); i++) {
    ASSERT_NO_FATAL_FAILURE(p.turn());
  }
  ASSERT_EQ(p.r.data, "hello");
  ASSERT_GE(p.r.events.size(), 3u);
  EXPECT_EQ(p.r.events[0], "open");
  EXPECT_EQ(p.r.events[1], "session");
  EXPECT_EQ(p.r.events.back(), "data");
}

TEST(TlsEnd, ThePeersAlertIsTold) {
  struct Seen : Recorder {
    GTLS_Result failure = GTLS_OK;
    unsigned theirs = 0;
    unsigned ours = 0;
  } r;
  Endpoint e(false); // for 127.0.0.1 only
  Net n;
  Client c("toy.test");
  GNIO_ConnHandler h = Recorder::handler();
  h.on_end = [](GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
    // Readable until this returns.
    Seen * s = static_cast<Seen *>(static_cast<Recorder *>(ctx));
    s->failure = gnio_conn_tls_failure(conn);
    s->theirs = gnio_conn_tls_peer_alert(conn);
    s->ours = gnio_conn_tls_alert(conn);
    s->end_reason = reason;
    s->ended = true;
  };
  ASSERT_EQ(n.open(h, static_cast<Recorder *>(&r)), GNIO_OK);
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  EXPECT_EQ(gnio_conn_tls_peer_alert(n.conn), 0u);
  exchange(n, c);
  EXPECT_EQ(r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(r.failure, GTLS_ERR_ALERT);
  EXPECT_NE(r.theirs, 0u);
  EXPECT_EQ(r.theirs, gtls_conn_alert(c.conn));
  EXPECT_EQ(r.ours, 0u);
  EXPECT_EQ(gnio_conn_tls_peer_alert(nullptr), 0u);
}

// A response cut short: the bytes all arrive, and the stream ends without
// close_notify, so the client knows it is not whole.
TEST(TlsTruncatedClose, EveryByteArrivesAndNoCloseNotifyFollows) {
  Session s(1000); // the peer's window: 1000 bytes unread at most
  s.open(false, false);
  s.exchange_granted();
  ASSERT_TRUE(s.c.connected());
  const std::string body(40000, 'b');
  // In two writes: the first is sealed at once, and the second waits, unsealed,
  // for the transport to take it.
  for (size_t at = 0; at < body.size(); at += body.size() / 2) {
    ASSERT_EQ(gnio_conn_write(s.n.conn,
                  reinterpret_cast<const uint8_t *>(body.data()) + at,
                  body.size() / 2),
        GNIO_OK);
  }
  ASSERT_EQ(gnio_conn_close_truncated(s.n.conn, 60000, 1000, 65536), GNIO_OK);
  EXPECT_FALSE(gnio_script_peer_saw_fin(s.n.script));
  for (int i = 0; i < 200 && !gnio_script_peer_saw_fin(s.n.script); i++) {
    ASSERT_EQ(gnio_script_peer_read(s.n.script, 1000), GNIO_OK);
    s.n.run();
    s.c.step(s.n);
  }
  ASSERT_TRUE(gnio_script_peer_saw_fin(s.n.script));
  s.c.step(s.n);
  EXPECT_EQ(s.c.plain, body);
  EXPECT_FALSE(gtls_conn_peer_closed(s.c.conn)) << "a close_notify was sent";
  EXPECT_EQ(gtls_conn_stream_eof(s.c.conn), GTLS_ERR_TRUNCATED);
  ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK);
  s.n.run();
  EXPECT_EQ(s.r.end_reason, GNIO_END_CLOSED);
  EXPECT_FALSE(gnio_script_closed_abortively(s.n.script));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
