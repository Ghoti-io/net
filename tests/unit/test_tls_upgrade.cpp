/**
 * @file
 *
 * TLS as an upgrade: the toy line protocol's STARTTLS, the reply sent in the
 * clear ahead of the handshake, and the refusal of plaintext that came with
 * or before the command (RFC 3207 section 4.2).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"
#include "toy_line.h"

#include <memory>

using namespace tlsfx;

namespace {

// The toy protocol with TLS configured, over the scripted peer.
struct Up {
  ToyLine t;
  Counter k;
  Endpoint e{true, 1};
  Net n;
  std::unique_ptr<Client> c;
  // @p hold, when not 0, is the connection's `hold_bytes`: the most it
  // reads from the transport at a time.
  // @p window is the peer's receive window (gnio_script_create()).
  explicit Up(size_t hold = 0, size_t window = GNIO_SCRIPT_UNLIMITED)
      : n(window) {
    if (hold) {
      n.limits.hold_bytes = hold;
    }
    t.tls = e.ep;
    t.counter = &k.iface;
    GNIO_ConnHandler h = ToyLine::handler();
    EXPECT_EQ(n.open(h, &t), GNIO_OK);
    t.conn = n.conn;
    EXPECT_EQ(gnio_conn_start(n.conn), GNIO_OK);
    n.run();
  }
  // The peer's TLS client, from the byte the connection sends next.
  void client() {
    c.reset(new Client("toy.test", {"toyline"}));
    size_t len = 0;
    gnio_script_received(n.script, &len);
    c->taken = len;
  }
  void starttls() {
    n.send("STARTTLS\r\n");
    n.run();
    ASSERT_EQ(t.upgrade_result, GNIO_OK);
    client();
    exchange(n, *c);
    ASSERT_TRUE(c->connected());
  }
};

} // namespace

TEST(TlsUpgrade, StartTlsUpgradesAndTheProtocolCarriesOn) {
  Up u;
  u.n.send("EHLO peer\r\n");
  u.n.run();
  EXPECT_EQ(u.n.received(), "220 toy ready\r\n250-toy\r\n250 STARTTLS\r\n");
  u.n.send("STARTTLS\r\n");
  u.n.run();
  // The reply is in the clear, before any record.
  std::string r = u.n.received();
  ASSERT_GE(r.size(), 49u);
  EXPECT_EQ(r.substr(38, 11), "220 ready\r\n");
  EXPECT_EQ(u.t.upgrade_result, GNIO_OK);
  EXPECT_TRUE(gnio_conn_is_tls(u.n.conn));
  u.client();
  exchange(u.n, *u.c);
  ASSERT_TRUE(u.c->connected());
  EXPECT_EQ(u.t.tls_ready_calls, 1u);
  EXPECT_EQ(u.k.in_progress, 0u);
  EXPECT_EQ(u.k.begun, 1u);
  const unsigned char * p = nullptr;
  size_t len = 0;
  ASSERT_EQ(gnio_conn_tls_alpn(u.n.conn, &p, &len), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(p), len), "toyline");
  u.c->write("ECHO over tls\r\nEHLO again\r\n");
  u.c->step(u.n);
  u.n.run();
  u.c->step(u.n);
  EXPECT_EQ(u.c->plain, "250 over tls\r\n250 toy\r\n");
  u.c->write("STARTTLS\r\n");
  u.c->step(u.n);
  u.n.run();
  u.c->step(u.n);
  EXPECT_EQ(u.c->plain.substr(23), "454 TLS not available\r\n");
  EXPECT_FALSE(u.t.ended);
}

// With the peer reading slowly, the plaintext reply is still in part queued
// when the client's hello arrives: every byte of it goes out before the
// first byte of TLS.
TEST(TlsUpgrade, TheReplyGoesOutWholeBeforeTheFirstTlsByte) {
  Up u(0, 0);
  u.n.send("STARTTLS\r\n");
  u.n.run();
  ASSERT_EQ(u.t.upgrade_result, GNIO_OK);
  const std::string clear = "220 toy ready\r\n220 ready\r\n";
  ASSERT_EQ(gnio_script_peer_read(u.n.script, 20), GNIO_OK);
  u.n.run();
  ASSERT_EQ(u.n.received(), clear.substr(0, 20));
  u.c.reset(new Client("toy.test", {"toyline"}));
  u.c->taken = clear.size();
  u.c->step(u.n); // the hello
  u.n.run();      // the server's first flight, queued behind the reply
  ASSERT_EQ(gnio_script_peer_read(u.n.script, 8), GNIO_OK);
  u.n.run();
  ASSERT_GE(u.n.received().size(), clear.size());
  EXPECT_EQ(u.n.received().substr(0, clear.size()), clear)
      << "a TLS byte went out inside the plaintext reply";
  ASSERT_EQ(gnio_script_peer_read(u.n.script, 1 << 20), GNIO_OK);
  exchange(u.n, *u.c);
  EXPECT_TRUE(u.c->connected());
  EXPECT_EQ(u.n.received().substr(0, clear.size()), clear);
}

TEST(TlsUpgrade, PlaintextAfterTheCommandIsRefusedAndTheConnectionEnds) {
  Up u;
  u.n.send("STARTTLS\r\nNOOP\r\n");
  u.n.run();
  EXPECT_EQ(u.t.upgrade_result, GNIO_ERR_REFUSED);
  EXPECT_EQ(u.t.end_reason, GNIO_END_TLS_INJECTED);
  EXPECT_TRUE(gnio_script_closed_abortively(u.n.script));
  EXPECT_EQ(u.n.received().find("250 ok"), std::string::npos);
  EXPECT_EQ(u.k.begun, 0u);
  EXPECT_EQ(u.t.tls_ready_calls, 0u);
}

// Bytes past the command that the connection had not yet read (here, past
// its hold_bytes of 10) are not seen as injected: they are read after the
// upgrade, as TLS, and fail the handshake. Nothing is delivered either way.
TEST(TlsUpgrade, PlaintextNotYetReadIsReadAsTlsAndFailsTheHandshake) {
  Up u(10);
  u.n.send("STARTTLS\r\nNOOP\r\n");
  u.n.run();
  EXPECT_EQ(u.t.upgrade_result, GNIO_OK);
  EXPECT_EQ(u.t.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(u.n.received().find("250 ok"), std::string::npos);
  EXPECT_EQ(u.t.tls_ready_calls, 0u);
  EXPECT_EQ(u.k.begun, u.k.ended);
}

// The peer's end of stream during the upgrade's handshake ends the
// connection as closed, abortively, and the protocol never hears of TLS.
TEST(TlsUpgrade, EofDuringTheHandshakeEndsClosed) {
  Up u;
  u.n.send("STARTTLS\r\n");
  u.n.run();
  ASSERT_EQ(u.t.upgrade_result, GNIO_OK);
  ASSERT_EQ(gnio_script_fin(u.n.script), GNIO_OK);
  u.n.run();
  EXPECT_TRUE(u.t.ended);
  EXPECT_EQ(u.t.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(gnio_script_closed_abortively(u.n.script));
  EXPECT_EQ(u.t.tls_ready_calls, 0u);
  EXPECT_EQ(u.k.begun, 1u);
  EXPECT_EQ(u.k.ended, 1u);
}

TEST(TlsUpgrade, HeldBytesRefuseTheUpgrade) {
  Recorder r;
  Endpoint e;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  n.send("early");
  n.run();
  ASSERT_EQ(gnio_conn_held(n.conn), 5u);
  GNIO_TlsStart st{};
  EXPECT_EQ(gnio_conn_start_tls(n.conn, e.ep, &st), GNIO_ERR_REFUSED);
  EXPECT_EQ(r.end_reason, GNIO_END_TLS_INJECTED);
  EXPECT_EQ(r.data, "");
}

TEST(TlsUpgrade, SecondUpgradeIsRefused) {
  Up u;
  u.n.send("STARTTLS\r\n");
  u.n.run();
  ASSERT_EQ(u.t.upgrade_result, GNIO_OK);
  GNIO_TlsStart st{};
  EXPECT_EQ(gnio_conn_start_tls(u.n.conn, u.e.ep, &st), GNIO_ERR_INVALID)
      << "during the handshake";
  u.client();
  exchange(u.n, *u.c);
  ASSERT_TRUE(u.c->connected());
  EXPECT_EQ(gnio_conn_start_tls(u.n.conn, u.e.ep, &st), GNIO_ERR_INVALID)
      << "after it";
  EXPECT_EQ(u.k.begun, 1u);
  EXPECT_FALSE(u.t.ended);
  // TLS from the start: no upgrade either.
  Recorder r;
  Endpoint e;
  Net n;
  Client c;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  EXPECT_EQ(start_tls(n, e), GNIO_ERR_INVALID);
  exchange(n, c);
  EXPECT_EQ(start_tls(n, e), GNIO_ERR_INVALID);
  EXPECT_FALSE(r.ended);
}

TEST(TlsUpgrade, AnUpgradeAfterTheProtocolShutItsSideIsRefused) {
  Recorder r;
  Endpoint e;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_shutdown_write(n.conn), GNIO_OK);
  GNIO_TlsStart st{};
  EXPECT_EQ(gnio_conn_start_tls(n.conn, e.ep, &st), GNIO_ERR_INVALID);
  EXPECT_FALSE(gnio_conn_is_tls(n.conn));
}

TEST(TlsUpgrade, TheUpgradeIsUnderTheLoopCap) {
  Up u;
  u.k.cap = 0;
  u.n.send("STARTTLS\r\n");
  u.n.run();
  EXPECT_EQ(u.t.upgrade_result, GNIO_ERR_LIMIT);
  EXPECT_EQ(u.t.end_reason, GNIO_END_LIMIT);
  EXPECT_EQ(u.k.refused, 1u);
}

TEST(TlsUpgrade, ConnectionDestroyedInOnTlsReadyCancelsTheCall) {
  ToyLine t;
  Endpoint e;
  Net n;
  Gate g(gnio_script_transport(n.script));
  t.tls = e.ep;
  GNIO_ConnHandler h = ToyLine::handler();
  h.on_tls_ready = [](GNIO_Conn * conn, void * ctx) {
    static_cast<ToyLine *>(ctx)->tls_ready_calls++;
    gnio_conn_destroy(conn);
  };
  ASSERT_EQ(gnio_conn_create(gnio_budget_allocator(n.budget), &n.limits,
      &g.t, gnio_virtual_clock_clock(n.vc), &h, &t, &n.conn), GNIO_OK);
  t.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("STARTTLS\r\n");
  n.run();
  ASSERT_EQ(t.upgrade_result, GNIO_OK);
  size_t len = 0;
  gnio_script_received(n.script, &len);
  Client c;
  c.taken = len;
  for (int i = 0; i < 50 && !c.connected(); i++) {
    n.run();
    c.step(n);
  }
  ASSERT_TRUE(c.connected());
  g.closed = true;
  n.run();
  g.closed = false;
  EXPECT_EQ(t.tls_ready_calls, 0u);
  EXPECT_EQ(gnio_conn_readable(n.conn), GNIO_ERR_CANCELLED);
  EXPECT_EQ(t.tls_ready_calls, 1u);
  EXPECT_EQ(t.end_reason, GNIO_END_LOCAL);
  n.conn = nullptr;
}

TEST(TlsUpgrade, ConnectionClosedInOnTlsReadyEndsIt) {
  ToyLine t;
  Endpoint e;
  Net n;
  t.tls = e.ep;
  GNIO_ConnHandler h = ToyLine::handler();
  h.on_tls_ready = [](GNIO_Conn * conn, void * ctx) {
    static_cast<ToyLine *>(ctx)->tls_ready_calls++;
    EXPECT_EQ(gnio_conn_close(conn, GNIO_END_LOCAL), GNIO_OK);
  };
  ASSERT_EQ(n.open(h, &t), GNIO_OK);
  t.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("STARTTLS\r\n");
  n.run();
  size_t len = 0;
  gnio_script_received(n.script, &len);
  Client c;
  c.taken = len;
  exchange(n, c);
  EXPECT_EQ(t.tls_ready_calls, 1u);
  EXPECT_TRUE(t.ended);
  EXPECT_EQ(t.end_reason, GNIO_END_LOCAL);
  EXPECT_EQ(t.callbacks_after_end, 0u);
}

// A protocol that writes from on_drain, upgrading: the reply queued before
// the upgrade (from the command's own on_data, as a STARTTLS protocol does)
// goes out in the clear, and the drain that follows waits for the
// handshake, since nothing can be written during it. Then it comes once, and
// its write is taken.
namespace drained {
std::vector<GNIO_Result> writes;
GNIO_TlsEndpoint * ep = nullptr;
GNIO_Result early = GNIO_OK;
}
TEST(TlsUpgrade, OnDrainWaitsForTheHandshake) {
  drained::writes.clear();
  Recorder r;
  Endpoint e;
  drained::ep = e.ep;
  Net n;
  GNIO_ConnHandler h = Recorder::handler();
  h.on_drain = [](GNIO_Conn * c, void * ctx) {
    Recorder::self(ctx)->note(gnio_conn_is_tls(c) ? "drain:tls" : "drain");
    if (drained::writes.empty()) {
      drained::writes.push_back(gnio_conn_write(c, u8("more\r\n"), 6));
    }
  };
  h.on_tls_ready = [](GNIO_Conn *, void * ctx) {
    Recorder::self(ctx)->note("tls_ready");
  };
  r.on_data_hook = [](Recorder * rec) {
    ASSERT_EQ(gnio_conn_write(rec->conn, u8("220 ready\r\n"), 11), GNIO_OK);
    GNIO_TlsStart st{};
    ASSERT_EQ(gnio_conn_start_tls(rec->conn, drained::ep, &st), GNIO_OK);
    drained::early = gnio_conn_write(rec->conn, u8("early"), 5);
  };
  ASSERT_EQ(n.open(h, &r), GNIO_OK);
  r.conn = n.conn;
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  n.send("STARTTLS\r\n");
  n.run();
  EXPECT_EQ(drained::early, GNIO_ERR_REFUSED)
      << "a write during the handshake is declined, not invalid";
  EXPECT_EQ(n.received(), "220 ready\r\n");
  EXPECT_TRUE(drained::writes.empty()) << "on_drain during the handshake";
  Client c("toy.test");
  c.taken = n.received().size();
  exchange(n, c);
  ASSERT_TRUE(c.connected());
  c.step(n);
  // The second drain is for the write the first made.
  EXPECT_EQ(r.events, (std::vector<std::string>{"open", "data", "tls_ready",
      "drain:tls", "drain:tls"}));
  ASSERT_EQ(drained::writes.size(), 1u);
  EXPECT_EQ(drained::writes[0], GNIO_OK);
  n.run();
  c.step(n);
  EXPECT_EQ(c.plain, "more\r\n");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
