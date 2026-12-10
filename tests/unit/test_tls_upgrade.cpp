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
  Up() {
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

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
