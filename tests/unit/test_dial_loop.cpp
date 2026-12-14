/**
 * @file
 *
 * The dialer over real sockets on the loopback interface: the system's
 * resolver and cutil's connect, the socket transport a dialed connection
 * runs on, and what is released when.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/dial/connector_internal.h"
#include "loop_fixture.h"

#include <ghoti.io/cutil/resolver.h>

#include <cerrno>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#define E_REFUSED WSAECONNREFUSED
#else
#define E_REFUSED ECONNREFUSED
#endif

using loopfx::Client;
using loopfx::Dialer;
using loopfx::EchoServer;
using loopfx::Loop;
using loopfx::address;

#define NEEDS_A_LOOP()                                                        \
  if (!GCU_LOOP_SUPPORTED) {                                                  \
    GTEST_SKIP() << "this build has no event loop";                           \
  }

namespace {

// A port with nothing listening on it: bound, read and closed again.
uint16_t closed_port() {
  GCU_Socket * s = nullptr;
  EXPECT_EQ(gcu_socket_create(&s, GCU_SOCKET_IPV4, GCU_SOCKET_STREAM, nullptr),
      GCU_SOCKET_OK);
  GCU_Socket_Address a = address("127.0.0.1");
  EXPECT_EQ(gcu_socket_bind(s, &a), GCU_SOCKET_OK);
  EXPECT_EQ(gcu_socket_local_address(s, &a), GCU_SOCKET_OK);
  (void)gcu_socket_close(s);
  return a.port;
}

void echo_once(Loop & loop, Client & c, const std::string & word) {
  ASSERT_EQ(c.send(word), GNIO_OK);
  EXPECT_TRUE(loop.until([&] { return c.read.size() >= word.size(); }));
  EXPECT_EQ(c.read, word);
}

} // namespace

TEST(DialLoopback, LocalhostConnectsToAListenerOnEitherFamily) {
  NEEDS_A_LOOP();
  Loop loop;
  for (const char * ip : {"127.0.0.1", "::1"}) {
    SCOPED_TRACE(ip);
    EchoServer server(loop);
    uint16_t port = server.listen(ip);
    if (!port) {
      ASSERT_STREQ(ip, "::1") << "this host has no IPv6 loopback";
      continue;
    }
    Dialer dialer(loop);
    Client c;
    ASSERT_EQ(dialer.dial(c, "localhost", port), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    if (c.result != GNIO_OK && std::string(ip) == "::1") {
      // A hosts file may name only 127.0.0.1 as localhost.
      EXPECT_EQ(c.report.failure, GNIO_DIAL_REFUSED);
      continue;
    }
    ASSERT_EQ(c.result, GNIO_OK) << c.report.failure;
    echo_once(loop, c, "over the loopback");
    EXPECT_EQ(server.accepted, 1u);
    c.destroy();
  }
}

TEST(DialLoop, ADialedConnectionKnowsWhoItIsWith) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  EXPECT_EQ(c.calls, 0);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  const GNIO_ConnInfo * info = gnio_conn_info(c.conn);
  ASSERT_NE(info, nullptr);
  EXPECT_EQ(info->peer.port, port);
  EXPECT_NE(info->local.port, 0);
  echo_once(loop, c, "hello");
}

TEST(DialLoop, TheCallersConnectionOutlivesItsSocket) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  // The server ends it; the connection stays the caller's to destroy, after
  // its socket has gone.
  echo_once(loop, c, "bye");
  server.stop();
  ASSERT_TRUE(loop.until([&] { return c.ended != GNIO_END_OPEN; }));
  for (int i = 0; i < 20; i++) {
    (void)gcu_loop_run_once(loop.gcu, 1);
  }
  EXPECT_EQ(gnio_conn_end_reason(c.conn), c.ended);
  EXPECT_EQ(gnio_conn_info(c.conn)->peer.port, port);
  c.destroy();
}

TEST(DialLoop, DestroyingTheLoopEndsADialedConnection) {
  NEEDS_A_LOOP();
  Loop loop;
  Client c;
  {
    EchoServer server(loop);
    uint16_t port = server.listen("127.0.0.1");
    ASSERT_NE(port, 0);
    Dialer dialer(loop);
    ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
  }
  loop.destroy();
  EXPECT_NE(c.ended, GNIO_END_OPEN);
  c.destroy();
}

TEST(DialLoop, APortWithNoListenerIsRefused) {
  NEEDS_A_LOOP();
  Loop loop;
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", closed_port())), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  EXPECT_EQ(c.result, GNIO_ERR_IO);
  EXPECT_EQ(c.report.failure, GNIO_DIAL_REFUSED);
  EXPECT_EQ(c.report.os_error, E_REFUSED);
  EXPECT_EQ(c.conn, nullptr);
}

TEST(DialLoop, ADialThroughSocketsNeedsALoop) {
  NEEDS_A_LOOP();
  Loop loop;
  Dialer dialer(loop);
  Client c;
  GNIO_DialOptions o = c.options();
  GCU_Socket_Address a = address("127.0.0.1", 9);
  EXPECT_EQ(gnio_dial_address(dialer.d, nullptr, &a, 1, &o, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_dial_name(dialer.d, nullptr, "localhost", 9, 9, &o, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_dialer_outstanding(dialer.d), 0u);
}

TEST(DialLoop, LoserSocketClosesOnlyAfterItsCompletion) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  struct Seen {
    int closes = 0;
    int pending = 0;
  } seen;
  GNIO_SystemConnector * connector = gnio_dialer_system_connector(dialer.d);
  ASSERT_NE(connector, nullptr);
  connector->hook_ctx = &seen;
  connector->close_socket = [](void * ctx, GCU_Socket * socket,
                                const GCU_Loop_Op * op) {
    Seen * s = static_cast<Seen *>(ctx);
    s->closes++;
    s->pending += gcu_loop_op_is_pending(op);
    (void)gcu_socket_close(socket);
  };
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  // Cancel with the connect in flight.
  ASSERT_TRUE(loop.until([&] {
    GNIO_DialerStats st;
    (void)gnio_dialer_stats(dialer.d, &st);
    return st.attempts == 1;
  }));
  ASSERT_EQ(c.calls, 0);
  ASSERT_EQ(gnio_dial_cancel(c.dial), GNIO_OK);
  ASSERT_TRUE(loop.until(
      [&] { return !gnio_dialer_outstanding(dialer.d); }));
  EXPECT_EQ(seen.closes, 1);
  EXPECT_EQ(seen.pending, 0);
  EXPECT_EQ(c.calls, 0);
}

TEST(DialLoop, AServerWaitsForADialerThatHoldsItsBudget) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  GNIO_Server * other = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &other), GNIO_OK);
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.budget = gnio_server_budget(other);
  Client c;
  {
    Dialer dialer(loop, &config);
    size_t held = 0;
    EXPECT_EQ(gnio_server_destroy(other, &held), GNIO_ERR_REFUSED);
    EXPECT_GE(held, 1u);
    ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
  }
  // The dialer is gone; its connection still holds the budget.
  EXPECT_EQ(gnio_server_destroy(other, nullptr), GNIO_ERR_REFUSED);
  c.destroy();
  // Its socket is released on a later turn of the loop.
  EXPECT_TRUE(loop.until(
      [&] { return gnio_server_destroy(other, nullptr) == GNIO_OK; }));
}

TEST(DialLoop, AServerWithNoDialerOnItsBudgetIsDestroyed) {
  GNIO_Server * other = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &other), GNIO_OK);
  NEEDS_A_LOOP();
  Loop loop;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.budget = gnio_server_budget(other);
  { Dialer dialer(loop, &config); }
  EXPECT_EQ(gnio_server_destroy(other, nullptr), GNIO_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
