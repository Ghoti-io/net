/**
 * @file
 *
 * TLS as a client: a dial with TLS against a listener over the loopback
 * interface, what the dialer gives `tls` as the server's name, and a
 * client's upgrade mid-stream over a scripted peer.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/tls/tls_internal.h"
#include "loop_fixture.h"
#include "tls_fixture.h"

#include <chrono>
#include <cstring>
#include <string>
#include <vector>

using loopfx::Client;
using loopfx::Loop;
using loopfx::address;
using tlsfx::ClientEndpoint;
using tlsfx::test_clock;

#define NEEDS_A_LOOP()                                                        \
  if (!GCU_LOOP_SUPPORTED) {                                                  \
    GTEST_SKIP() << "this build has no event loop";                           \
  }

namespace {

// A TLS listener that echoes, on `loop`, recording the name it was asked
// for.
struct TlsServer {
  Loop & loop;
  tlsfx::Endpoint endpoint{true, 1};
  GNIO_Server * server = nullptr;
  GNIO_Loop * attached = nullptr;
  uint16_t port = 0;
  std::string asked;
  GNIO_EndReason ended = GNIO_END_OPEN;

  explicit TlsServer(Loop & l) : loop(l) {
    EXPECT_EQ(gnio_server_create(nullptr, &server), GNIO_OK);
    EXPECT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
    GNIO_ListenerConfig c;
    std::memset(&c, 0, sizeof c);
    c.ctx = this;
    c.tls = endpoint.ep;
    c.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                      void ** out) {
      *out = ctx;
      h->on_open = [](GNIO_Conn * conn, void * ctx) {
        const unsigned char * name = nullptr;
        size_t len = 0;
        TlsServer * s = static_cast<TlsServer *>(ctx);
        if (gnio_conn_tls_server_name(conn, &name, &len) == GTLS_OK && len) {
          s->asked.assign(reinterpret_cast<const char *>(name), len);
        }
      };
      h->on_data = [](GNIO_Conn * conn, void *, const uint8_t * data,
                       size_t len) {
        (void)gnio_conn_write(conn, data, len);
      };
      h->on_end = [](GNIO_Conn * conn, void * ctx, GNIO_EndReason r) {
        static_cast<TlsServer *>(ctx)->ended = r;
        gnio_conn_destroy(conn);
      };
      return GNIO_OK;
    };
    GCU_Socket_Address a = address("127.0.0.1");
    GNIO_Listener * listener = nullptr;
    EXPECT_EQ(gnio_server_listen(server, &a, &c, &listener), GNIO_OK);
    GCU_Socket_Address bound;
    EXPECT_EQ(gnio_listener_address(listener, &bound), GNIO_OK);
    port = bound.port;
  }
  ~TlsServer() {
    EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
    EXPECT_TRUE(loop.until(
        [this] { return gnio_server_outstanding(server) <= 1; }));
    EXPECT_EQ(gnio_server_detach_loop(attached), GNIO_OK);
    EXPECT_TRUE(loop.until([this] {
      return gnio_server_destroy(server, nullptr) == GNIO_OK;
    }));
  }
};

// The outcome, and whether `on_open` had come by then.
struct TlsClient : Client {
  bool open = false;
  bool open_at_outcome = false;
};

GNIO_Result dial(GNIO_Dialer * d, Loop & loop, TlsClient & c,
    GNIO_TlsEndpoint * tls, const char * name, uint16_t port,
    const char * tls_host = nullptr) {
  GCU_Socket_Address a = address("127.0.0.1", port);
  GNIO_DialOptions o = c.options();
  o.handler.on_open = [](GNIO_Conn *, void * ctx) {
    static_cast<TlsClient *>(static_cast<Client *>(ctx))->open = true;
  };
  o.ctx = static_cast<Client *>(&c);
  o.tls = tls;
  o.tls_host = tls_host;
  o.tls_host_len = tls_host ? std::strlen(tls_host) : 0;
  return name ? gnio_dial_name(d, loop.gcu, name, std::strlen(name), port, &o,
                    &c.dial)
              : gnio_dial_address(d, loop.gcu, &a, 1, &o, &c.dial);
}

struct TlsDialer {
  loopfx::Dialer * dialer;
  GNIO_DialerConfig config;
  explicit TlsDialer(Loop & loop) {
    gnio_dialer_config_default(&config);
    config.clock = test_clock();
    dialer = new loopfx::Dialer(loop, &config);
  }
  ~TlsDialer() {
    delete dialer;
  }
  GNIO_Dialer * get() {
    return dialer->d;
  }
};

} // namespace

TEST(DialTls, CompletesAgainstAListener) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsServer server(loop);
  TlsDialer dialer(loop);
  ClientEndpoint client;
  TlsClient c;
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, nullptr, server.port,
                "toy.test"),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  EXPECT_FALSE(c.open) << "the outcome comes at the connect";
  ASSERT_TRUE(loop.until([&] { return c.open; }));
  EXPECT_TRUE(gnio_conn_is_tls(c.conn));
  EXPECT_EQ(gnio_conn_tls_version(c.conn), 0x0304);
  const unsigned char * alpn = nullptr;
  size_t len = 0;
  ASSERT_EQ(gnio_conn_tls_alpn(c.conn, &alpn, &len), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(alpn), len), "toyline");
  ASSERT_EQ(c.send("over TLS"), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.read.size() >= 8; }));
  EXPECT_EQ(c.read, "over TLS");
  EXPECT_EQ(server.asked, "toy.test"); // it answered, so it is open
  c.destroy();
}

TEST(DialTls, ADialHoldsItsEndpoint) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsDialer dialer(loop);
  ClientEndpoint client;
  TlsClient c;
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, nullptr, 9, "toy.test"),
      GNIO_OK);
  // Until the dial's outcome, or its release once canceled.
  GNIO_Result r = gnio_tls_endpoint_destroy(client.ep, nullptr);
  if (r == GNIO_OK) {
    client.ep = nullptr;
  }
  EXPECT_EQ(r, GNIO_ERR_REFUSED);
  EXPECT_EQ(gnio_dial_cancel(c.dial), GNIO_OK);
  EXPECT_TRUE(loop.until(
      [&] { return gnio_dialer_outstanding(dialer.get()) == 0; }));
}

TEST(DialTls, TrailingDotIsDroppedForTls) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsServer server(loop);
  TlsDialer dialer(loop);
  ClientEndpoint client;
  TlsClient c;
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, nullptr, server.port,
                "toy.test."),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.open || c.ended != GNIO_END_OPEN; }));
  ASSERT_TRUE(c.open) << gnio_end_reason_string(c.ended);
  ASSERT_TRUE(loop.until([&] { return !server.asked.empty(); }));
  EXPECT_EQ(server.asked, "toy.test");
}

TEST(DialTls, TheDialedNameIsVerified) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsServer server(loop);
  TlsDialer dialer(loop);
  ClientEndpoint client;
  // The plain identity's certificate names 127.0.0.1 and no other.
  TlsClient c;
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, "127.0.0.1", server.port),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.ended != GNIO_END_OPEN || c.open; }));
  // The default identity is toy's, which does not name this address: an IP
  // literal is never sent as server_name (RFC 6066, section 3).
  EXPECT_FALSE(c.open);
  EXPECT_EQ(c.ended, GNIO_END_TLS_FAILED);
  EXPECT_EQ(server.asked, "");
}

// A client checks its server's chain, so the revocation store is given to
// `tls` in a client's context.
TEST(DialTls, AClientContextHasTheRevocationStore) {
  GCERT_RevocationStore * store = nullptr;
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
  GNIO_TlsRef * ref = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, store, nullptr, nullptr, &ref),
      GNIO_OK);
  {
    ClientEndpoint client(false);
    client.ec.revocation_store = ref;
    ASSERT_EQ(client.make(), GNIO_OK);
    const void * status = nullptr;
    const void * revocation = nullptr;
    gnio_tls_endpoint_built_stores(client.ep, &status, &revocation);
    EXPECT_EQ(revocation, store);
    ASSERT_EQ(gnio_tls_ref_release(ref), GNIO_OK);
  }
  gcert_revstore_free(store);
}

TEST(DialTls, TheDialersCountsHoldHandshakesAndBytes) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsServer server(loop);
  TlsDialer dialer(loop);
  ClientEndpoint client;
  TlsClient c;
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, "toy.test", server.port,
                nullptr),
      GNIO_OK);
  ASSERT_EQ(gnio_dial_cancel(c.dial), GNIO_OK); // a name nothing resolves
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, nullptr, server.port,
                "toy.test"),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.open; }));
  ASSERT_EQ(c.send("counted"), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.read.size() >= 7; }));
  c.destroy();
  GNIO_DialerStats st{}; // a count the call leaves out is 0, not chance
  ASSERT_EQ(gnio_dialer_stats(dialer.get(), &st), GNIO_OK);
  EXPECT_EQ(st.handshakes_started, 1u);
  EXPECT_EQ(st.handshakes_completed, 1u);
  EXPECT_EQ(st.ends[GNIO_END_LOCAL], 1u);
  EXPECT_GT(st.bytes_in, 7u);
  EXPECT_GT(st.bytes_out, 7u);
}

// The host given is the name `tls` verifies, in place of the dialed one.
TEST(DialTls, AGivenTlsHostIsTheNameVerified) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsServer server(loop);
  TlsDialer dialer(loop);
  ClientEndpoint client;
  TlsClient c;
  ASSERT_EQ(dial(dialer.get(), loop, c, client.ep, "127.0.0.1", server.port,
                "toy.test"),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.open || c.ended != GNIO_END_OPEN; }));
  ASSERT_TRUE(c.open) << gnio_end_reason_string(c.ended);
  ASSERT_TRUE(loop.until([&] { return !server.asked.empty(); }));
  EXPECT_EQ(server.asked, "toy.test");
  c.destroy();
}

// The dialer's handshake time holds its connections' handshakes: here the
// peer completes the connect and says nothing.
TEST(DialTls, TheDialersHandshakeTimeEndsASilentHandshake) {
  NEEDS_A_LOOP();
  Loop loop;
  GCU_Socket * listener = nullptr;
  ASSERT_EQ(gcu_socket_create(&listener, GCU_SOCKET_IPV4, GCU_SOCKET_STREAM,
                nullptr),
      GCU_SOCKET_OK);
  GCU_Socket_Address at = address("127.0.0.1");
  ASSERT_EQ(gcu_socket_bind(listener, &at), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_listen(listener, 4), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_local_address(listener, &at), GCU_SOCKET_OK);
  {
    GNIO_DialerConfig config;
    gnio_dialer_config_default(&config);
    config.timeouts.handshake_ms = 200;
    loopfx::Dialer dialer(loop, &config);
    ClientEndpoint client;
    TlsClient c;
    ASSERT_EQ(dial(dialer.d, loop, c, client.ep, nullptr, at.port,
                  "toy.test"),
        GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
    auto from = std::chrono::steady_clock::now();
    EXPECT_TRUE(loop.until([&] { return c.ended != GNIO_END_OPEN; }));
    EXPECT_EQ(c.ended, GNIO_END_HANDSHAKE_DEADLINE);
    // The dialer's time, not the longer one a connection has unasked.
    GNIO_Timeouts unasked;
    gnio_timeouts_default(&unasked);
    ASSERT_GE(unasked.handshake_ms, 5000u);
    EXPECT_LT(std::chrono::steady_clock::now() - from,
        std::chrono::milliseconds(unasked.handshake_ms / 2));
    GNIO_DialerStats st;
    ASSERT_EQ(gnio_dialer_stats(dialer.d, &st), GNIO_OK);
    EXPECT_EQ(st.handshakes_timed_out, 1u);
    c.destroy();
  }
  (void)gcu_socket_close(listener);
}

// A dial by address has no name of its own to verify.
TEST(DialAddress, TlsWithoutHostIsRefused) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsDialer dialer(loop);
  ClientEndpoint client;
  TlsClient c;
  GNIO_Result r = dial(dialer.get(), loop, c, client.ep, nullptr, 9);
  if (r == GNIO_OK) {
    EXPECT_EQ(gnio_dial_cancel(c.dial), GNIO_OK);
    EXPECT_TRUE(loop.until(
        [&] { return gnio_dialer_outstanding(dialer.get()) == 0; }));
  }
  EXPECT_EQ(r, GNIO_ERR_INVALID);
}

TEST(DialTls, WhatDoesNotFitIsRefused) {
  NEEDS_A_LOOP();
  Loop loop;
  TlsDialer dialer(loop);
  ClientEndpoint client;
  tlsfx::Endpoint server_side;
  TlsClient c;
  EXPECT_EQ(dial(dialer.get(), loop, c, server_side.ep, "toy.test", 443),
      GNIO_ERR_INVALID);
  EXPECT_EQ(dial(dialer.get(), loop, c, server_side.ep, nullptr, 443,
                "toy.test"),
      GNIO_ERR_INVALID);
  // One trailing dot is dropped, and `tls` takes none.
  for (const char * bad : {"toy test", "toy.test..", "."}) {
    EXPECT_EQ(dial(dialer.get(), loop, c, client.ep, nullptr, 443, bad),
        GNIO_ERR_INVALID)
        << bad;
  }
}

TEST(DialTls, AListenerTakesNoClientEndpoint) {
  NEEDS_A_LOOP();
  Loop loop;
  ClientEndpoint client;
  GNIO_Server * server = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &server), GNIO_OK);
  GNIO_Loop * attached = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
  GNIO_ListenerConfig c;
  std::memset(&c, 0, sizeof c);
  c.tls = client.ep;
  c.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
                    void **) { return GNIO_ERR_REFUSED; };
  GCU_Socket_Address a = address("127.0.0.1");
  EXPECT_EQ(gnio_server_listen(server, &a, &c, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_detach_loop(attached), GNIO_OK);
  EXPECT_TRUE(loop.until(
      [&] { return gnio_server_destroy(server, nullptr) == GNIO_OK; }));
}

TEST(DialTls, AClientEndpointTakesNoServerSettings) {
  ClientEndpoint e(false);
  EXPECT_EQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_CLIENT), nullptr);
  e.settings.strict_server_name = GNIO_SNI_STRICT_OFF;
  EXPECT_STREQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_CLIENT),
      "strict_server_name is a server's setting");
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  e.settings.strict_server_name = GNIO_SNI_STRICT_AUTO;
  GTLS_TicketKey key;
  std::memset(&key, 1, sizeof key);
  e.cfg.ticket_keys = &key;
  e.cfg.ticket_key_count = 1;
  EXPECT_STREQ(gnio_tls_settings_problem(&e.settings, GTLS_ROLE_CLIENT),
      "ticket keys are a server's");
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  e.cfg.ticket_keys = nullptr;
  e.cfg.ticket_key_count = 0;
  e.ec.status_store = e.trust;
  EXPECT_EQ(e.make(), GNIO_ERR_INVALID);
  e.ec.status_store = nullptr;
  EXPECT_EQ(e.make(), GNIO_OK);
  GNIO_TlsSettings s = e.settings;
  s.strict_server_name = GNIO_SNI_STRICT_ON;
  EXPECT_EQ(gnio_tls_endpoint_swap(e.ep, &s), GNIO_ERR_INVALID);
}

/* ---- A client's upgrade mid-stream --------------------------------------- */

namespace {

// A connection over a scripted peer, upgraded as a client on "go".
struct Upgrade {
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_Conn * conn = nullptr;
  GNIO_TlsEndpoint * tls = nullptr;
  GNIO_Result upgraded = GNIO_RESULT_COUNT;
  GNIO_EndReason ended = GNIO_END_OPEN;

  explicit Upgrade(GNIO_TlsEndpoint * endpoint) : tls(endpoint) {
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, 1000, 1700000000, &vc),
        GNIO_OK);
    EXPECT_EQ(gnio_script_create(nullptr, vc, GNIO_SCRIPT_UNLIMITED, &script), GNIO_OK);
  }
  void start() {
    GNIO_ConnHandler h;
    std::memset(&h, 0, sizeof h);
    h.on_data = [](GNIO_Conn * c, void * ctx, const uint8_t * data,
                    size_t len) {
      Upgrade * u = static_cast<Upgrade *>(ctx);
      const char * end = static_cast<const char *>(memchr(data, '\n', len));
      if (!end) {
        return;
      }
      GNIO_TlsStart s;
      std::memset(&s, 0, sizeof s);
      s.trailing = len - (size_t)(end + 1 - (const char *)data);
      s.host = "toy.test";
      s.host_len = 8;
      u->upgraded = gnio_conn_start_tls(c, u->tls, &s);
    };
    h.on_end = [](GNIO_Conn *, void * ctx, GNIO_EndReason r) {
      static_cast<Upgrade *>(ctx)->ended = r;
    };
    const GNIO_Transport * t = gnio_script_transport(script);
    ASSERT_EQ(gnio_conn_create(nullptr, nullptr, t,
                  gnio_virtual_clock_clock(vc), &h, this, &conn),
        GNIO_OK);
    ASSERT_EQ(gnio_conn_start(conn), GNIO_OK);
  }
  ~Upgrade() {
    gnio_conn_destroy(conn);
    gnio_script_destroy(script);
    gnio_virtual_clock_destroy(vc);
  }
};

} // namespace

TEST(DialTls, ClientUpgradeRefusesInjectedServerBytes) {
  ClientEndpoint client;
  Upgrade u(client.ep);
  u.start();
  ASSERT_EQ(gnio_script_send(u.script, tlsfx::u8("go\nINJECTED"), 11),
      GNIO_OK);
  ASSERT_EQ(gnio_script_run(u.script, u.conn), GNIO_OK);
  EXPECT_EQ(u.upgraded, GNIO_ERR_REFUSED);
  EXPECT_EQ(u.ended, GNIO_END_TLS_INJECTED);
}

TEST(DialTls, ClientUpgradeSendsItsHello) {
  ClientEndpoint client;
  Upgrade u(client.ep);
  u.start();
  ASSERT_EQ(gnio_script_send(u.script, tlsfx::u8("go\n"), 3), GNIO_OK);
  ASSERT_EQ(gnio_script_run(u.script, u.conn), GNIO_OK);
  EXPECT_EQ(u.upgraded, GNIO_OK);
  size_t len = 0;
  const uint8_t * out = gnio_script_received(u.script, &len);
  // A handshake record (RFC 8446, section 5.1) holding a ClientHello.
  ASSERT_GT(len, 6u);
  EXPECT_EQ(out[0], 22);
  EXPECT_EQ(out[5], 1);
}

TEST(DialTls, TheRoleDecidesWhetherAHostIsGiven) {
  ClientEndpoint client;
  tlsfx::Endpoint server_side;
  Upgrade u(client.ep);
  u.start();
  EXPECT_EQ(gnio_conn_start_tls(u.conn, client.ep, nullptr), GNIO_ERR_INVALID);
  GNIO_TlsStart s;
  std::memset(&s, 0, sizeof s);
  for (const char * bad : {"toy.test.", "toy test", ""}) {
    s.host = bad;
    s.host_len = std::strlen(bad);
    EXPECT_EQ(gnio_conn_start_tls(u.conn, client.ep, &s), GNIO_ERR_INVALID)
        << bad;
  }
  s.host = "toy.test";
  s.host_len = 8;
  EXPECT_EQ(gnio_conn_start_tls(u.conn, server_side.ep, &s), GNIO_ERR_INVALID);
  EXPECT_FALSE(gnio_conn_is_tls(u.conn));
}

TEST(DialTls, AClientHandshakeIsNotCountedAgainstTheLoop) {
  NEEDS_A_LOOP();
  Loop loop;
  ClientEndpoint client;
  struct Upgrader {
    GNIO_TlsEndpoint * tls;
    int asked = 0;
    GNIO_Result results[2] = {GNIO_RESULT_COUNT, GNIO_RESULT_COUNT};
  } u;
  u.tls = client.ep;
  GNIO_ServerConfig sc;
  gnio_server_config_default(&sc);
  sc.limits.max_handshakes_per_loop = 1;
  GNIO_Server * server = nullptr;
  ASSERT_EQ(gnio_server_create(&sc, &server), GNIO_OK);
  GNIO_Loop * attached = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
  GNIO_ListenerConfig c;
  std::memset(&c, 0, sizeof c);
  c.ctx = &u;
  c.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                    void ** out) {
    *out = ctx;
    h->on_data = [](GNIO_Conn * conn, void * ctx, const uint8_t *, size_t) {
      Upgrader * u = static_cast<Upgrader *>(ctx);
      GNIO_TlsStart s;
      std::memset(&s, 0, sizeof s);
      s.host = "toy.test";
      s.host_len = 8;
      u->results[u->asked++ % 2] = gnio_conn_start_tls(conn, u->tls, &s);
    };
    h->on_end = [](GNIO_Conn * conn, void *, GNIO_EndReason) {
      gnio_conn_destroy(conn);
    };
    return GNIO_OK;
  };
  GCU_Socket_Address a = address("127.0.0.1");
  GNIO_Listener * listener = nullptr;
  ASSERT_EQ(gnio_server_listen(server, &a, &c, &listener), GNIO_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(listener, &bound), GNIO_OK);
  {
    TlsDialer dialer(loop);
    TlsClient first, second;
    ASSERT_EQ(dial(dialer.get(), loop, first, nullptr, nullptr, bound.port),
        GNIO_OK);
    ASSERT_EQ(dial(dialer.get(), loop, second, nullptr, nullptr, bound.port),
        GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return first.calls && second.calls; }));
    ASSERT_EQ(first.send("go\n"), GNIO_OK);
    ASSERT_EQ(second.send("go\n"), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return u.asked >= 2; }));
    EXPECT_EQ(u.results[0], GNIO_OK);
    EXPECT_EQ(u.results[1], GNIO_OK);
    first.destroy();
    second.destroy();
  }
  EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
  EXPECT_TRUE(loop.until(
      [&] { return gnio_server_outstanding(server) <= 1; }));
  EXPECT_EQ(gnio_server_detach_loop(attached), GNIO_OK);
  EXPECT_TRUE(loop.until(
      [&] { return gnio_server_destroy(server, nullptr) == GNIO_OK; }));
}

// Bytes a fiber adapter holds were read in plaintext, past whatever the
// fiber has taken: an upgrade over them is refused (RFC 3207, section 4.2).
TEST(DialTls, AFiberAdaptersUnreadBytesRefuseTheUpgrade) {
  GNIO_FiberScheduler idle;
  idle.ctx = nullptr;
  idle.park = [](void *, GNIO_FiberPark *, uint64_t) {
    return GNIO_ERR_UNSUPPORTED;
  };
  idle.wake = [](void *, GNIO_FiberPark *) {};
  GNIO_FiberConn * fc = nullptr;
  ASSERT_EQ(gnio_fiber_conn_create(nullptr, &idle,
                [](void *, GNIO_FiberConn *) {}, nullptr, &fc),
      GNIO_OK);
  GNIO_ConnHandler h;
  void * ctx = nullptr;
  ASSERT_EQ(gnio_fiber_conn_handler(fc, &h, &ctx), GNIO_OK);
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  ASSERT_EQ(gnio_virtual_clock_create(nullptr, 1000, 1700000000, &vc),
      GNIO_OK);
  ASSERT_EQ(gnio_script_create(nullptr, vc, GNIO_SCRIPT_UNLIMITED, &script),
      GNIO_OK);
  GNIO_Conn * conn = nullptr;
  ASSERT_EQ(gnio_conn_create(nullptr, nullptr, gnio_script_transport(script),
                gnio_virtual_clock_clock(vc), &h, ctx, &conn),
      GNIO_OK);
  ASSERT_EQ(gnio_conn_start(conn), GNIO_OK);
  const std::string reply = "220 go ahead\r\nRCPT TO:<injected>\r\n";
  ASSERT_EQ(gnio_script_send(script,
                reinterpret_cast<const uint8_t *>(reply.data()), reply.size()),
      GNIO_OK);
  ASSERT_EQ(gnio_script_run(script, conn), GNIO_OK);
  char buf[14]; // the reply line, and no more
  size_t n = 0;
  ASSERT_EQ(gnio_fiber_conn_read(fc, buf, sizeof buf, &n), GNIO_OK);
  ASSERT_EQ(n, sizeof buf);
  {
    ClientEndpoint client;
    GNIO_TlsStart start;
    std::memset(&start, 0, sizeof start);
    start.host = "toy.test";
    start.host_len = 8;
    // Refused, which ends the connection; the adapter destroys it at its
    // end, so the call says it is gone.
    EXPECT_EQ(gnio_conn_start_tls(conn, client.ep, &start),
        GNIO_ERR_CANCELLED);
    EXPECT_EQ(gnio_fiber_conn_end_reason(fc), GNIO_END_TLS_INJECTED);
    EXPECT_EQ(gnio_fiber_conn_destroy(fc), GNIO_OK);
  }
  gnio_script_destroy(script);
  gnio_virtual_clock_destroy(vc);
}

namespace {

// The echoing server, with a key to seal tickets under.
struct Visits {
  Loop loop;
  TlsServer server{loop};
  TlsDialer dialer{loop};
  Visits() {
    GTLS_TicketKey k;
    std::memset(&k, 0, sizeof k);
    std::memset(k.name, 'k', sizeof k.name);
    std::memset(k.key, 7, sizeof k.key);
    k.not_after = int64_t(1) << 40;
    EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(server.endpoint.ep, &k, 1),
        GNIO_OK);
  }
};

struct Visitor : TlsClient {
  std::vector<std::string> events;
  std::vector<GNIO_TlsSession *> sessions;
  bool resumed = false;
  ~Visitor() {
    for (GNIO_TlsSession * s : sessions) {
      gnio_tls_session_release(s);
    }
  }
  static Visitor * of(void * ctx) {
    return static_cast<Visitor *>(static_cast<Client *>(ctx));
  }
};

// Dial, echo one line, close; `release` gives the session back as soon as the
// dial has been made.
void visit(Visits & v, Visitor & c, GNIO_TlsEndpoint * tls,
    GNIO_TlsSession * session, bool release = false) {
  GCU_Socket_Address a = address("127.0.0.1", v.server.port);
  GNIO_DialOptions o = c.options();
  o.handler.on_open = [](GNIO_Conn * conn, void * ctx) {
    Visitor * c = Visitor::of(ctx);
    c->open = true;
    c->events.push_back("open");
    c->resumed = gnio_conn_tls_resumed(conn);
    (void)gnio_conn_write(conn, reinterpret_cast<const uint8_t *>("hi"), 2);
  };
  o.handler.on_data = [](GNIO_Conn *, void * ctx, const uint8_t *, size_t) {
    Visitor::of(ctx)->events.push_back("data");
  };
  o.handler.on_tls_session = [](GNIO_Conn *, void * ctx,
                                 GNIO_TlsSession * s) {
    Visitor::of(ctx)->events.push_back("session");
    Visitor::of(ctx)->sessions.push_back(s);
  };
  o.ctx = static_cast<Client *>(&c);
  o.tls = tls;
  o.tls_host = "toy.test";
  o.tls_host_len = 8;
  o.session = session;
  ASSERT_EQ(gnio_dial_address(v.dialer.get(), v.loop.gcu, &a, 1, &o, &c.dial),
      GNIO_OK);
  if (release) {
    gnio_tls_session_release(session);
  }
  ASSERT_TRUE(v.loop.until([&] {
    return c.ended != GNIO_END_OPEN
        || (!c.events.empty() && c.events.back() == "data");
  }));
  ASSERT_TRUE(c.open) << gnio_end_reason_string(c.ended);
  c.destroy();
}

} // namespace

TEST(TlsSession, OneIsResumed) {
  NEEDS_A_LOOP();
  Visits v;
  ClientEndpoint client;
  Visitor first;
  visit(v, first, client.ep, nullptr);
  EXPECT_FALSE(first.resumed);
  ASSERT_FALSE(first.sessions.empty());
  EXPECT_EQ(first.events[0], "open");
  GTLS_SessionInfo info;
  ASSERT_EQ(gnio_tls_session_info(first.sessions[0], &info), GNIO_OK);
  EXPECT_EQ(info.version, 0x0304);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(info.host),
                info.host_len),
      "toy.test");
  EXPECT_EQ(gnio_tls_session_info(nullptr, &info), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_tls_session_info(first.sessions[0], nullptr),
      GNIO_ERR_INVALID);
  Visitor second;
  visit(v, second, client.ep, first.sessions[0]);
  EXPECT_TRUE(second.resumed);
}

// A visit that writes early from `on_dialed`, and what became of it.
struct Early {
  std::string first;
  std::string echoed;
  GNIO_Result wrote = GNIO_ERR_INTERNAL;
  GNIO_Result after = GNIO_ERR_INTERNAL;
  size_t taken = 0;
  GTLS_EarlyStatus status = GTLS_EARLY_NONE;
  bool open = false;
};

void early_visit(Visits & v, GNIO_TlsEndpoint * tls, GNIO_TlsSession * session,
    Early & got, int offer = 1) {
  Visitor c;
  static Early * out;
  out = &got;
  GCU_Socket_Address a = address("127.0.0.1", v.server.port);
  GNIO_DialOptions o = c.options();
  o.handler.on_open = [](GNIO_Conn * conn, void *) {
    out->open = true;
    size_t n = 0;
    out->after = gnio_conn_write_early(
        conn, reinterpret_cast<const uint8_t *>("x"), 1, &n);
    (void)gnio_conn_tls_early_status(conn, &out->status);
    // What the server has not had goes now.
    size_t had = out->status == GTLS_EARLY_ACCEPTED ? out->taken : 0;
    std::string rest = out->first.substr(had) + "+more";
    (void)gnio_conn_write(conn,
        reinterpret_cast<const uint8_t *>(rest.data()), rest.size());
  };
  o.handler.on_data = [](GNIO_Conn *, void *, const uint8_t * d, size_t n) {
    out->echoed.append(reinterpret_cast<const char *>(d), n);
  };
  o.ctx = static_cast<Client *>(&c);
  o.on_dialed = [](void * user, GNIO_Dial *, GNIO_Result result,
                    GNIO_Conn * conn, const GNIO_DialReport *) {
    static_cast<Client *>(user)->conn = conn;
    if (result == GNIO_OK) {
      out->wrote = gnio_conn_write_early(conn,
          reinterpret_cast<const uint8_t *>(out->first.data()),
          out->first.size(), &out->taken);
    }
  };
  o.tls = tls;
  o.tls_host = "toy.test";
  o.tls_host_len = 8;
  o.session = session;
  o.offer_early_data = offer;
  ASSERT_EQ(gnio_dial_address(v.dialer.get(), v.loop.gcu, &a, 1, &o, &c.dial),
      GNIO_OK);
  // The caller says what had to come.
  (void)v.loop.until([&] {
    return got.echoed.size() >= got.first.size() + 5;
  });
  c.destroy();
}

TEST(TlsSession, EarlyDataIsWrittenWhileTheHandshakeRuns) {
  NEEDS_A_LOOP();
  // Accepted, refused, more than is permitted, and a session that permits none.
  struct Case {
    uint32_t allowed;
    bool refused;
    size_t taken;
    GTLS_EarlyStatus status;
  };
  for (const Case & k : {Case{1024, false, 14, GTLS_EARLY_ACCEPTED},
           Case{1024, true, 14, GTLS_EARLY_REJECTED},
           Case{4, false, 0, GTLS_EARLY_ACCEPTED},
           Case{0, false, 0, GTLS_EARLY_NONE}}) {
    SCOPED_TRACE(std::to_string(k.allowed) + (k.refused ? " refused" : ""));
    Visits v;
    if (k.allowed) {
      v.server.endpoint.sc->cfg.max_early_data = k.allowed;
      v.server.endpoint.sc->cfg.anti_replay =
          k.refused ? +[](void *, const GTLS_EarlyOffer *) { return 0; }
                    : +[](void *, const GTLS_EarlyOffer *) { return 1; };
      ASSERT_EQ(gnio_tls_endpoint_swap(v.server.endpoint.ep,
                    &v.server.endpoint.settings),
          GNIO_OK);
    }
    ClientEndpoint client(false);
    client.cfg.max_early_data = 1024;
    ASSERT_EQ(client.make(), GNIO_OK);
    Visitor first;
    visit(v, first, client.ep, nullptr);
    ASSERT_FALSE(first.sessions.empty());
    Early got;
    got.first = "these go first";
    early_visit(v, client.ep, first.sessions[0], got);
    ASSERT_TRUE(got.open);
    EXPECT_EQ(got.wrote, k.allowed ? GNIO_OK : GNIO_ERR_REFUSED);
    EXPECT_EQ(got.taken, k.taken);
    EXPECT_EQ(got.status, k.status);
    EXPECT_EQ(got.after, GNIO_ERR_REFUSED);
    EXPECT_EQ(got.echoed, "these go first+more");
  }
}

TEST(TlsSession, EarlyDataIsOfferedOnlyWhenAsked) {
  NEEDS_A_LOOP();
  Visits v;
  v.server.endpoint.sc->cfg.max_early_data = 1024;
  v.server.endpoint.sc->cfg.anti_replay =
      +[](void *, const GTLS_EarlyOffer *) { return 1; };
  ASSERT_EQ(gnio_tls_endpoint_swap(
                v.server.endpoint.ep, &v.server.endpoint.settings),
      GNIO_OK);
  ClientEndpoint client(false);
  client.cfg.max_early_data = 1024;
  ASSERT_EQ(client.make(), GNIO_OK);
  Visitor first;
  visit(v, first, client.ep, nullptr);
  ASSERT_FALSE(first.sessions.empty());
  Early got;
  got.first = "after the handshake";
  early_visit(v, client.ep, first.sessions[0], got, 0);
  ASSERT_TRUE(got.open);
  EXPECT_EQ(got.wrote, GNIO_ERR_REFUSED);
  EXPECT_EQ(got.taken, 0u);
  EXPECT_EQ(got.status, GTLS_EARLY_NONE);
  EXPECT_EQ(got.echoed, "after the handshake+more");
}

TEST(TlsSession, ATls13OneIsOfferedOnce) {
  NEEDS_A_LOOP();
  Visits v;
  ClientEndpoint client;
  Visitor first;
  visit(v, first, client.ep, nullptr);
  ASSERT_FALSE(first.sessions.empty());
  Visitor second;
  visit(v, second, client.ep, first.sessions[0]);
  ASSERT_TRUE(second.resumed);
  Visitor third;
  visit(v, third, client.ep, first.sessions[0]);
  EXPECT_FALSE(third.resumed);
}

TEST(TlsSession, ATls12OneServesAgain) {
  NEEDS_A_LOOP();
  Visits v;
  v.server.endpoint.sc->cfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(gnio_tls_endpoint_swap(v.server.endpoint.ep,
                &v.server.endpoint.settings),
      GNIO_OK);
  ClientEndpoint client(false);
  client.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  ASSERT_EQ(client.make(), GNIO_OK);
  Visitor first;
  visit(v, first, client.ep, nullptr);
  ASSERT_EQ(first.sessions.size(), 1u);
  EXPECT_EQ(first.events[0], "open");
  for (int i = 0; i < 2; i++) {
    Visitor again;
    visit(v, again, client.ep, first.sessions[0]);
    EXPECT_TRUE(again.resumed) << i;
  }
}

// A resumed handshake checks no certificate, so a session made under settings
// that are gone must not carry their trust over.
TEST(TlsSession, OneOfOtherSettingsIsPassedOver) {
  NEEDS_A_LOOP();
  Visits v;
  ClientEndpoint client;
  ClientEndpoint other;
  Visitor first;
  visit(v, first, client.ep, nullptr);
  ASSERT_GE(first.sessions.size(), 1u);
  Visitor elsewhere;
  visit(v, elsewhere, other.ep, first.sessions[0]);
  EXPECT_FALSE(elsewhere.resumed);
  ASSERT_EQ(gnio_tls_endpoint_swap(client.ep, &client.settings), GNIO_OK);
  Visitor after;
  visit(v, after, client.ep, first.sessions[0]);
  EXPECT_FALSE(after.resumed);
  // It was never offered, so this says nothing of a ticket being spent.
  Visitor next;
  ASSERT_FALSE(after.sessions.empty());
  visit(v, next, client.ep, after.sessions[0]);
  EXPECT_TRUE(next.resumed);
}

TEST(TlsSession, ADialHoldsTheOneItIsGiven) {
  NEEDS_A_LOOP();
  tlsfx::Quarantine q; // frees are parked, so one too early is seen
  Visits v;
  ClientEndpoint client(false);
  client.ec.allocator = &q.a;
  ASSERT_EQ(client.make(), GNIO_OK);
  {
    Visitor first;
    visit(v, first, client.ep, nullptr);
    ASSERT_FALSE(first.sessions.empty());
    GNIO_TlsSession * s = first.sessions[0];
    first.sessions.erase(first.sessions.begin());
    Visitor second;
    visit(v, second, client.ep, s, true);
    EXPECT_TRUE(second.resumed);
  }
}

TEST(TlsSession, OneThatHasNoPlaceIsRefused) {
  NEEDS_A_LOOP();
  Visits v;
  ClientEndpoint client;
  Visitor first;
  visit(v, first, client.ep, nullptr);
  ASSERT_FALSE(first.sessions.empty());
  GNIO_DialOptions o = first.options();
  GCU_Socket_Address a = address("127.0.0.1", v.server.port);
  o.session = first.sessions[0];
  GNIO_Dial * d = nullptr;
  GNIO_Result r =
      gnio_dial_address(v.dialer.get(), v.loop.gcu, &a, 1, &o, &d);
  if (r == GNIO_OK) {
    EXPECT_EQ(gnio_dial_cancel(d), GNIO_OK);
  }
  EXPECT_EQ(r, GNIO_ERR_INVALID);
  // A server offers none.
  Net n;
  Recorder rec;
  ASSERT_EQ(n.open(Recorder::handler(), &rec), GNIO_OK);
  GNIO_TlsStart st;
  std::memset(&st, 0, sizeof st);
  st.session = first.sessions[0];
  EXPECT_EQ(gnio_conn_start_tls(n.conn, v.server.endpoint.ep, &st),
      GNIO_ERR_INVALID);
  gnio_tls_session_retain(nullptr);
  gnio_tls_session_release(nullptr);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
