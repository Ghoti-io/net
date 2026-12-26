/**
 * @file
 *
 * Dialing through proxies: what a route may be, SOCKS5's half without a connection, and
 * dials over the loopback interface through one proxy and through several, with TLS to
 * either end, down to what each layer does when the other side stops.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/dial/hop_internal.h"
#include "../../src/memory/budget_internal.h"
#include "proxy_fixture.h"
#include "tls_fixture.h"

#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

using loopfx::Client;
using loopfx::Loop;
using proxyfx::Parrot;
using proxyfx::Place;
using proxyfx::Proxy;
using proxyfx::bytes;
using proxyfx::hex;
using tlsfx::ClientEndpoint;
using tlsfx::Endpoint;
using tlsfx::test_clock;

#define NEEDS_A_LOOP()                                                        \
  if (!GCU_LOOP_SUPPORTED) {                                                  \
    GTEST_SKIP() << "this build has no event loop";                           \
  }

namespace {

// The caller's own exchange: an HTTP CONNECT that reads a status and an empty line.
struct Connect {
  std::string credentials;        // sent when asked with a 407
  int begun = 0, ended = 0, released = 0;
  std::function<void()> on_begin; // from inside begin
  std::function<void()> on_feed;
  std::string told; // the last answer

  struct State {
    Connect * c;
    std::string host, in;
    uint16_t port;
    bool said = false;
  };
  static GNIO_HopStep ask(State * s, GNIO_Conn * hop, const std::string & more) {
    const std::string out =
        "CONNECT " + s->host + ":" + std::to_string(s->port) + " HTTP/1.1\r\n" + more + "\r\n";
    const GNIO_Result r =
        gnio_conn_write(hop, reinterpret_cast<const uint8_t *>(out.data()), out.size());
    if (r == GNIO_ERR_OOM) {
      return GNIO_HOP_OOM;
    }
    EXPECT_EQ(r, GNIO_OK);
    return GNIO_HOP_MORE;
  }
  GNIO_HopExchange exchange() {
    GNIO_HopExchange e;
    e.ctx = this;
    e.begin = [](void * ctx, GNIO_Conn * hop, const char * host, uint16_t port,
                  void ** out) -> GNIO_HopStep {
      Connect * c = static_cast<Connect *>(ctx);
      c->begun++;
      State * s = new State{c, host, "", port};
      *out = s;
      const GNIO_HopStep step = ask(s, hop, "");
      if (c->on_begin) {
        c->on_begin();
      }
      return step;
    };
    e.feed = [](void * state, GNIO_Conn * hop, const uint8_t * data, size_t len,
                 size_t * used) -> GNIO_HopStep {
      State * s = static_cast<State *>(state);
      Connect * c = s->c;
      if (c->on_feed) {
        c->on_feed();
      }
      if (c->ended == c->begun) {
        return GNIO_HOP_REFUSED; // s is gone, which the test says
      }
      const size_t had = s->in.size();
      s->in.append(reinterpret_cast<const char *>(data), len);
      const size_t end = s->in.find("\r\n\r\n");
      if (end == std::string::npos) {
        return GNIO_HOP_MORE;
      }
      *used = end + 4 - had;
      s->c->told = s->in.substr(0, end);
      if (s->in.compare(9, 3, "200") == 0) {
        return GNIO_HOP_OPEN;
      }
      if (s->in.compare(9, 3, "407") == 0) {
        if (s->said || s->c->credentials.empty()) {
          return GNIO_HOP_AUTH;
        }
        s->said = true;
        s->in.clear();
        return ask(s, hop, "Proxy-Authorization: " + s->c->credentials + "\r\n");
      }
      return GNIO_HOP_REFUSED;
    };
    e.end = [](void * state) {
      static_cast<State *>(state)->c->ended++;
      delete static_cast<State *>(state);
    };
    e.release = [](void * ctx) { static_cast<Connect *>(ctx)->released++; };
    return e;
  }
};

struct Hops {
  std::vector<GNIO_Hop> list;
  GNIO_Hop & add(GNIO_HopKind kind, const char * host, uint16_t port) {
    GNIO_Hop h;
    std::memset(&h, 0, sizeof h);
    h.kind = kind;
    h.host = host;
    h.host_len = std::strlen(host);
    h.port = port;
    list.push_back(h);
    return list.back();
  }
  GNIO_Hop & socks(uint16_t port, const char * host = "127.0.0.1") {
    return add(GNIO_HOP_SOCKS5, host, port);
  }
  GNIO_Hop & connect(uint16_t port, Connect & c, const char * host = "127.0.0.1") {
    GNIO_Hop & h = add(GNIO_HOP_EXCHANGE, host, port);
    h.exchange = c.exchange();
    return h;
  }
  GNIO_Result make(GNIO_Route ** out) {
    return gnio_route_create(nullptr, list.data(), list.size(), out);
  }
};

GNIO_Hop & with_user(GNIO_Hop & h, const char * user, const char * password) {
  h.username = user;
  h.username_len = std::strlen(user);
  h.password = password;
  h.password_len = std::strlen(password);
  return h;
}

GNIO_Hop & with_tls(GNIO_Hop & h, GNIO_TlsEndpoint * tls, const char * host) {
  h.tls = tls;
  h.tls_host = host;
  h.tls_host_len = std::strlen(host);
  return h;
}

// One dial through a route, and what became of its connection.
struct Through : Client {
  Loop & loop;
  GNIO_DialerConfig config;
  loopfx::Dialer * dialer = nullptr;
  GNIO_TlsEndpoint * tls = nullptr;
  const char * tls_host = "toy.test";
  const GNIO_AddressRule * rule = nullptr;
  uint64_t dial_ms = 0;
  bool open = false, eof = false;
  std::string unsent; // written as there is room
  bool finish = false; // and then this side ends
  std::string failure;

  explicit Through(Loop & l) : loop(l) {
    gnio_dialer_config_default(&config);
    config.clock = test_clock();
  }
  ~Through() {
    destroy();
    delete dialer;
    EXPECT_TRUE(loop.gcu == nullptr || loop.until([] { return gnio_hop_count() == 0; }))
        << gnio_hop_count() << " hops";
  }
  static Through * of(void * ctx) {
    return static_cast<Through *>(static_cast<Client *>(ctx));
  }
  void write() {
    while (!unsent.empty()) {
      const size_t room = gnio_conn_output_room(conn_now);
      if (!room) {
        return;
      }
      const size_t n = unsent.size() < room ? unsent.size() : room;
      const GNIO_Result r =
          gnio_conn_write(conn_now, reinterpret_cast<const uint8_t *>(unsent.data()), n);
      if (r == GNIO_ERR_OOM) { // Whoever wrote is told, and says what becomes of it.
        (void)gnio_conn_close(conn_now, GNIO_END_OOM);
        return;
      }
      ASSERT_EQ(r, GNIO_OK);
      unsent.erase(0, n);
    }
    if (finish) {
      finish = false;
      (void)gnio_conn_shutdown_write(conn_now);
    }
  }
  GNIO_Conn * conn_now = nullptr;
  GNIO_Result start(const GNIO_Route * route, const char * name, uint16_t port) {
    if (!dialer) {
      dialer = new loopfx::Dialer(loop, &config);
    }
    GNIO_DialOptions o = options();
    o.route = route;
    o.tls = tls;
    o.tls_host = tls ? tls_host : nullptr;
    o.tls_host_len = o.tls_host ? std::strlen(o.tls_host) : 0;
    o.address_rule = rule;
    o.dial_ms = dial_ms;
    o.handler.on_open = [](GNIO_Conn * c, void * ctx) {
      of(ctx)->open = true;
      of(ctx)->conn_now = c;
      of(ctx)->write();
    };
    o.handler.on_drain = [](GNIO_Conn * c, void * ctx) {
      of(ctx)->conn_now = c;
      of(ctx)->write();
    };
    o.handler.on_read_eof = [](GNIO_Conn *, void * ctx) { of(ctx)->eof = true; };
    return gnio_dial_name(dialer->d, loop.gcu, name, std::strlen(name), port, &o, &dial);
  }
  // Dial, and wait for the outcome and, with TLS, for the handshake.
  bool run(const GNIO_Route * route, const char * name = "place.test", uint16_t port = 80) {
    const GNIO_Result r = start(route, name, port);
    EXPECT_EQ(r, GNIO_OK);
    if (r != GNIO_OK || !loop.until([this] { return calls > 0; })) {
      return false;
    }
    failure = gnio_dial_failure_string(report.failure);
    return result == GNIO_OK
        && loop.until([this] { return open || ended != GNIO_END_OPEN; }) && open;
  }
  bool echoed(const std::string & word) {
    const size_t had = read.size();
    EXPECT_EQ(send(word), GNIO_OK);
    return loop.until([&] { return read.size() >= had + word.size(); })
        && read.substr(had) == word;
  }
};

std::string noise(size_t n) {
  std::string s(n, 0);
  uint32_t x = 1;
  for (char & c : s) {
    x = x * 1664525 + 1013904223;
    c = static_cast<char>(x >> 24);
  }
  return s;
}

} // namespace

// ---- A route ------------------------------------------------------------------------

TEST(Route, WhatAHopHasToBe) {
  GNIO_Route * r = nullptr;
  Connect c;
  Hops good;
  good.socks(1080, "proxy.test.");
  good.connect(3128, c, "[2001:db8::1]");
  with_user(good.socks(1), "a", "b");
  ASSERT_EQ(good.make(&r), GNIO_OK);
  gnio_route_retain(r);
  gnio_route_release(r);
  EXPECT_EQ(c.released, 0);
  gnio_route_release(r);
  EXPECT_EQ(c.released, 1);

  EXPECT_EQ(gnio_route_create(nullptr, good.list.data(), 0, &r), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_route_create(nullptr, nullptr, 1, &r), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_route_create(nullptr, good.list.data(), 1, nullptr), GNIO_ERR_INVALID);
  gnio_route_retain(nullptr);
  gnio_route_release(nullptr);
  Hops five;
  for (int i = 0; i < 5; i++) {
    five.socks(1);
  }
  EXPECT_EQ(five.make(&r), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_route_create(nullptr, five.list.data(), 4, &r), GNIO_OK);
  gnio_route_release(r);

  const std::string most(255, 'u'), more(256, 'u');
  std::vector<std::pair<const char *, std::function<void(GNIO_Hop &)>>> bad = {
      {"kind", [](GNIO_Hop & h) { h.kind = static_cast<GNIO_HopKind>(3); }},
      {"port", [](GNIO_Hop & h) { h.port = 0; }},
      {"no host", [](GNIO_Hop & h) { h.host = nullptr; }},
      {"empty host", [](GNIO_Hop & h) { h.host_len = 0; }},
      {"IPv6 without brackets", [](GNIO_Hop & h) { h.host = "::1", h.host_len = 3; }},
      {"half of who asks", [](GNIO_Hop & h) { h.username = "u", h.username_len = 1; }},
      {"an empty name", [](GNIO_Hop & h) { with_user(h, "", "p"); }},
      {"an empty password", [](GNIO_Hop & h) { with_user(h, "u", ""); }},
      {"a long name", [&](GNIO_Hop & h) { with_user(h, more.c_str(), "p"); }},
      {"a long password", [&](GNIO_Hop & h) { with_user(h, "u", more.c_str()); }},
      {"no exchange", [](GNIO_Hop & h) { h.kind = GNIO_HOP_EXCHANGE; }},
      {"an exchange with a password",
          [&](GNIO_Hop & h) {
            h.kind = GNIO_HOP_EXCHANGE;
            h.exchange = c.exchange();
            with_user(h, "u", "p");
          }},
  };
  for (auto & [what, change] : bad) {
    Hops one;
    change(one.socks(1));
    r = nullptr;
    EXPECT_EQ(one.make(&r), GNIO_ERR_INVALID) << what;
    EXPECT_EQ(r, nullptr);
  }
  Hops longest;
  with_user(longest.socks(1), most.c_str(), most.c_str());
  ASSERT_EQ(longest.make(&r), GNIO_OK);
  gnio_route_release(r);
  EXPECT_EQ(c.released, 1) << "nothing is released of a route that was not made";
}

TEST(Route, HoldsItsEndpoints) {
  ClientEndpoint client;
  Endpoint server;
  Hops h;
  with_tls(h.socks(1), client.ep, "toy.test.");
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  const GNIO_Result destroyed = gnio_tls_endpoint_destroy(client.ep, nullptr);
  client.ep = destroyed == GNIO_OK ? nullptr : client.ep;
  ASSERT_EQ(destroyed, GNIO_ERR_REFUSED);
  gnio_route_release(r); // The endpoint's own destruction says that it was let go.
  Hops wrong;
  with_tls(wrong.socks(1), server.ep, "toy.test");
  EXPECT_EQ(wrong.make(&r), GNIO_ERR_INVALID);
  Hops nameless;
  with_tls(nameless.socks(1), client.ep, "a..b");
  EXPECT_EQ(nameless.make(&r), GNIO_ERR_INVALID);
}

TEST(Route, IsTheSameHopByHop) {
  ClientEndpoint one, two;
  Connect c, d;
  auto base = [&] {
    Hops h;
    with_tls(with_user(h.socks(1080, "proxy.test"), "u", "p"), one.ep, "toy.test");
    h.connect(3128, c, "other.test");
    return h;
  };
  GNIO_Route * a = nullptr;
  ASSERT_EQ(base().make(&a), GNIO_OK);
  GNIO_DialOptions o;
  std::memset(&o, 0, sizeof o);
  GNIO_PoolKey direct, first;
  ASSERT_EQ(gnio_dial_pool_key("http", "a.test", 6, 80, &o, &direct), GNIO_OK);
  o.route = a;
  ASSERT_EQ(gnio_dial_pool_key("http", "a.test", 6, 80, &o, &first), GNIO_OK);
  EXPECT_FALSE(gnio_pool_key_equal(&direct, &first));

  std::vector<std::pair<bool, std::function<void(Hops &)>>> all = {
      {true, [](Hops &) {}},
      {true, [](Hops & h) { h.list[0].host = "PROXY.test"; }},
      {true, [](Hops & h) { h.list[0].tls_host = "TOY.test"; }},
      {false, [](Hops & h) { h.list.pop_back(); }},
      {false, [](Hops & h) { h.list[0].port = 1081; }},
      {false, [](Hops & h) { h.list[0].host = "proxx.test"; }},
      {false, [&](Hops & h) { h.list[0].tls = two.ep; }},
      {false, [](Hops & h) { h.list[0].tls_host = "tox.test"; }},
      {false, [](Hops & h) { h.list[0].username = "v"; }},
      {false, [](Hops & h) { h.list[0].password = "q"; }},
      {false, [](Hops & h) { h.list[0].password = "pp", h.list[0].password_len = 2; }},
      {false, [&](Hops & h) { h.list[1].exchange = d.exchange(); }},
      {false, [](Hops & h) { std::swap(h.list[0], h.list[1]); }},
  };
  for (size_t i = 0; i < all.size(); i++) {
    Hops h = base();
    all[i].second(h);
    GNIO_Route * b = nullptr;
    ASSERT_EQ(h.make(&b), GNIO_OK) << i;
    EXPECT_EQ(gnio_route_equal(a, b), all[i].first) << i;
    o.route = b;
    GNIO_PoolKey key;
    ASSERT_EQ(gnio_dial_pool_key("http", "a.test", 6, 80, &o, &key), GNIO_OK);
    EXPECT_EQ(gnio_pool_key_equal(&first, &key), all[i].first) << i;
    gnio_route_release(b);
  }
  EXPECT_TRUE(gnio_route_equal(nullptr, nullptr));
  EXPECT_FALSE(gnio_route_equal(a, nullptr));
  gnio_route_release(a);
}

TEST(Route, IsNotForAnAddress) {
  NEEDS_A_LOOP();
  Loop loop;
  Hops h;
  h.socks(1);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  loopfx::Dialer dialer(loop);
  Client c;
  GNIO_DialOptions o = c.options();
  o.route = r;
  GCU_Socket_Address a = loopfx::address("127.0.0.1", 9);
  EXPECT_EQ(gnio_dial_address(dialer.d, loop.gcu, &a, 1, &o, nullptr), GNIO_ERR_INVALID);
  gnio_route_release(r);
}

// ---- SOCKS5, octet by octet ---------------------------------------------------------

namespace {

struct SocksHalf {
  GNIO_Route * route = nullptr;
  GNIO_Socks s;
  std::string said;
  size_t used = 0;
  SocksHalf(const char * host, uint16_t port, bool user = false) {
    Hops h;
    h.socks(1);
    if (user) {
      with_user(h.list[0], "me", "secret");
    }
    EXPECT_EQ(h.make(&route), GNIO_OK);
    gnio_socks_begin(&s, &route->hops[0], host, port);
    take();
  }
  ~SocksHalf() {
    gnio_route_release(route);
  }
  void take() {
    if (s.say_len) {
      said += (said.empty() ? "" : " ")
          + hex(std::string(reinterpret_cast<const char *>(s.say), s.say_len));
      s.say_len = 0;
    }
  }
  // Hear `text` in pieces of `cut`; the step it came to, `used` of it taken.
  GNIO_HopStep hear(const std::string & text, size_t cut) {
    const std::string in = bytes(text);
    GNIO_HopStep step = GNIO_HOP_MORE;
    used = 0;
    while (step == GNIO_HOP_MORE && used < in.size()) {
      const size_t n = std::min(cut, in.size() - used);
      size_t taken = 0;
      step = gnio_socks_feed(&s, reinterpret_cast<const uint8_t *>(in.data()) + used, n, &taken);
      EXPECT_LE(taken, n);
      EXPECT_GT(taken, 0u);
      used += taken;
      take();
    }
    return step;
  }
};

} // namespace

TEST(Socks5, AsksForAPlaceAtEveryCut) {
  const struct {
    const char * host;
    const char * asked;
  } places[] = {
      {"place.test", "050100030a706c6163652e746573740050"},
      {"192.0.2.1", "05010001c00002010050"},
      {"2001:db8::1", "0501000420010db80000000000000000000000010050"},
  };
  // What a proxy says it is bound to is a name, or an address of either family.
  const char * bound[] = {"01000000000000", "04000000000000000000000000000000000000",
      "0304686f73740000", "03000000"};
  for (auto & p : places) {
    for (const char * b : bound) {
      const std::string all = "0500" "050000" + std::string(b) + "ffff";
      for (size_t cut = 1; cut <= all.size() / 2; cut++) {
        SocksHalf s(p.host, 80);
        EXPECT_EQ(s.hear(all, cut), GNIO_HOP_OPEN) << p.host << " " << b << " " << cut;
        EXPECT_EQ(s.said, std::string("050100 ") + p.asked);
        EXPECT_EQ(s.used, all.size() / 2 - 2);
      }
    }
  }
}

TEST(Socks5, SaysWhoAsks) {
  for (size_t cut = 1; cut < 16; cut++) {
    SocksHalf s("a", 443, true);
    EXPECT_EQ(s.hear("0502" "0100" "05000001000000000000", cut), GNIO_HOP_OPEN);
    EXPECT_EQ(s.said, "05020002 01026d6506736563726574 05010003016101bb");
  }
  // It is not said to a proxy that does not want it.
  SocksHalf open("a", 443, true);
  EXPECT_EQ(open.hear("0500" "05000001000000000000", 3), GNIO_HOP_OPEN);
  EXPECT_EQ(open.said, "05020002 05010003016101bb");
}

TEST(Socks5, WhatAProxyMayNotSay) {
  const struct {
    const char * said;
    GNIO_HopStep step;
    int reply;
    bool user;
  } all[] = {
      {"05ff", GNIO_HOP_AUTH, 0, false},      // none of the methods
      {"0400", GNIO_HOP_BROKEN, 0, false},    // SOCKS 4
      {"4854", GNIO_HOP_BROKEN, 0, false},    // "HT"
      {"0502", GNIO_HOP_BROKEN, 0, false},    // one not offered
      {"0501", GNIO_HOP_BROKEN, 0, true},     // GSSAPI, never offered
      {"05020101", GNIO_HOP_AUTH, 0, true},   // it does not know the user
      {"05020500", GNIO_HOP_BROKEN, 0, true}, // not RFC 1929's version
      {"0500050500", GNIO_HOP_REFUSED, 5, false},
      {"05000501000100000000", GNIO_HOP_REFUSED, 1, false},
      {"05000400", GNIO_HOP_BROKEN, 0, false},
      {"0500050000020000", GNIO_HOP_BROKEN, 0, false}, // no such address
  };
  for (auto & a : all) {
    for (size_t cut = 1; cut <= std::strlen(a.said) / 2; cut++) {
      SocksHalf s("a", 1, a.user);
      EXPECT_EQ(s.hear(a.said, cut), a.step) << a.said;
      EXPECT_EQ(s.s.reply, a.reply) << a.said;
    }
  }
}

// ---- Through one proxy --------------------------------------------------------------

TEST(DialRoute, ThroughSocks) {
  NEEDS_A_LOOP();
  Loop loop;
  Place place(loop);
  place.listen();
  Proxy proxy(loop, Proxy::SOCKS);
  proxy.places["place.test"] = place.port;
  proxy.places["v4 c0000201"] = place.port;
  proxy.places["v6 20010db8000000000000000000000001"] = place.port;
  proxy.listen();
  Hops h;
  h.socks(proxy.port);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  // The name is not one that could be looked up here.
  for (const char * name : {"place.test", "place.test.", "192.0.2.1", "[2001:db8::1]"}) {
    Through t(loop);
    ASSERT_TRUE(t.run(r, name)) << t.failure;
    EXPECT_TRUE(t.echoed("over a proxy")) << t.read;
    EXPECT_EQ(t.report.hop, 0u);
    EXPECT_EQ(t.report.peer.port, proxy.port);
    const GNIO_ConnInfo * info = gnio_conn_info(t.conn);
    ASSERT_NE(info, nullptr);
    EXPECT_EQ(info->socket_peer.port, proxy.port);
    EXPECT_EQ(info->peer.port, 0);
    EXPECT_EQ(gnio_conn_loop(t.conn), loop.gcu);
  }
  EXPECT_EQ(proxy.asked,
      (std::vector<std::string>{"place.test 80", "place.test 80", "v4 c0000201 80",
          "v6 20010db8000000000000000000000001 80"}));
  gnio_route_release(r);
}

TEST(DialRoute, ThroughSocksWithAPassword) {
  NEEDS_A_LOOP();
  Loop loop;
  Place place(loop);
  place.listen();
  Proxy proxy(loop, Proxy::SOCKS);
  proxy.user = "me";
  proxy.password = "secret";
  proxy.places["place.test"] = place.port;
  proxy.listen();
  for (const char * password : {"secret", "wrong", ""}) {
    Hops h;
    h.socks(proxy.port);
    if (*password) {
      with_user(h.list[0], "me", password);
    }
    GNIO_Route * r = nullptr;
    ASSERT_EQ(h.make(&r), GNIO_OK);
    Through t(loop);
    if (std::string(password) == "secret") {
      ASSERT_TRUE(t.run(r)) << t.failure;
      EXPECT_TRUE(t.echoed("hello"));
    } else {
      EXPECT_FALSE(t.run(r));
      EXPECT_EQ(t.failure, "proxy authentication");
      EXPECT_EQ(t.report.hop, 1u);
    }
    gnio_route_release(r); // before the connection goes
  }
}

// An allocator that looks in every block it is given back for a password. A
// realloc counts as giving the old block back, since it may move it.
struct Watching {
  static constexpr size_t HEADER = 16;
  std::string secret;
  size_t found = 0;
  GNIO_Allocator a{};
  explicit Watching(const std::string & s) : secret(s) {
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) { return take(ctx, n); };
    a.calloc_fn = [](void * ctx, size_t count, size_t size) {
      void * p = take(ctx, count * size);
      if (p) {
        std::memset(p, 0, count * size);
      }
      return p;
    };
    a.realloc_fn = [](void * ctx, void * p, size_t n) {
      void * q = take(ctx, n);
      if (q && p) {
        const size_t old = size_of(p);
        std::memcpy(q, p, old < n ? old : n);
        give(ctx, p);
      }
      return q;
    };
    a.free_fn = [](void * ctx, void * p) { give(ctx, p); };
  }
  static size_t size_of(void * p) {
    size_t n;
    std::memcpy(&n, static_cast<char *>(p) - HEADER, sizeof n);
    return n;
  }
  static void * take(void *, size_t n) {
    char * raw = static_cast<char *>(std::malloc(HEADER + n));
    if (!raw) {
      return nullptr;
    }
    std::memcpy(raw, &n, sizeof n);
    std::memset(raw + HEADER, 0, n); // nothing of an earlier block's
    return raw + HEADER;
  }
  static void give(void * ctx, void * p) {
    if (!p) {
      return;
    }
    auto * self = static_cast<Watching *>(ctx);
    const std::string block(static_cast<char *>(p), size_of(p));
    if (block.find(self->secret) != std::string::npos) {
      self->found++;
    }
    std::free(static_cast<char *>(p) - HEADER);
  }
};

TEST(DialRoute, APasswordIsNotLeftInAFreedBlock) {
  NEEDS_A_LOOP();
  // Long, and one unit repeated: what is written after it covers only the front
  // of it, so any unit left in a block is the password's.
  const std::string unit = "not-to-be-found-d9f2c1a7/";
  std::string password;
  while (password.size() < 200) {
    password += unit;
  }
  Watching watching(unit);
  {
    Loop loop;
    Place place(loop);
    place.listen();
    Proxy proxy(loop, Proxy::SOCKS);
    proxy.user = "me";
    proxy.password = password;
    proxy.places["place.test"] = place.port;
    proxy.listen();
    Hops h;
    h.socks(proxy.port);
    with_user(h.list[0], "me", password.c_str());
    GNIO_Route * r = nullptr;
    ASSERT_EQ(gnio_route_create(&watching.a, h.list.data(), h.list.size(), &r), GNIO_OK);
    {
      Through t(loop);
      t.config.allocator = &watching.a;
      ASSERT_TRUE(t.run(r)) << t.failure;
      EXPECT_TRUE(t.echoed("hello"));
      gnio_route_release(r); // before the connection goes
    }
  }
  EXPECT_EQ(watching.found, 0u);
}

TEST(DialRoute, ThroughACallersExchange) {
  NEEDS_A_LOOP();
  Loop loop;
  Place place(loop);
  place.hello = "I speak first";
  place.listen();
  Proxy proxy(loop, Proxy::CONNECT);
  proxy.user = "Basic abc";
  proxy.places["place.test"] = place.port;
  proxy.wait_for_place = true; // so its answer and the place's first come together
  proxy.listen();
  Connect c;
  c.credentials = "Basic abc";
  Hops h;
  h.connect(proxy.port, c);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  {
    Through t(loop);
    ASSERT_TRUE(t.run(r)) << t.failure;
    ASSERT_TRUE(loop.until([&] { return t.read.size() >= place.hello.size(); }));
    EXPECT_EQ(t.read, place.hello);
    EXPECT_TRUE(t.echoed("and I second"));
    EXPECT_EQ(c.begun, 1);
    EXPECT_EQ(c.ended, 1);
  }
  c.credentials.clear();
  {
    Through t(loop);
    EXPECT_FALSE(t.run(r));
    EXPECT_EQ(t.failure, "proxy authentication");
    EXPECT_NE(t.report.hop_state, nullptr);
  }
  EXPECT_EQ(c.ended, 2);
  gnio_route_release(r);
  EXPECT_EQ(c.released, 1);
}

TEST(DialRoute, WhatAProxyDoesInstead) {
  NEEDS_A_LOOP();
  Loop loop;
  const struct {
    std::vector<std::string> lines;
    bool silent;
    const char * failure;
    int reply;
  } all[] = {
      {{"0500", "05050001000000000000"}, false, "proxy refused", 5},
      {{"0500", "0502"}, true, "proxy refused", 2},
      {{"05ff"}, true, "proxy authentication", 0},
      {{"485454502f312e31"}, true, "proxy failed", 0},
      {{}, false, "proxy failed", 0},
      {{"0500"}, false, "proxy failed", 0},
      {{}, true, "proxy deadline", 0},
      {{"0500", "050000"}, true, "proxy deadline", 0},
  };
  for (auto & a : all) {
    Parrot proxy(loop);
    for (const std::string & s : a.lines) {
      proxy.lines.push_back(bytes(s));
    }
    proxy.silent = a.silent;
    proxy.listen();
    Hops h;
    h.socks(proxy.port);
    GNIO_Route * r = nullptr;
    ASSERT_EQ(h.make(&r), GNIO_OK);
    Through t(loop);
    t.config.timeouts.hop_ms = 150;
    EXPECT_FALSE(t.run(r));
    EXPECT_EQ(t.result, GNIO_ERR_IO);
    EXPECT_EQ(t.failure, a.failure);
    EXPECT_EQ(t.report.hop_reply, a.reply);
    EXPECT_EQ(t.report.hop, 1u);
    EXPECT_EQ(t.report.peer.port, proxy.port);
    GNIO_DialerStats stats;
    ASSERT_EQ(gnio_dialer_stats(t.dialer->d, &stats), GNIO_OK);
    EXPECT_EQ(stats.failures[t.report.failure], 1u);
    gnio_route_release(r);
  }
}

TEST(DialRoute, TheDialsOwnTimeIsForAllOfIt) {
  NEEDS_A_LOOP();
  Loop loop;
  Parrot proxy(loop);
  proxy.silent = true;
  proxy.listen();
  Hops h;
  h.socks(proxy.port);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  Through t(loop);
  t.dial_ms = 100;
  EXPECT_FALSE(t.run(r));
  EXPECT_EQ(t.failure, "deadline");
  EXPECT_EQ(t.report.hop, 1u);
  gnio_route_release(r);
  Through none(loop);
  none.config.timeouts.hop_ms = 0;
  GNIO_Dialer * d = nullptr;
  EXPECT_EQ(gnio_dialer_create(&none.config, &d), GNIO_ERR_INVALID);
}

TEST(DialRoute, AProxyThatIsNotThere) {
  NEEDS_A_LOOP();
  Loop loop;
  uint16_t gone = 0;
  {
    Parrot proxy(loop);
    proxy.listen();
    gone = proxy.port;
  }
  Hops h;
  h.socks(gone);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  Through t(loop);
  EXPECT_FALSE(t.run(r));
  EXPECT_EQ(t.failure, "refused");
  EXPECT_EQ(t.report.hop, 1u);
  EXPECT_EQ(t.report.peer.port, 0);
  gnio_route_release(r);
}

TEST(DialRoute, TheRuleIsForWhatIsConnectedTo) {
  NEEDS_A_LOOP();
  Loop loop;
  Place place(loop);
  place.listen();
  Proxy proxy(loop, Proxy::SOCKS);
  proxy.places["v4 0a000001"] = place.port;
  proxy.listen();
  Hops h;
  h.socks(proxy.port);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  // The proxy is on this machine, and the place at a private address.
  GNIO_AddressRule rule = {GNIO_ADDRESS_LOOPBACK};
  {
    Through t(loop);
    t.rule = &rule;
    ASSERT_TRUE(t.run(r, "10.0.0.1")) << t.failure;
  }
  Through t(loop);
  rule.allow = GNIO_ADDRESS_PRIVATE;
  t.rule = &rule;
  EXPECT_FALSE(t.run(r, "10.0.0.1"));
  EXPECT_EQ(t.failure, "not allowed");
  gnio_route_release(r);
}

// ---- What is carried ----------------------------------------------------------------

namespace {

// Three routes: one proxy, two, and two with TLS to each and to the place.
struct Chain {
  Loop loop;
  Endpoint identity{true, 1};
  Endpoint nameless{false, 1}; // It takes any name, and its certificate has none.
  ClientEndpoint client;
  Place place{loop};
  Proxy first{loop, Proxy::SOCKS};
  Proxy second{loop, Proxy::CONNECT};
  Connect c;
  GNIO_Route * route = nullptr;
  bool tls;
  explicit Chain(int which, bool named = true) : tls(which == 2) {
    place.listen(!tls ? nullptr : named ? identity.ep : nameless.ep);
    second.places["place.test"] = place.port;
    second.listen(tls ? identity.ep : nullptr);
    first.places["place.test"] = place.port;
    first.places["second.test"] = second.port;
    first.listen(tls ? identity.ep : nullptr);
    Hops h;
    h.socks(first.port);
    if (which > 0) {
      h.connect(second.port, c, "Second.test");
    }
    if (tls) {
      with_tls(h.list[0], client.ep, "toy.test");
      with_tls(h.list[1], client.ep, "toy.test");
    }
    EXPECT_EQ(h.make(&route), GNIO_OK);
  }
  ~Chain() {
    gnio_route_release(route);
  }
};

} // namespace

TEST(DialRoute, ThroughSeveralAndWithTls) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    ASSERT_TRUE(t.run(chain.route)) << t.failure << " " << gnio_end_reason_string(t.ended);
    EXPECT_EQ(gnio_conn_is_tls(t.conn), chain.tls);
    EXPECT_TRUE(t.echoed("hello"));
    if (which > 0) {
      EXPECT_EQ(chain.first.asked[0], "second.test " + std::to_string(chain.second.port));
      EXPECT_EQ(chain.second.asked, std::vector<std::string>{"place.test 80"});
    }
  }
}

TEST(DialRoute, AFailureSaysWhichProxy) {
  NEEDS_A_LOOP();
  Loop loop;
  Proxy first(loop, Proxy::SOCKS);
  Proxy second(loop, Proxy::SOCKS);
  uint16_t gone = 0;
  {
    Parrot p(loop);
    p.listen();
    gone = p.port;
  }
  second.places["place.test"] = gone;
  second.listen();
  first.places["second.test"] = second.port;
  first.listen();
  Hops h;
  h.socks(first.port);
  h.socks(1080, "second.test");
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  Through t(loop);
  EXPECT_FALSE(t.run(r));
  EXPECT_EQ(t.failure, "proxy refused");
  EXPECT_EQ(t.report.hop, 2u);
  EXPECT_EQ(t.report.hop_reply, 5);
  gnio_route_release(r);
}

TEST(DialRoute, TlsWithAProxyThatFails) {
  NEEDS_A_LOOP();
  Loop loop;
  Endpoint identity(false, 1); // It takes any name: the client is to refuse.
  ClientEndpoint client;
  Proxy proxy(loop, Proxy::SOCKS);
  proxy.listen(identity.ep);
  Hops h;
  with_tls(h.socks(proxy.port), client.ep, "nobody.test");
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  Through t(loop);
  EXPECT_FALSE(t.run(r));
  EXPECT_EQ(t.failure, "proxy TLS");
  EXPECT_NE(t.report.hop_tls_failure, GTLS_OK);
  EXPECT_NE(t.report.hop_tls_alert, 0u);
  EXPECT_EQ(t.report.hop_tls_peer_alert, 0u);
  gnio_route_release(r);
  // A proxy that does not speak TLS, and one that says nothing.
  for (bool silent : {false, true}) {
    Parrot parrot(loop);
    parrot.silent = silent;
    parrot.lines = silent ? std::vector<std::string>{}
                          : std::vector<std::string>{"HTTP/1.1 400 What\r\n\r\n"};
    parrot.listen();
    Hops p;
    with_tls(p.socks(parrot.port), client.ep, "toy.test");
    ASSERT_EQ(p.make(&r), GNIO_OK);
    Through u(loop);
    u.config.timeouts.hop_ms = 150;
    EXPECT_FALSE(u.run(r));
    EXPECT_EQ(u.failure, silent ? "proxy deadline" : "proxy TLS");
    gnio_route_release(r);
  }
}

TEST(DialRoute, MuchGoesBothWays) {
  NEEDS_A_LOOP();
  const std::string much = noise(3 << 20);
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    t.unsent = much;
    t.finish = true;
    ASSERT_TRUE(t.run(chain.route)) << t.failure;
    ASSERT_TRUE(chain.loop.until([&] { return t.ended != GNIO_END_OPEN; })) << t.read.size();
    EXPECT_EQ(t.ended, GNIO_END_CLOSED) << gnio_end_reason_string(t.ended);
    EXPECT_TRUE(t.eof);
    EXPECT_TRUE(t.read == much) << t.read.size();
  }
}

TEST(DialRoute, AReaderThatIsBehindLosesNothing) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    chain.place.goodbye = noise(200000);
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    ASSERT_TRUE(t.run(chain.route)) << t.failure;
    // This side has nothing more to say, and reads a little now and then: the place has
    // long finished, and so has the proxy. That this side has closed too is no reason to
    // drop what it has not read, which a connection otherwise does while it is paused.
    gnio_conn_set_keeps(t.conn);
    ASSERT_EQ(gnio_conn_shutdown_write(t.conn), GNIO_OK);
    size_t rounds = 0;
    while (t.ended == GNIO_END_OPEN && rounds++ < 400) {
      ASSERT_EQ(gnio_conn_pause_read(t.conn), GNIO_OK);
      for (int i = 0; i < 3; i++) {
        (void)gcu_loop_run_once(chain.loop.gcu, 1);
      }
      (void)gnio_conn_resume_read(t.conn);
    }
    EXPECT_TRUE(t.read == chain.place.goodbye)
        << t.read.size() << " " << gnio_end_reason_string(t.ended);
  }
}

TEST(DialRoute, WhatCameBeforeTheEndIsThereAfterIt) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    // From what one connection holds to more than all on the way do.
    for (size_t size = 10000; size <= 150000; size += 10000) {
      SCOPED_TRACE(std::to_string(which) + ", " + std::to_string(size));
      Chain chain(which);
      chain.place.goodbye = noise(size);
      Through t(chain.loop);
      t.tls = chain.tls ? chain.client.ep : nullptr;
      ASSERT_TRUE(t.run(chain.route)) << t.failure;
      gnio_conn_set_keeps(t.conn);
      ASSERT_EQ(gnio_conn_pause_read(t.conn), GNIO_OK);
      ASSERT_EQ(gnio_conn_shutdown_write(t.conn), GNIO_OK);
      // The place says all of it and its end, before this side reads any.
      ASSERT_TRUE(chain.loop.until([&] { return !chain.place.ends.empty(); }));
      for (int i = 0; i < 20; i++) {
        (void)gcu_loop_run_once(chain.loop.gcu, 1);
      }
      ASSERT_EQ(t.ended, GNIO_END_OPEN);
      ASSERT_EQ(gnio_conn_resume_read(t.conn), GNIO_OK);
      ASSERT_TRUE(chain.loop.until([&] { return t.ended != GNIO_END_OPEN; }));
      EXPECT_EQ(t.ended, GNIO_END_CLOSED);
      EXPECT_EQ(t.read.size(), size);
      EXPECT_TRUE(t.read == chain.place.goodbye);
    }
  }
}

TEST(DialRoute, AnAbortIsAnAbortAllTheWay) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    {
      Through t(chain.loop);
      t.tls = chain.tls ? chain.client.ep : nullptr;
      ASSERT_TRUE(t.run(chain.route)) << t.failure;
      ASSERT_TRUE(t.echoed("hello"));
      t.destroy(); // nothing said that this was the end
      ASSERT_TRUE(chain.loop.until([&] { return chain.first.ends.size() == 1; }));
      EXPECT_EQ(chain.first.ends[0], GNIO_END_RESET);
    }
    chain.place.reset_on_data = true;
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    ASSERT_TRUE(t.run(chain.route)) << t.failure;
    ASSERT_EQ(t.send("now"), GNIO_OK);
    ASSERT_TRUE(chain.loop.until([&] { return t.ended != GNIO_END_OPEN; }));
    EXPECT_FALSE(t.eof);
    EXPECT_NE(t.ended, GNIO_END_CLOSED);
  }
}

TEST(DialRoute, AnEndIsAnEndAllTheWay) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    t.unsent = "the last of it";
    t.finish = true;
    ASSERT_TRUE(t.run(chain.route)) << t.failure;
    ASSERT_TRUE(chain.loop.until([&] {
      return t.ended != GNIO_END_OPEN && !chain.place.ends.empty() && !chain.first.ends.empty();
    }));
    EXPECT_EQ(t.ended, GNIO_END_CLOSED);
    EXPECT_EQ(chain.place.read, "the last of it");
    EXPECT_EQ(chain.place.ends[0], GNIO_END_CLOSED);
    EXPECT_EQ(chain.first.ends[0], GNIO_END_CLOSED);
  }
}

TEST(DialRoute, AStagedCloseGoesThrough) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    ASSERT_TRUE(t.run(chain.route)) << t.failure;
    ASSERT_EQ(t.send("bye"), GNIO_OK);
    ASSERT_EQ(gnio_conn_close_staged(t.conn, 5000, 65536), GNIO_OK);
    ASSERT_TRUE(chain.loop.until([&] { return t.ended != GNIO_END_OPEN; }));
    EXPECT_EQ(t.ended, GNIO_END_CLOSED);
    ASSERT_TRUE(chain.loop.until([&] { return !chain.place.ends.empty(); }));
    EXPECT_EQ(chain.place.read, "bye");
    EXPECT_EQ(chain.place.ends[0], GNIO_END_CLOSED);
  }
}

TEST(DialRoute, TheAlertReachesThePlace) {
  NEEDS_A_LOOP();
  Chain chain(2, false);
  Through t(chain.loop);
  t.tls = chain.client.ep;
  t.tls_host = "nobody.test"; // which its certificate is not for
  EXPECT_FALSE(t.run(chain.route));
  EXPECT_EQ(t.result, GNIO_OK);
  EXPECT_EQ(t.ended, GNIO_END_TLS_FAILED);
  ASSERT_TRUE(chain.loop.until([&] { return !chain.place.ends.empty(); }));
  EXPECT_EQ(chain.place.ends[0], GNIO_END_TLS_FAILED);
  EXPECT_NE(chain.place.alerts[0], 0u) << "it is told, and not left to guess";
}

TEST(DialRoute, TheAlertFollowsWhatWasBeingSent) {
  NEEDS_A_LOOP();
  Chain chain(2);
  Through t(chain.loop);
  t.tls = chain.client.ep;
  ASSERT_TRUE(t.run(chain.route)) << t.failure;
  // What the place says to the first of it is spoiled on the way, and meanwhile there is
  // always something that a proxy has still to take.
  const std::string all = noise(8000000);
  chain.place.once = "what?";
  chain.second.spoil = true;
  t.unsent = all;
  t.write();
  ASSERT_TRUE(chain.loop.until([&] { return t.ended != GNIO_END_OPEN; }));
  EXPECT_EQ(t.ended, GNIO_END_TLS_FAILED);
  EXPECT_FALSE(t.unsent.empty()) << "it failed in the middle";
  ASSERT_TRUE(chain.loop.until([&] { return !chain.place.ends.empty(); }));
  EXPECT_EQ(chain.place.ends[0], GNIO_END_TLS_FAILED);
  EXPECT_EQ(chain.place.alerts[0], static_cast<unsigned>(GTLS_ALERT_BAD_RECORD_MAC));
  EXPECT_TRUE(all.compare(0, chain.place.read.size(), chain.place.read) == 0);
}

// ---- Time, memory, and what comes in the middle -------------------------------------

TEST(DialRoute, TheTimersOfWhatIsCarriedRun) {
  NEEDS_A_LOOP();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which);
    Chain chain(which);
    Through t(chain.loop);
    t.tls = chain.tls ? chain.client.ep : nullptr;
    ASSERT_TRUE(t.run(chain.route)) << t.failure;
    ASSERT_EQ(gnio_conn_set_deadline(t.conn, gnio_conn_now_ms(t.conn) + 50), GNIO_OK);
    ASSERT_TRUE(chain.loop.until([&] { return t.ended != GNIO_END_OPEN; }));
    EXPECT_EQ(t.ended, GNIO_END_DEADLINE);
  }
}

TEST(DialRoute, AnOpenProxyHasNoTimeOfItsOwn) {
  NEEDS_A_LOOP();
  Chain chain(1);
  Through t(chain.loop);
  t.config.timeouts.hop_ms = 100;
  ASSERT_TRUE(t.run(chain.route)) << t.failure;
  const uint64_t until = gnio_conn_now_ms(t.conn) + 250;
  ASSERT_TRUE(chain.loop.until([&] { return gnio_conn_now_ms(t.conn) >= until; }));
  EXPECT_EQ(t.ended, GNIO_END_OPEN) << gnio_end_reason_string(t.ended);
  EXPECT_TRUE(t.echoed("still there"));
}

// A proxy that never closes its side holds what is left of a connection for a moment,
// and not when memory is short.
TEST(DialRoute, WhatLingersIsBoundedAndCounted) {
  NEEDS_A_LOOP();
  Loop loop;
  Parrot proxy(loop);
  proxy.lines = {bytes("0500"), bytes("05000001000000000000")};
  proxy.silent = true;
  proxy.listen();
  Hops h;
  h.socks(proxy.port);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  GNIO_Budget * budget = nullptr;
  ASSERT_EQ(gnio_budget_create(nullptr, 4 << 20, &budget), GNIO_OK);
  const GNIO_Allocator * counted = gnio_budget_allocator(budget);
  for (int when = 0; when < 3; when++) {
    SCOPED_TRACE(when); // memory runs short: never, before the end, after it
    Through t(loop);
    t.config.budget = budget;
    ASSERT_TRUE(t.run(r)) << t.failure;
    ASSERT_EQ(t.send("the last"), GNIO_OK);
    ASSERT_EQ(gnio_conn_shutdown_write(t.conn), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return gnio_conn_fin_sent(t.conn); }));
    const uint64_t began = gnio_conn_now_ms(t.conn);
    void * much = nullptr;
    if (when == 1) {
      much = counted->malloc_fn(counted->ctx, 3900000);
      ASSERT_NE(much, nullptr);
    }
    ASSERT_EQ(gnio_conn_close(t.conn, GNIO_END_CLOSED), GNIO_OK);
    EXPECT_EQ(gnio_hop_count(), 1u); // at least until its timer has been canceled
    if (when == 2) {
      much = counted->malloc_fn(counted->ctx, 3900000);
      ASSERT_NE(much, nullptr);
    }
    ASSERT_TRUE(loop.until([] { return gnio_hop_count() == 0; }));
    const uint64_t took = gnio_conn_now_ms(t.conn) - began;
    if (when == 0) {
      EXPECT_GE(took, 1900u);
    } else {
      EXPECT_LT(took, 1000u);
    }
    if (much) {
      counted->free_fn(counted->ctx, much);
    }
    t.destroy();
  }
  // Half of the eighth above the pressure share is for what lingers, and all of it free.
  EXPECT_TRUE(gnio_budget_linger_begin(budget, 262144)) << "counted off";
  gnio_budget_linger_end(budget, 262144);
  // The last connection's memory goes on a later turn of the loop.
  EXPECT_TRUE(loop.until([&] { return gnio_budget_in_use(budget) == 0; }))
      << gnio_budget_in_use(budget);
  EXPECT_EQ(gnio_budget_destroy(budget), GNIO_OK);
  gnio_route_release(r);
}

TEST(DialRoute, TheLoopsEndIsTheConnections) {
  NEEDS_A_LOOP();
  Loop loop;
  Parrot proxy(loop);
  proxy.lines = {bytes("0500"), bytes("05000001000000000000")};
  proxy.silent = true;
  proxy.listen();
  Hops h;
  h.socks(proxy.port);
  GNIO_Route * r = nullptr;
  ASSERT_EQ(h.make(&r), GNIO_OK);
  {
    Loop own; // which ends with the connection open, and paused so that nothing reads
    Through t(own);
    ASSERT_EQ(t.start(r, "place.test", 80), GNIO_OK);
    ASSERT_TRUE(loop.until([&] {
      (void)gcu_loop_run_once(own.gcu, 0);
      return t.calls > 0;
    }));
    ASSERT_EQ(t.result, GNIO_OK);
    ASSERT_EQ(gnio_conn_pause_read(t.conn), GNIO_OK);
    delete t.dialer;
    t.dialer = nullptr;
    own.destroy();
    EXPECT_NE(t.ended, GNIO_END_OPEN);
    t.destroy();
    EXPECT_EQ(gnio_hop_count(), 0u);
  }
  gnio_route_release(r);
}

TEST(DialRoute, ACancelAtAnyTime) {
  NEEDS_A_LOOP();
  // Before anything, then after each turn of the loop, until the dial is over first.
  bool over = false;
  for (int turns = 0; !over; turns++) {
    ASSERT_LT(turns, 500);
    Chain chain(2);
    {
      Through t(chain.loop);
      t.tls = chain.client.ep;
      ASSERT_EQ(t.start(chain.route, "place.test", 80), GNIO_OK);
      for (int i = 0; i < turns && !t.calls; i++) {
        (void)gcu_loop_run_once(chain.loop.gcu, 1);
      }
      over = t.calls > 0;
      if (!over) {
        EXPECT_EQ(gnio_dial_cancel(t.dial), GNIO_OK);
        for (int i = 0; i < 3; i++) {
          (void)gcu_loop_run_once(chain.loop.gcu, 1);
        }
        EXPECT_EQ(t.calls, 0);
      }
    }
    EXPECT_EQ(chain.c.begun, chain.c.ended) << turns;
  }
}

TEST(DialRoute, ACancelFromInsideAnExchange) {
  NEEDS_A_LOOP();
  for (bool in_begin : {true, false}) {
    Loop loop;
    Proxy proxy(loop, Proxy::CONNECT);
    proxy.user = "someone";
    proxy.listen();
    Connect c;
    Hops h;
    h.connect(proxy.port, c);
    GNIO_Route * r = nullptr;
    ASSERT_EQ(h.make(&r), GNIO_OK);
    {
      Through t(loop);
      bool canceled = false;
      auto cancel = [&] {
        EXPECT_EQ(gnio_dial_cancel(t.dial), GNIO_OK);
        EXPECT_EQ(c.ended, 0);
        canceled = true;
      };
      (in_begin ? c.on_begin : c.on_feed) = cancel;
      ASSERT_EQ(t.start(r, "place.test", 80), GNIO_OK);
      gnio_route_release(r); // The dial, and then the hop, are the last to hold it.
      ASSERT_TRUE(loop.until([&] { return canceled; }));
      EXPECT_EQ(c.ended, 1);
      EXPECT_EQ(t.calls, 0);
    }
    EXPECT_EQ(c.released, 1);
  }
}

TEST(DialRoute, EveryAllocationMayFail) {
  NEEDS_A_LOOP();
  bool whole = false;
  int refused = 0, ended = 0;
  for (size_t at = 0; !whole; at++) {
    ASSERT_LT(at, 2000u);
    Chain chain(2);
    tlsfx::FailAlloc memory;
    {
      Through t(chain.loop);
      t.config.allocator = &memory.a;
      t.tls = chain.client.ep;
      t.unsent = noise(40000);
      t.dialer = new loopfx::Dialer(chain.loop, &t.config);
      memory.counting = true;
      memory.fail_at = at;
      const GNIO_Result r = t.start(chain.route, "place.test", 80);
      if (r == GNIO_OK) {
        ASSERT_TRUE(chain.loop.until([&] { return t.calls > 0; })) << at;
        if (t.result == GNIO_OK) {
          ASSERT_TRUE(chain.loop.until([&] {
            return t.ended != GNIO_END_OPEN || t.read.size() == 40000;
          })) << at << " " << t.read.size();
          if (t.ended != GNIO_END_OPEN) {
            EXPECT_EQ(t.ended, GNIO_END_OOM)
                << at << " " << gnio_end_reason_string(t.ended);
            ended++;
          }
        } else {
          EXPECT_EQ(t.result, GNIO_ERR_OOM)
              << at << " " << gnio_dial_failure_string(t.report.failure);
          refused++;
        }
      } else {
        EXPECT_EQ(r, GNIO_ERR_OOM) << at;
      }
      whole = memory.failed == 0;
      memory.counting = false;
    }
    EXPECT_EQ(chain.c.begun, chain.c.ended) << at;
  }
  EXPECT_GT(refused, 5);
  EXPECT_GT(ended, 1);
}

TEST(DialRoute, NoRoomForATimerEndsTheConnection) {
  NEEDS_A_LOOP();
  loopfx::LoopMemory memory;
  Loop loop(&memory.a);
  {
    Place place(loop);
    place.listen();
    Proxy proxy(loop, Proxy::SOCKS);
    proxy.places["place.test"] = place.port;
    proxy.listen();
    Hops h;
    h.socks(proxy.port);
    GNIO_Route * r = nullptr;
    ASSERT_EQ(h.make(&r), GNIO_OK);
    {
      Through t(loop);
      ASSERT_TRUE(t.run(r)) << t.failure;
      // An earlier wakeup cancels the timer in flight, to start it again from its
      // completion: its place is filled first.
      ASSERT_EQ(gnio_conn_set_deadline(t.conn, gnio_conn_now_ms(t.conn) + 60000), GNIO_OK);
      memory.exhaust(loop);
      ASSERT_TRUE(loop.until([&] { return t.ended != GNIO_END_OPEN; }));
      EXPECT_EQ(t.ended, GNIO_END_OOM);
      memory.restore(loop);
    }
    gnio_route_release(r);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
