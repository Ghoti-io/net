/**
 * @file
 *
 * TLS for the tests: the certificates, a server endpoint, and a client
 * that is tls itself, driven byte by byte against the scripted peer.
 *
 * Copyright 2026 by Corey Pennycuff
 */

/*
 * The TLS side of the tests: the certificates in tests/data/tls, a server
 * endpoint built from them, and a client that is `tls` itself, driven byte
 * by byte against the scripted peer. The scripted transport knows nothing of
 * TLS: the client's records are what the peer sends, and what the
 * connection sent is what the client is fed.
 */

#ifndef GHOTI_IO_GNIO_TESTS_TLS_FIXTURE_H
#define GHOTI_IO_GNIO_TESTS_TLS_FIXTURE_H

#include <gtest/gtest.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/net/net.h>

#include "../src/conn/conn_internal.h"
#include "../src/tls/tls_internal.h"
#include "net_fixture.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace tlsfx {

inline std::vector<uint8_t> load(const std::string & name) {
  std::ifstream f("tests/data/tls/" + name, std::ios::binary);
  EXPECT_TRUE(f.good()) << "missing fixture tests/data/tls/" << name;
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(f),
      std::istreambuf_iterator<char>());
}

inline GCERT_Key * key(const std::string & name) {
  std::vector<uint8_t> der = load(name);
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &k),
      GCERT_OK);
  return k;
}

// The certificates and keys, loaded once for the program.
struct Pki {
  std::vector<uint8_t> root = load("root.der");
  std::vector<uint8_t> toy = load("toy.der");
  std::vector<uint8_t> other = load("other.der");
  std::vector<uint8_t> plain = load("plain.der");
  std::vector<uint8_t> client = load("client.der");
  GCERT_Key * toy_key = key("toy.pkcs8");
  GCERT_Key * other_key = key("other.pkcs8");
  GCERT_Key * plain_key = key("plain.pkcs8");
  GCERT_Key * client_key = key("client.pkcs8");
  GCERT_TrustStore * trust = nullptr;
  Pki() {
    EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &trust), GCERT_OK);
    EXPECT_EQ(gcert_trust_add_der(trust, root.data(), root.size()), GCERT_OK);
  }
  ~Pki() {
    gcert_key_free(toy_key);
    gcert_key_free(other_key);
    gcert_key_free(plain_key);
    gcert_key_free(client_key);
    gcert_trust_free(trust);
  }
};

inline Pki & pki() {
  static Pki p;
  return p;
}

inline const uint8_t * u8(const char * s) {
  return reinterpret_cast<const uint8_t *>(s);
}

// A server configuration. Named: the toy identity (toy.test, *.toy.test),
// the other (other.test), and the plain one with no names, which names
// 127.0.0.1 in its certificate; the toy one is the default. Unnamed: the
// plain identity alone.
struct ServerConfig {
  GTLS_ContextConfig cfg;
  GTLS_Identity ids[3];
  const void * chain[3][1];
  size_t lens[3][1];
  const char * toy_names[2] = {"toy.test", "*.toy.test"};
  const char * other_names[1] = {"other.test"};
  explicit ServerConfig(bool named = true) {
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_SERVER;
    Pki & p = pki();
    std::memset(ids, 0, sizeof ids);
    if (named) {
      chain[0][0] = p.toy.data();
      lens[0][0] = p.toy.size();
      ids[0] = {chain[0], lens[0], 1, p.toy_key, toy_names, 2};
      chain[1][0] = p.other.data();
      lens[1][0] = p.other.size();
      ids[1] = {chain[1], lens[1], 1, p.other_key, other_names, 1};
      chain[2][0] = p.plain.data();
      lens[2][0] = p.plain.size();
      ids[2] = {chain[2], lens[2], 1, p.plain_key, nullptr, 0};
      cfg.identities = ids;
      cfg.identity_count = 3;
    } else {
      chain[0][0] = p.plain.data();
      lens[0][0] = p.plain.size();
      ids[0] = {chain[0], lens[0], 1, p.plain_key, nullptr, 0};
      cfg.identities = ids;
      cfg.identity_count = 1;
    }
  }
  ServerConfig(const ServerConfig &) = delete;
};

// A client-role endpoint trusting the test root.
struct ClientEndpoint {
  GTLS_ContextConfig cfg;
  GNIO_TlsSettings settings;
  GNIO_TlsEndpointConfig ec;
  GNIO_TlsRef * trust = nullptr;
  GNIO_TlsEndpoint * ep = nullptr;
  const char * alpn[1] = {"toyline"};

  explicit ClientEndpoint(bool create = true) {
    gtls_context_config_default(&cfg);
    gnio_tls_settings_default(&settings);
    settings.config = &cfg;
    settings.alpn = alpn;
    settings.alpn_count = 1;
    EXPECT_EQ(gnio_tls_ref_create(nullptr, pki().trust,
                  nullptr, nullptr, &trust),
        GNIO_OK);
    settings.trust = trust;
    std::memset(&ec, 0, sizeof ec);
    ec.role = GTLS_ROLE_CLIENT;
    ec.settings = &settings;
    if (create) {
      EXPECT_EQ(make(), GNIO_OK);
    }
  }
  GNIO_Result make() {
    return gnio_tls_endpoint_create(&ec, &ep);
  }
  ~ClientEndpoint() {
    size_t out = 0;
    EXPECT_EQ(gnio_tls_endpoint_destroy(ep, &out), GNIO_OK) << out;
    gnio_tls_ref_release(trust);
  }
};

// The certificates are of the past: the dialer's clock says when they were
// valid, and its monotonic half is the system's.
inline const GNIO_Clock * test_clock() {
  static GNIO_Clock c = [] {
    GNIO_Clock clock = *gnio_clock_system();
    clock.unix_s = [](void *) -> int64_t { return 1700000000; };
    return clock;
  }();
  return &c;
}

// A server endpoint over a ServerConfig, destroyed with the fixture.
struct Endpoint {
  std::unique_ptr<ServerConfig> sc;
  GNIO_TlsSettings settings;
  GNIO_TlsEndpointConfig ec;
  GNIO_TlsEndpoint * ep = nullptr;
  const char * alpn[2] = {"toyline", "other"};
  explicit Endpoint(bool named = true, size_t alpn_count = 0,
      bool create = true)
      : sc(new ServerConfig(named)) {
    gnio_tls_settings_default(&settings);
    settings.config = &sc->cfg;
    settings.alpn = alpn_count ? alpn : nullptr;
    settings.alpn_count = alpn_count;
    std::memset(&ec, 0, sizeof ec);
    ec.role = GTLS_ROLE_SERVER;
    ec.settings = &settings;
    if (create) {
      EXPECT_EQ(make(), GNIO_OK);
    }
  }
  GNIO_Result make(const GNIO_Allocator * a = nullptr) {
    ec.allocator = a;
    return gnio_tls_endpoint_create(&ec, &ep);
  }
  ~Endpoint() {
    size_t out = 0;
    EXPECT_EQ(gnio_tls_endpoint_destroy(ep, &out), GNIO_OK) << out;
  }
};

// The client: tls in the client role. Its context trusts the test root.
struct Client {
  GTLS_ContextConfig cfg;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  std::string plain;     // every plaintext byte it has read
  size_t taken = 0;      // bytes of the script's record fed to it so far
  GTLS_Result last = GTLS_OK;
  GTLS_Result session_result = GTLS_OK;
  bool sent_eof = false;
  const void * cchain[1];
  size_t clens[1];
  int64_t unix_s = 1700000000;
  std::vector<const char *> alpn;
  explicit Client(const char * host = "toy.test",
      std::vector<const char *> offer = {},
      void (*tweak)(GTLS_ContextConfig *) = nullptr,
      bool with_cert = false, const GTLS_Session * session = nullptr,
      int64_t now_unix = 1700000000)
      : unix_s(now_unix), alpn(offer) {
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_CLIENT;
    cfg.trust = pki().trust;
    if (!alpn.empty()) {
      cfg.alpn = alpn.data();
      cfg.alpn_count = alpn.size();
    }
    if (with_cert) {
      cchain[0] = pki().client.data();
      clens[0] = pki().client.size();
      cfg.chain = cchain;
      cfg.chain_lens = clens;
      cfg.chain_count = 1;
      cfg.key = pki().client_key;
    }
    if (tweak) {
      tweak(&cfg);
    }
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
    EXPECT_EQ(gtls_conn_new(ctx, host, std::strlen(host), &conn), GTLS_OK);
    if (session) {
      // A client offers no ticket past its lifetime: that refusal is the
      // client's, recorded for the test to read.
      session_result = gtls_conn_set_session(conn, session, unix_s);
    }
    EXPECT_EQ(gtls_conn_start(conn), GTLS_OK);
  }
  ~Client() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
  // Feed what the connection sent since the last call, read the plaintext,
  // and queue what the client has to send as the peer's next cut. True if
  // anything moved.
  bool step(Net & n, size_t cut = 0) {
    bool moved = false;
    size_t len = 0;
    const uint8_t * r = gnio_script_received(n.script, &len);
    while (len > taken && last == GTLS_OK) {
      size_t k = 0;
      last = gtls_conn_stream_feed(conn, r + taken, len - taken, unix_s, &k);
      taken += k;
      moved = moved || k > 0;
      read_plain();
      if (k == 0) {
        break;
      }
    }
    read_plain();
    const unsigned char * out = nullptr;
    size_t olen = 0;
    gtls_conn_stream_output(conn, &out, &olen);
    if (olen > 0) {
      if (cut) {
        EXPECT_EQ(gnio_script_send_cuts(n.script, out, olen, cut), GNIO_OK);
      } else {
        EXPECT_EQ(gnio_script_send(n.script, out, olen), GNIO_OK);
      }
      gtls_conn_stream_consume(conn, olen);
      moved = true;
    }
    return moved;
  }
  void read_plain() {
    for (;;) {
      char buf[4096];
      size_t n = 0;
      GTLS_Result r = gtls_conn_read(conn, buf, sizeof buf, &n);
      if (r != GTLS_OK || n == 0) {
        return;
      }
      plain.append(buf, n);
    }
  }
  // Queue plaintext to send (after the handshake).
  void write(const std::string & s) {
    size_t w = 0;
    EXPECT_EQ(gtls_conn_write(conn, s.data(), s.size(), &w), GTLS_OK);
    EXPECT_EQ(w, s.size());
  }
  bool connected() const {
    return gtls_conn_is_connected(conn) != 0;
  }
};

// Run the connection and the client against each other until neither moves.
inline void exchange(Net & n, Client & c, size_t cut = 0) {
  for (int i = 0; i < 200; i++) {
    n.run();
    if (!c.step(n, cut)) {
      n.run();
      if (!c.step(n, cut)) {
        return;
      }
    }
  }
  ADD_FAILURE() << "the exchange did not settle";
}

// A per-loop handshake count of its own.
struct Counter {
  size_t cap = 256;
  size_t in_progress = 0;
  size_t begun = 0;
  size_t ended = 0;
  size_t refused = 0;
  GNIO_HandshakeCounter iface{begin, end, this};
  static GNIO_Result begin(void * ctx) {
    Counter * c = static_cast<Counter *>(ctx);
    if (c->in_progress >= c->cap) {
      c->refused++;
      return GNIO_ERR_LIMIT;
    }
    c->in_progress++;
    c->begun++;
    return GNIO_OK;
  }
  static void end(void * ctx) {
    Counter * c = static_cast<Counter *>(ctx);
    c->in_progress--;
    c->ended++;
  }
};

// Start TLS from the start on the fixture's connection.
inline GNIO_Result start_tls(Net & n, Endpoint & e, Counter * counter = nullptr,
    uint64_t handshake_ms = 0, uint64_t start_ms = 0) {
  GNIO_TlsStart st;
  std::memset(&st, 0, sizeof st);
  st.counter = counter ? &counter->iface : nullptr;
  st.handshake_ms = handshake_ms;
  st.start_ms = start_ms;
  return gnio_conn_start_tls(n.conn, e.ep, &st);
}

// An allocator that fails the next `fail_next` allocations when told, and
// counts the ones it failed. While `counting`, it also numbers every
// allocation from 0 in `seen`, and fails the one numbered `fail_at`.
struct FailAlloc {
  GNIO_Allocator a;
  size_t fail_next = 0;
  size_t failed = 0;
  bool counting = false;
  size_t seen = 0;
  size_t fail_at = SIZE_MAX;
  bool refuse() {
    bool no = fail_next > 0;
    if (fail_next) {
      fail_next--;
    }
    if (counting && seen++ == fail_at) {
      no = true;
    }
    if (no) {
      failed++;
    }
    return no;
  }
  FailAlloc() {
    a = *gnio_allocator_default();
    const GNIO_Allocator * d = gnio_allocator_default();
    inner = *d;
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) -> void * {
      FailAlloc * f = static_cast<FailAlloc *>(ctx);
      return f->refuse() ? nullptr : f->inner.malloc_fn(f->inner.ctx, n);
    };
    a.calloc_fn = [](void * ctx, size_t c, size_t n) -> void * {
      FailAlloc * f = static_cast<FailAlloc *>(ctx);
      return f->refuse() ? nullptr : f->inner.calloc_fn(f->inner.ctx, c, n);
    };
    a.realloc_fn = [](void * ctx, void * p, size_t n) -> void * {
      FailAlloc * f = static_cast<FailAlloc *>(ctx);
      return f->refuse() ? nullptr : f->inner.realloc_fn(f->inner.ctx, p, n);
    };
    a.free_fn = [](void * ctx, void * p) {
      FailAlloc * f = static_cast<FailAlloc *>(ctx);
      f->inner.free_fn(f->inner.ctx, p);
    };
  }
  GNIO_Allocator inner;
  FailAlloc(const FailAlloc &) = delete;
};

// An allocator that never gives memory back while it lives: a block freed is
// parked, so that a defect which frees too early (or twice) shows as a test
// failure rather than a crash, and is counted.
struct Quarantine {
  GNIO_Allocator a;
  std::map<void *, size_t> live;
  std::vector<void *> parked;
  size_t double_frees = 0;
  Quarantine() {
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) -> void * {
      Quarantine * q = static_cast<Quarantine *>(ctx);
      void * p = std::malloc(n ? n : 1);
      if (p) {
        q->live[p] = n;
      }
      return p;
    };
    a.calloc_fn = [](void * ctx, size_t c, size_t n) -> void * {
      if (n && c > SIZE_MAX / n) {
        return nullptr;
      }
      Quarantine * q = static_cast<Quarantine *>(ctx);
      void * p = q->a.malloc_fn(ctx, c * n);
      if (p) {
        std::memset(p, 0, c * n);
      }
      return p;
    };
    a.realloc_fn = [](void * ctx, void * old, size_t n) -> void * {
      Quarantine * q = static_cast<Quarantine *>(ctx);
      void * p = q->a.malloc_fn(ctx, n);
      if (p && old) {
        auto it = q->live.find(old);
        size_t had = it == q->live.end() ? 0 : it->second;
        std::memcpy(p, old, had < n ? had : n);
        q->a.free_fn(ctx, old);
      }
      return p;
    };
    a.free_fn = [](void * ctx, void * p) {
      Quarantine * q = static_cast<Quarantine *>(ctx);
      if (!p) {
        return;
      }
      auto it = q->live.find(p);
      if (it == q->live.end()) {
        q->double_frees++;
        return;
      }
      q->live.erase(it);
      q->parked.push_back(p);
    };
  }
  ~Quarantine() {
    if (double_frees > 0) {
      // A block was freed twice, which the test has reported. What was
      // parked may since have been written through a stale pointer, and
      // handing it back to the C library could abort the test program
      // before its report is printed: it is left, deliberately.
      return;
    }
    for (void * p : parked) {
      std::free(p);
    }
    for (auto & kv : live) {
      std::free(kv.first);
    }
  }
  Quarantine(const Quarantine &) = delete;
};

// The script's transport with a gate on reading: while it is closed, a read
// reports nothing yet, so that a test can make the read that delivers the
// peer's next bytes itself and see what that call returns.
struct Gate {
  GNIO_Transport inner;
  GNIO_Transport t;
  bool closed = false;
  size_t read_bytes = 0; // what the connection has taken from the peer
  explicit Gate(const GNIO_Transport * script) : inner(*script), t(*script) {
    t.ctx = this;
    t.read = [](void * ctx, uint8_t * buf, size_t cap, size_t * n) {
      Gate * g = static_cast<Gate *>(ctx);
      if (g->closed) {
        return GNIO_IO_WOULD_BLOCK;
      }
      GNIO_IoStatus st = g->inner.read(g->inner.ctx, buf, cap, n);
      if (st == GNIO_IO_OK) {
        g->read_bytes += *n;
      }
      return st;
    };
    t.write = [](void * ctx, const uint8_t * d, size_t len, size_t * n) {
      Gate * g = static_cast<Gate *>(ctx);
      return g->inner.write(g->inner.ctx, d, len, n);
    };
    t.shutdown_write = [](void * ctx) {
      Gate * g = static_cast<Gate *>(ctx);
      return g->inner.shutdown_write(g->inner.ctx);
    };
    t.close = [](void * ctx, bool abortive) {
      Gate * g = static_cast<Gate *>(ctx);
      g->inner.close(g->inner.ctx, abortive);
    };
    t.unsent = nullptr;
    t.unacked = nullptr;
    if (inner.unsent) {
      t.unsent = [](void * ctx) {
        Gate * g = static_cast<Gate *>(ctx);
        return g->inner.unsent(g->inner.ctx);
      };
    }
    if (inner.unacked) {
      t.unacked = [](void * ctx) {
        Gate * g = static_cast<Gate *>(ctx);
        return g->inner.unacked(g->inner.ctx);
      };
    }
  }
  Gate(const Gate &) = delete;
};

} // namespace tlsfx

#endif // GHOTI_IO_GNIO_TESTS_TLS_FIXTURE_H
