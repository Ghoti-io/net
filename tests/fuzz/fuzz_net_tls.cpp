/**
 * @file
 *
 * fuzz_net_tls: a connection serving TLS from the start, against a peer that
 * is `tls` itself in the client role, with every step of both and of the
 * scripted transport between them chosen by the input.
 *
 * The first byte is the options byte:
 *   bits 0-1  the revocation fetch: off, answered, unavailable, never
 *             (a fetch asks the client for its certificate)
 *   bits 2-3  max_output_bytes  256, 2 KiB, 16 KiB, 64 KiB
 *   bit  4    the protocol pauses reading before the handshake
 *   bit  5    the peer reads only when told (else it reads everything)
 *   bit  6    the handshake deadline is 1 s (else the default)
 * Then each byte is an action, some with argument bytes after it:
 *   0 the client takes what was sent and sends what it has, in one piece
 *   1 ...in pieces of n bytes (one byte, at least 1)
 *   2 raw bytes from the input (length 1-64, then the bytes)
 *   3 advance (n x 100 ms)        4 the peer reads (n x 64 bytes)
 *   5 peer fin                    6 peer reset
 *   7 pause reading               8 resume reading
 *   9 the client writes (n x 16 + 1 bytes)
 *   10 the protocol writes (n x 64 + m bytes, from two bytes)
 *   11 the protocol shuts its side
 *   12 the client sends close_notify
 *   13 the fetcher finishes every fetch now
 *   14 the protocol closes the connection
 *   15 the protocol destroys the connection from its next callback
 *   16 the client's next output has byte n flipped (one byte)
 *
 * The invariants are measured from outside the connection: through the
 * protocol's callbacks, the scripted peer, the handshake counter, the
 * endpoint's own refusal to be destroyed, and the count of calls `tls`
 * forbids while a handshake is suspended. A failed one is printed as
 * "fuzz_net_tls: invariant: <name>" before the harness aborts:
 *   plaintext before the handshake  on_data or on_read_eof before on_open
 *   end once                        on_end exactly once by the end of the
 *                                   input (the destroy at the end counts),
 *                                   and no callback after it
 *   handshake count                 the counter never passes 1, and is back
 *                                   at 0 once the connection has ended
 *   context released                once the connection is gone, the
 *                                   endpoint can be destroyed with nothing
 *                                   outstanding
 *   forbidden call while suspended  neither stream_eof nor close is called
 *                                   on a suspended handshake
 *   output bound                    a write is admitted only when what is
 *                                   buffered (plaintext and ciphertext
 *                                   together) plus it fits in
 *                                   max_output_bytes; and once the handshake
 *                                   is done, the buffered count passes the
 *                                   bound by no more than the record framing
 *                                   of one bound's worth of records
 *   output bound, measured at the   the same, from what the peer has read and
 *   peer                            not from the connection's own count
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/net/net.h>

#include "../../src/conn/conn_internal.h"
#include "sweep.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <vector>

namespace {

[[noreturn]] void broken(const char * invariant) {
  std::fprintf(stderr, "fuzz_net_tls: invariant: %s\n", invariant);
  std::abort();
}

struct Input {
  const uint8_t * p;
  size_t n;
  size_t i = 0;
  bool more() const {
    return i < n;
  }
  uint8_t next() {
    return i < n ? p[i++] : 0;
  }
};

const uint64_t kOutput[] = {256, 2048, 16384, 65536};

std::vector<uint8_t> load(const char * name) {
  std::ifstream f(std::string("tests/data/tls/") + name, std::ios::binary);
  if (!f.good()) {
    std::fprintf(stderr, "fuzz_net_tls: run from the library root: "
                         "tests/data/tls/%s is missing\n", name);
    std::abort();
  }
  // Said one by one: the campaign's checks stop at a conversion nobody wrote.
  std::vector<uint8_t> bytes;
  for (std::istreambuf_iterator<char> at(f), end; at != end; ++at) {
    bytes.push_back(static_cast<uint8_t>(*at));
  }
  return bytes;
}

// What every input shares: the certificates and keys.
struct Pki {
  std::vector<uint8_t> root = load("root.der");
  std::vector<uint8_t> toy = load("toy.der");
  std::vector<uint8_t> client = load("client.der");
  std::vector<uint8_t> crl = load("root.crl");
  GCERT_Key * toy_key = nullptr;
  GCERT_Key * client_key = nullptr;
  GCERT_TrustStore * trust = nullptr;
  Pki() {
    std::vector<uint8_t> k = load("toy.pkcs8");
    std::vector<uint8_t> ck = load("client.pkcs8");
    if (gcert_key_from_pkcs8(nullptr, k.data(), k.size(), &toy_key) != GCERT_OK
        || gcert_key_from_pkcs8(nullptr, ck.data(), ck.size(), &client_key)
            != GCERT_OK
        || gcert_trust_new(nullptr, nullptr, &trust) != GCERT_OK
        || gcert_trust_add_der(trust, root.data(), root.size()) != GCERT_OK) {
      std::abort();
    }
  }
};

Pki & pki() {
  static Pki p;
  return p;
}

struct Counter {
  size_t in_progress = 0;
  static GNIO_Result begin(void * ctx) {
    Counter * c = static_cast<Counter *>(ctx);
    c->in_progress++;
    if (c->in_progress > 1) {
      broken("handshake count");
    }
    return GNIO_OK;
  }
  static void end(void * ctx) {
    Counter * c = static_cast<Counter *>(ctx);
    if (c->in_progress == 0) {
      broken("handshake count");
    }
    c->in_progress--;
  }
};

// The protocol: it echoes what it is sent, as far as the bound lets it.
struct Proto {
  GNIO_Conn * conn = nullptr;
  uint64_t max_output = 0;
  uint64_t accepted = 0; // plaintext bytes written
  // A write, checked against the bound as it is admitted.
  GNIO_Result write(const uint8_t * d, size_t n) {
    size_t before = gnio_conn_output_buffered(conn);
    GNIO_Result r = gnio_conn_write(conn, d, n);
    if (r == GNIO_OK && before + n > max_output) {
      broken("output bound");
    }
    if (r == GNIO_OK) {
      accepted += n;
    }
    return r;
  }
  bool opened = false;
  size_t ends = 0;
  bool destroy_in_next_callback = false;
  bool destroyed = false;
  void callback(bool counts_as_data = false) {
    if (ends > 0) {
      broken("end once");
    }
    if (counts_as_data && !opened) {
      broken("plaintext before the handshake");
    }
    if (destroy_in_next_callback && !destroyed) {
      destroy_in_next_callback = false;
      destroyed = true;
      gnio_conn_destroy(conn);
    }
  }
  static Proto * self(void * ctx) {
    return static_cast<Proto *>(ctx);
  }
  static GNIO_ConnHandler handler() {
    GNIO_ConnHandler h{};
    h.on_open = [](GNIO_Conn *, void * ctx) {
      Proto * p = self(ctx);
      if (p->opened) {
        broken("end once");
      }
      p->opened = true;
      p->callback();
    };
    h.on_data = [](GNIO_Conn *, void * ctx, const uint8_t * d, size_t n) {
      Proto * p = self(ctx);
      p->callback(true);
      if (!p->destroyed) {
        p->write(d, n);
      }
    };
    h.on_read_eof = [](GNIO_Conn * c, void * ctx) {
      Proto * p = self(ctx);
      p->callback(true);
      if (!p->destroyed) {
        (void)gnio_conn_shutdown_write(c);
      }
    };
    h.on_hangup = [](GNIO_Conn *, void * ctx, size_t) {
      self(ctx)->callback();
    };
    h.on_drain = [](GNIO_Conn *, void * ctx) {
      self(ctx)->callback();
    };
    h.on_end = [](GNIO_Conn *, void * ctx, GNIO_EndReason) {
      Proto * p = self(ctx);
      p->callback();
      p->ends++;
    };
    h.on_tls_ready = [](GNIO_Conn *, void *) {
      broken("plaintext before the handshake"); // never an upgrade here
    };
    return h;
  }
};

// The peer: tls as a client, fed what the connection sent.
struct Peer {
  GTLS_ContextConfig cfg;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  const void * chain[1];
  size_t lens[1];
  size_t taken = 0;
  uint64_t got = 0; // plaintext read
  bool failed = false;
  int flip = -1;
  bool make(bool with_cert) {
    SweepPause own;
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_CLIENT;
    cfg.trust = pki().trust;
    if (with_cert) {
      chain[0] = pki().client.data();
      lens[0] = pki().client.size();
      cfg.chain = chain;
      cfg.chain_lens = lens;
      cfg.chain_count = 1;
      cfg.key = pki().client_key;
    }
    return gtls_context_new(nullptr, &cfg, &ctx) == GTLS_OK
        && gtls_conn_new(ctx, "toy.test", 8, &conn) == GTLS_OK
        && gtls_conn_start(conn) == GTLS_OK;
  }
  ~Peer() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
  void step(GNIO_Script * s, int64_t now, size_t cut) {
    SweepPause own;
    if (!failed) {
      size_t len = 0;
      const uint8_t * r = gnio_script_received(s, &len);
      while (len > taken) {
        size_t k = 0;
        if (gtls_conn_stream_feed(conn, r + taken, len - taken, now, &k)
            != GTLS_OK) {
          failed = true;
          break;
        }
        taken += k;
        char buf[4096];
        size_t n = 0;
        while (gtls_conn_read(conn, buf, sizeof buf, &n) == GTLS_OK && n > 0) {
          got += n;
        }
        if (k == 0) {
          break;
        }
      }
    }
    const unsigned char * out = nullptr;
    size_t olen = 0;
    gtls_conn_stream_output(conn, &out, &olen);
    if (olen > 0) {
      std::vector<uint8_t> copy(out, out + olen);
      if (flip >= 0) {
        copy[static_cast<size_t>(flip) % olen] ^= 0x41;
        flip = -1;
      }
      if (cut) {
        gnio_script_send_cuts(s, copy.data(), copy.size(), cut);
      } else {
        gnio_script_send(s, copy.data(), copy.size());
      }
      gtls_conn_stream_consume(conn, olen);
    }
  }
};

struct World {
  GNIO_Budget * budget = nullptr;
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_ScriptFetcher * fetcher = nullptr;
  GNIO_TlsRef * trust = nullptr;
  GNIO_TlsEndpoint * ep = nullptr;
  GNIO_Conn * conn = nullptr;
  Counter counter;
  Proto proto;
  Peer peer;
  uint64_t max_output = 0;
  bool destroyed_by_call = false;
  int64_t unix_now() {
    return gnio_clock_unix_s(gnio_virtual_clock_clock(vc));
  }
};

void check(World & w, uint64_t forbidden_before) {
  if (gnio_conn_tls_forbidden_calls() != forbidden_before) {
    broken("forbidden call while suspended");
  }
  if (!w.conn) {
    if (w.counter.in_progress != 0) {
      broken("handshake count");
    }
    return;
  }
  // What tls adds on its own: each record's framing (RFC 8446 section 5.2:
  // 256 bytes and a 5-byte header at most), for as many records as the
  // bound's worth of plaintext makes. Before on_open the handshake's own
  // messages are buffered as well, which tls bounds itself.
  uint64_t framing = (w.max_output / 16384 + 1) * (256 + 5);
  if (w.proto.opened && !w.proto.destroyed
      && gnio_conn_output_buffered(w.conn) > w.max_output + framing) {
    broken("output bound");
  }
  // The same bound measured without the connection's own count: plaintext
  // written and not yet read by the peer, once the peer has fed everything
  // sent to it, is what the connection holds plus at most one record the
  // peer holds in part.
  size_t sent = 0;
  (void)gnio_script_received(w.script, &sent);
  if (w.proto.opened && !w.proto.destroyed && !w.peer.failed
      && w.peer.taken == sent && w.proto.accepted >= w.peer.got
      && w.proto.accepted - w.peer.got > w.max_output + 16384) {
    broken("output bound, measured at the peer");
  }
  if (gnio_conn_end_reason(w.conn) != GNIO_END_OPEN
      && w.counter.in_progress != 0) {
    broken("handshake count");
  }
}

void called(World & w, GNIO_Result r) {
  if (w.proto.destroyed && w.conn) {
    if (r != GNIO_ERR_CANCELLED) {
      broken("end once");
    }
    w.conn = nullptr;
  }
}

void act(World & w, Input & in, uint8_t op) {
  GNIO_Script * s = w.script;
  switch (op) {
  case 0:
    w.peer.step(s, w.unix_now(), 0);
    return;
  case 1:
    w.peer.step(s, w.unix_now(), in.next() + 1u);
    return;
  case 2: {
    size_t len = in.next() % 64u + 1u;
    if (len > in.n - in.i) {
      len = in.n - in.i;
    }
    if (len) {
      gnio_script_send(s, in.p + in.i, len);
    }
    in.i += len;
    return;
  }
  case 3:
    gnio_script_advance(s, in.next() * 100u);
    return;
  case 4:
    gnio_script_peer_read(s, in.next() * 64u);
    return;
  case 5:
    gnio_script_fin(s);
    return;
  case 6:
    gnio_script_reset(s);
    return;
  case 9: {
    size_t len = in.next() * 16u + 1u;
    if (gtls_conn_is_connected(w.peer.conn)) {
      std::vector<char> text(len, 'p');
      size_t k = 0;
      (void)gtls_conn_write(w.peer.conn, text.data(), len, &k);
    }
    return;
  }
  case 12:
    (void)gtls_conn_close(w.peer.conn);
    return;
  case 13:
    gnio_script_call(s, [](void * ctx) {
      gnio_script_fetcher_finish(static_cast<World *>(ctx)->fetcher);
    }, &w);
    return;
  case 16:
    w.peer.flip = in.next();
    return;
  default:
    break;
  }
  // The protocol's own calls; arguments are read even once it is gone.
  switch (op) {
  case 7:
    if (w.conn) {
      called(w, gnio_conn_pause_read(w.conn));
    }
    break;
  case 8:
    if (w.conn) {
      called(w, gnio_conn_resume_read(w.conn));
    }
    break;
  case 10: {
    static const uint8_t junk[64 * 255 + 64] = {0};
    size_t len = in.next() * 64u;
    len += in.next() % 64u;
    if (w.conn && len) {
      called(w, w.proto.write(junk, len));
    }
    break;
  }
  case 11:
    if (w.conn) {
      called(w, gnio_conn_shutdown_write(w.conn));
    }
    break;
  case 14:
    if (w.conn && gnio_conn_end_reason(w.conn) == GNIO_END_OPEN) {
      called(w, gnio_conn_close(w.conn, GNIO_END_LOCAL));
    }
    break;
  case 15:
    w.proto.destroy_in_next_callback = true;
    break;
  default:
    break;
  }
}

// Gives everything but the connection back; nothing may be left.
void finish(World & w) {
  size_t outstanding = 0;
  if (w.ep && gnio_tls_endpoint_destroy(w.ep, &outstanding) != GNIO_OK) {
    broken("context released");
  }
  gnio_script_fetcher_destroy(w.fetcher);
  gnio_script_destroy(w.script);
  gnio_virtual_clock_destroy(w.vc);
  if (gnio_budget_destroy(w.budget) != GNIO_OK) {
    std::fprintf(stderr, "fuzz_net_tls: the budget still holds memory\n");
    std::abort();
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  Input in{data, size};
  const unsigned opt = in.next();
  const unsigned fetch = opt & 3u;
  World w;
  w.max_output = kOutput[(opt >> 2) & 3u];
  const uint64_t forbidden_before = gnio_conn_tls_forbidden_calls();

  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.max_output_bytes = w.max_output;
  // The wire, the clock, the fetcher and the peer are this harness's own.
  auto own = std::make_unique<SweepPause>();
  if (gnio_budget_create(nullptr, 64u << 20, &w.budget) != GNIO_OK
      || gnio_virtual_clock_create(nullptr, 1000, 1700000000, &w.vc)
          != GNIO_OK
      || gnio_script_create(nullptr, w.vc,
             (opt & 0x20u) ? 0 : GNIO_SCRIPT_UNLIMITED, &w.script)
          != GNIO_OK
      || !w.peer.make(fetch != 0)) {
    std::abort();
  }
  static const GNIO_ScriptFetchMode modes[] = {GNIO_SCRIPT_FETCH_ANSWER,
      GNIO_SCRIPT_FETCH_ANSWER, GNIO_SCRIPT_FETCH_UNAVAILABLE,
      GNIO_SCRIPT_FETCH_NEVER};
  if (gnio_script_fetcher_create(nullptr, nullptr, modes[fetch], 0,
          &w.fetcher) != GNIO_OK
      || gnio_script_fetcher_set_answer(w.fetcher, 2u, pki().crl.data(),
             pki().crl.size()) != GNIO_OK
      || gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
             &w.trust) != GNIO_OK) {
    std::abort();
  }

  // The server: one identity, and with a fetch, client certificates checked
  // under the hard mode.
  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  cfg.role = GTLS_ROLE_SERVER;
  static const char * names[1] = {"toy.test"};
  const void * chain[1] = {pki().toy.data()};
  size_t lens[1] = {pki().toy.size()};
  GTLS_Identity id = {chain, lens, 1, pki().toy_key, names, 1};
  cfg.identities = &id;
  cfg.identity_count = 1;
  GNIO_TlsSettings settings;
  gnio_tls_settings_default(&settings);
  settings.config = &cfg;
  if (fetch) {
    cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
    cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    cfg.revocation_mode = GTLS_REVOCATION_HARD;
    settings.trust = w.trust;
    settings.fetcher = gnio_script_fetcher_fetcher(w.fetcher);
  }
  GNIO_TlsEndpointConfig ec;
  std::memset(&ec, 0, sizeof ec);
  ec.role = GTLS_ROLE_SERVER;
  ec.settings = &settings;
  ec.allocator = gnio_budget_allocator(w.budget);
  own.reset();
  if (gnio_tls_endpoint_create(&ec, &w.ep) != GNIO_OK) {
    if (!MemoryRefused() || w.ep) {
      std::abort();
    }
    (void)gnio_tls_ref_release(w.trust);
    finish(w);
    return 0;
  }
  (void)gnio_tls_ref_release(w.trust);

  GNIO_ConnHandler h = Proto::handler();
  if (gnio_conn_create(gnio_budget_allocator(w.budget), &limits,
          gnio_script_transport(w.script), gnio_virtual_clock_clock(w.vc), &h,
          &w.proto, &w.conn) != GNIO_OK) {
    if (!MemoryRefused() || w.conn) {
      std::abort();
    }
    finish(w);
    return 0;
  }
  w.proto.conn = w.conn;
  w.proto.max_output = w.max_output;
  if (opt & 0x10u) {
    (void)gnio_conn_pause_read(w.conn);
  }
  w.peer.step(w.script, w.unix_now(), 0);
  GNIO_TlsStart st;
  std::memset(&st, 0, sizeof st);
  GNIO_HandshakeCounter hc{Counter::begin, Counter::end, &w.counter};
  st.counter = &hc;
  st.handshake_ms = (opt & 0x40u) ? 1000 : 0;
  called(w, gnio_conn_start_tls(w.conn, w.ep, &st));
  check(w, forbidden_before);
  while (in.more() && w.conn) {
    act(w, in, in.next() % 17u);
    if (w.conn) {
      gnio_script_run(w.script, w.conn);
      if (w.proto.destroyed || w.destroyed_by_call) {
        w.conn = nullptr;
      }
    }
    check(w, forbidden_before);
  }
  if (w.conn) {
    gnio_conn_destroy(w.conn);
    w.conn = nullptr;
  }
  check(w, forbidden_before);
  // Every connection, however it went, was ended and told so once: by its
  // own end, or by the destroy above.
  if (w.proto.ends != 1) {
    broken("end once");
  }
  finish(w);
  return 0;
}
