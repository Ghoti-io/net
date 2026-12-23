/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Net.
 *
 * Ghoti.io Net is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License version 3 as published by
 * the Free Software Foundation.
 *
 * Ghoti.io Net is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */


/**
 * @file
 *
 * fuzz_net_tunnel: the way through a proxy, without a loop or a socket. Bit 0 of the first
 * byte chooses between two harnesses.
 *
 * Clear: the client's half of SOCKS5 hears the rest of the input. Bit 1 gives it a user
 * name, bits 2-3 choose the place asked for (a name, IPv4, IPv6, a name of 253 octets),
 * and bits 4-6 how many octets come at once (0 for all). It is checked against a reading
 * of RFC 1928 and RFC 1929 written here, which takes the whole of the input at once:
 *   step       it comes to another end than the proxy's octets say, or to none, or to
 *              one that they do not say yet
 *   used       it takes more of them, or fewer
 *   reply      it reports another reply
 *   said       it says something else
 *
 * Set: a connection is carried by an open hop, and each two bytes are a step (what, and
 * how much): the proxy sends, takes what is waiting for it, ends its side or resets; the
 * connection pauses, resumes, writes, ends its side, closes, or is destroyed. Both
 * directions carry a known sequence:
 *   order      an octet arrives that is not the next one, on either side
 *   invented   more arrives than was sent
 *   lost       both sides read all they can and something is missing
 *   early end  an end arrives before the last octet, or one that was not sent
 *   end once   the connection ends twice, or something is told to it after its end
 *   freed      the hop, or its connection to the proxy, is still there at the end
 * A failed one is printed as "fuzz_net_tunnel: invariant: <name>" before the harness aborts.
 */

#include <ghoti.io/net/net.h>

#include "../../src/dial/hop_internal.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

[[noreturn]] void broken(const char * invariant) {
  std::fprintf(stderr, "fuzz_net_tunnel: invariant: %s\n", invariant);
  std::abort();
}

// ---- SOCKS5 -------------------------------------------------------------------------

struct Verdict {
  GNIO_HopStep step = GNIO_HOP_MORE;
  size_t used = 0;
  int reply = 0;
  std::string said;
};

// The whole of what the proxy says, read at once.
Verdict read_whole(const std::string & in, bool user, const std::string & asked) {
  Verdict v;
  auto octet = [&](size_t i) { return static_cast<unsigned char>(in[i]); };
  auto end = [&](GNIO_HopStep step, size_t used) {
    v.step = step;
    v.used = used;
    return v;
  };
  v.said = user ? std::string("\x05\x02\x00\x02", 4) : std::string("\x05\x01\x00", 3);
  if (in.size() < 2) {
    return end(GNIO_HOP_MORE, in.size());
  }
  if (octet(0) != 5) {
    return end(GNIO_HOP_BROKEN, 2);
  }
  size_t at = 2;
  if (octet(1) == 0xFF) {
    return end(GNIO_HOP_AUTH, 2);
  }
  if (octet(1) == 2 && user) {
    v.said += std::string("\x01\x02me\x06secret", 11);
    if (in.size() < 4) {
      return end(GNIO_HOP_MORE, in.size());
    }
    if (octet(2) != 1) {
      return end(GNIO_HOP_BROKEN, 4);
    }
    if (octet(3) != 0) {
      return end(GNIO_HOP_AUTH, 4);
    }
    at = 4;
  } else if (octet(1) != 0) {
    return end(GNIO_HOP_BROKEN, 2);
  }
  v.said += asked;
  const size_t left = in.size() - at;
  if (left > 0 && octet(at) != 5) {
    return end(GNIO_HOP_BROKEN, at + 1);
  }
  if (left > 1 && octet(at + 1) != 0) {
    v.reply = octet(at + 1);
    return end(GNIO_HOP_REFUSED, at + 2);
  }
  if (left > 3 && octet(at + 3) != 1 && octet(at + 3) != 3 && octet(at + 3) != 4) {
    return end(GNIO_HOP_BROKEN, at + 4);
  }
  if (left < 5) {
    return end(GNIO_HOP_MORE, in.size());
  }
  const size_t len = octet(at + 3) == 1 ? 10 : octet(at + 3) == 4 ? 22 : 7u + octet(at + 4);
  return left < len ? end(GNIO_HOP_MORE, in.size()) : end(GNIO_HOP_OPEN, at + len);
}

void socks(uint8_t options, const std::string & in) {
  static const std::string longest = std::string(63, 'a') + "." + std::string(63, 'b') + "."
      + std::string(63, 'c') + "." + std::string(61, 'd');
  const std::string places[] = {"place.test", "192.0.2.1", "2001:db8::1", longest};
  const std::string asked[] = {
      std::string("\x05\x01\x00\x03\x0aplace.test", 15),
      std::string("\x05\x01\x00\x01\xc0\x00\x02\x01", 8),
      std::string("\x05\x01\x00\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01", 20),
      std::string("\x05\x01\x00\x03\xfd", 5) + longest,
  };
  const bool user = (options & 2) != 0;
  const size_t place = options >> 2 & 3;
  const Verdict want =
      read_whole(in, user, asked[place] + std::string("\x01\xbb", 2));

  static GNIO_RouteHop hop;
  std::memset(&hop, 0, sizeof hop);
  hop.kind = GNIO_HOP_SOCKS5;
  if (user) {
    std::memcpy(hop.username, "me", 2);
    std::memcpy(hop.password, "secret", 6);
    hop.username_len = 2;
    hop.password_len = 6;
  }
  GNIO_Socks s;
  gnio_socks_begin(&s, &hop, places[place].c_str(), 443);
  std::string said;
  auto take = [&] {
    if (s.say_len > sizeof s.say) {
      broken("said");
    }
    said.append(reinterpret_cast<const char *>(s.say), s.say_len);
    s.say_len = 0;
  };
  take();
  const size_t cut = (options >> 4 & 7) ? (options >> 4 & 7) : in.size();
  size_t at = 0;
  GNIO_HopStep step = GNIO_HOP_MORE;
  while (at < in.size() && step == GNIO_HOP_MORE) {
    const size_t n = in.size() - at < cut ? in.size() - at : cut;
    size_t used = 0;
    step = gnio_socks_feed(&s, reinterpret_cast<const uint8_t *>(in.data()) + at, n, &used);
    if (used > n || (used == 0 && step == GNIO_HOP_MORE)) {
      broken("used");
    }
    at += used;
    take();
  }
  if (step != want.step) {
    broken("step");
  }
  if (at != want.used) {
    broken("used");
  }
  if (s.reply != want.reply) {
    broken("reply");
  }
  if (said != want.said) {
    broken("said");
  }
}

// ---- A connection over a hop --------------------------------------------------------

struct Carried {
  // The octets of a direction are a function of their place in it.
  static uint8_t octet(uint64_t at) {
    return static_cast<uint8_t>(at * 31 + (at >> 8) * 7 + 3);
  }

  // The wire under the connection to the proxy, both ways.
  std::string arriving;
  bool fin = false, reset = false;
  size_t room = 0;       // what the proxy takes now
  uint64_t taken = 0;    // by the proxy
  bool shut = false, wire_closed = false;

  GNIO_Conn * in = nullptr;
  GNIO_Conn * out = nullptr;
  GNIO_HopLink * hop = nullptr;
  bool open = false;
  uint64_t sent = 0, got = 0, wrote = 0;
  bool finished = false, eof = false, ended = false, closed = false;
  bool unread = false; // it ended paused, with both sides closed: the rest is dropped

  static Carried * of(void * ctx) {
    return static_cast<Carried *>(ctx);
  }
  void send(size_t n) {
    for (size_t i = 0; i < n; i++) {
      arriving.push_back(static_cast<char>(octet(sent++)));
    }
  }
  void readable() {
    if (!wire_closed) {
      (void)gnio_conn_readable(in);
    }
  }

  static GNIO_IoStatus read(void * ctx, uint8_t * buf, size_t cap, size_t * n) {
    Carried * c = of(ctx);
    if (c->reset) {
      return GNIO_IO_RESET;
    }
    if (c->arriving.empty()) {
      return c->fin ? GNIO_IO_EOF : GNIO_IO_WOULD_BLOCK;
    }
    *n = c->arriving.size() < cap ? c->arriving.size() : cap;
    std::memcpy(buf, c->arriving.data(), *n);
    c->arriving.erase(0, *n);
    return GNIO_IO_OK;
  }
  static GNIO_IoStatus write(void * ctx, const uint8_t * data, size_t len, size_t * n) {
    Carried * c = of(ctx);
    if (c->reset) {
      return GNIO_IO_RESET;
    }
    if (c->room == 0) {
      return GNIO_IO_WOULD_BLOCK;
    }
    *n = len < c->room ? len : c->room;
    c->room -= *n;
    for (size_t i = 0; i < *n; i++) {
      if (c->taken >= c->wrote) {
        broken("invented");
      }
      if (data[i] != octet(c->taken++)) {
        broken("order");
      }
    }
    return GNIO_IO_OK;
  }
  static GNIO_IoStatus shutdown(void * ctx) {
    Carried * c = of(ctx);
    if (!c->finished || c->taken != c->wrote) {
      broken("early end");
    }
    c->shut = true;
    return c->reset ? GNIO_IO_RESET : GNIO_IO_OK;
  }
  static void close(void * ctx, bool) {
    of(ctx)->wire_closed = true;
  }
};

void carry(const uint8_t * data, size_t size) {
  Carried c;
  GNIO_VirtualClock * clock = nullptr;
  if (gnio_virtual_clock_create(nullptr, 1000, 0, &clock) != GNIO_OK) {
    return;
  }
  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.hold_bytes = 256;
  limits.max_output_bytes = 1024;

  // The proxy says one octet, and all after it is the place's.
  GNIO_Hop h;
  std::memset(&h, 0, sizeof h);
  h.kind = GNIO_HOP_EXCHANGE;
  h.host = "proxy.test";
  h.host_len = 10;
  h.port = 1;
  h.exchange.ctx = &c;
  h.exchange.begin = [](void * ctx, GNIO_Conn * hop, const char *, uint16_t,
                         void ** state) {
    *state = ctx;
    Carried::of(ctx)->in = hop;
    return GNIO_HOP_MORE;
  };
  h.exchange.feed = [](void *, GNIO_Conn *, const uint8_t *, size_t len, size_t * used) {
    *used = len > 0;
    return len > 0 ? GNIO_HOP_OPEN : GNIO_HOP_BROKEN;
  };
  h.exchange.end = [](void *) {};
  h.exchange.release = [](void *) {};
  GNIO_Route * route = nullptr;
  if (gnio_route_create(nullptr, &h, 1, &route) != GNIO_OK) {
    std::abort();
  }
  GNIO_Transport wire;
  std::memset(&wire, 0, sizeof wire);
  wire.ctx = &c;
  wire.read = Carried::read;
  wire.write = Carried::write;
  wire.shutdown_write = Carried::shutdown;
  wire.close = Carried::close;
  GNIO_HopConfig config;
  std::memset(&config, 0, sizeof config);
  config.alloc = gnio_allocator_default();
  config.limits = &limits;
  config.clock = gnio_virtual_clock_clock(clock);
  config.hop_ms = 10000;
  config.route = route;
  config.hop = &route->hops[0];
  config.host = "place.test";
  config.port = 80;
  config.changed = [](void * ctx) { Carried::of(ctx)->open = true; };
  config.ctx = &c;
  if (gnio_hop_begin(&config, &wire, &c.hop) != GNIO_OK) {
    std::abort();
  }
  c.arriving = "+";
  c.send(size > 0 ? data[0] : 0);
  c.readable();
  if (!c.open) {
    broken("lost");
  }
  GNIO_Transport over;
  gnio_hop_take(c.hop, &over);
  GNIO_ConnHandler handler;
  std::memset(&handler, 0, sizeof handler);
  handler.on_data = [](GNIO_Conn *, void * ctx, const uint8_t * bytes, size_t len) {
    Carried * me = Carried::of(ctx);
    if (me->ended || me->eof) {
      broken("end once");
    }
    for (size_t i = 0; i < len; i++) {
      if (me->got >= me->sent) {
        broken("invented");
      }
      if (bytes[i] != Carried::octet(me->got++)) {
        broken("order");
      }
    }
  };
  handler.on_read_eof = [](GNIO_Conn *, void * ctx) {
    Carried * me = Carried::of(ctx);
    if (!me->fin || me->got != me->sent) {
      broken("early end");
    }
    me->eof = true;
  };
  handler.on_end = [](GNIO_Conn * conn, void * ctx, GNIO_EndReason) {
    Carried * me = Carried::of(ctx);
    if (me->ended) {
      broken("end once");
    }
    me->ended = true;
    me->unread = me->fin && me->finished && gnio_conn_is_paused(conn);
  };
  if (gnio_conn_create(nullptr, &limits, &over, config.clock, &handler, &c, &c.out)
      != GNIO_OK) {
    std::abort();
  }
  gnio_hop_attach(&over, c.out, 0);
  (void)gnio_conn_start(c.out);

  auto resume = [&] { (void)gnio_conn_resume_read(c.out); };
  auto takes = [&](size_t n) {
    c.room += n;
    if (!c.wire_closed) {
      (void)gnio_conn_writable(c.in);
    }
  };
  for (size_t i = 1; i + 1 < size && c.out; i += 2) {
    const size_t n = data[i + 1];
    switch (data[i] % 10) {
    case 0:
      if (!c.fin && !c.reset) {
        c.send(n);
        c.readable();
      }
      break;
    case 1:
      takes(n);
      break;
    case 2:
      (void)gnio_conn_pause_read(c.out);
      break;
    case 3:
      resume();
      break;
    case 4: {
      std::string bytes;
      for (size_t k = 0; k < n; k++) {
        bytes.push_back(static_cast<char>(Carried::octet(c.wrote + k)));
      }
      // Counted first: it may reach the wire before this returns.
      c.wrote += n;
      if (c.finished
          || gnio_conn_write(c.out, reinterpret_cast<const uint8_t *>(bytes.data()), n)
              != GNIO_OK) {
        c.wrote -= n;
      }
      break;
    }
    case 5:
      if (!c.finished) {
        c.finished = true;
        (void)gnio_conn_shutdown_write(c.out);
      }
      break;
    case 6:
      if (n < 128 && !c.reset) {
        c.fin = true;
        c.readable();
      }
      break;
    case 7:
      if (n < 32) {
        c.reset = true;
        c.closed = true;
        c.readable();
      }
      break;
    case 8:
      if (n < 32) {
        c.closed = true;
        (void)gnio_conn_close(c.out, GNIO_END_CLOSED);
      }
      break;
    case 9:
      if (n < 32) {
        c.closed = true;
        gnio_conn_destroy(c.out);
        c.out = nullptr;
      }
      break;
    default:
      break;
    }
  }
  if (!c.closed) {
    // Everybody reads. Nothing cut the connection short, so nothing may be missing.
    takes(1 << 20);
    resume();
    if ((c.got != c.sent && !c.unread) || c.taken != c.wrote) {
      broken("lost");
    }
    if ((c.fin && !c.eof && !c.unread) || (c.finished && !c.shut)) {
      broken("lost");
    }
  }
  gnio_conn_destroy(c.out);
  if (!c.wire_closed || gnio_hop_count() != 0) {
    broken("freed");
  }
  gnio_route_release(route);
  gnio_virtual_clock_destroy(clock);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size == 0) {
    return 0;
  }
  if (data[0] & 1) {
    carry(data + 1, size - 1 < 4096 ? size - 1 : 4096);
  } else {
    socks(data[0], std::string(reinterpret_cast<const char *>(data) + 1, size - 1));
  }
  return 0;
}
