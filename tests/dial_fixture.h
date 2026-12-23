/**
 * @file
 *
 * A dialer over a scripted resolver and a scripted connector under a virtual
 * clock, with transports that only record how they were closed. Times are
 * milliseconds from the world's start.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GNIO_TESTS_DIAL_FIXTURE_H
#define GHOTI_IO_GNIO_TESTS_DIAL_FIXTURE_H

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstring>
#include <deque>
#include <functional>
#include <string>
#include <vector>

namespace dialfx {

// A transport that gives and takes nothing, and records its close.
struct FakeSocket {
  int closes = 0;
  bool abortive = false;
  std::function<void()> on_close;
  GNIO_Transport transport() {
    GNIO_Transport t;
    std::memset(&t, 0, sizeof t);
    t.ctx = this;
    t.read = [](void *, uint8_t *, size_t, size_t *) {
      return GNIO_IO_WOULD_BLOCK;
    };
    t.write = [](void *, const uint8_t *, size_t len, size_t * n) {
      *n = len;
      return GNIO_IO_OK;
    };
    t.shutdown_write = [](void *) { return GNIO_IO_OK; };
    t.close = [](void * ctx, bool abortive) {
      FakeSocket * s = static_cast<FakeSocket *>(ctx);
      s->closes++;
      s->abortive = abortive;
      if (s->on_close) {
        s->on_close();
      }
    };
    return t;
  }
};

inline GCU_Socket_Address at(const std::string & text, uint16_t port = 80) {
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_parse(&a, text.c_str(), port), GCU_SOCKET_OK)
      << text;
  return a;
}

inline std::string host_of(const GCU_Socket_Address & a) {
  char buf[128] = "";
  (void)gcu_socket_address_format(&a, buf, sizeof buf);
  std::string s = buf;
  size_t colon = s.rfind(':');
  s = s.substr(0, colon);
  if (!s.empty() && s.front() == '[') {
    s = s.substr(1, s.size() - 2);
  }
  return s;
}

// What on_dialed was told.
struct Outcome {
  int calls = 0;
  GNIO_Result result = GNIO_RESULT_COUNT;
  GNIO_DialReport report{};
  GNIO_Conn * conn = nullptr;
  GNIO_Dial * dial = nullptr;
  uint64_t at_ms = 0;
  std::string peer;
  std::function<void(GNIO_Dial *, GNIO_Conn *)> inside;
};

struct World {
  static constexpr uint64_t START = 1000;
  GNIO_VirtualClock * vc = nullptr;
  GNIO_ScriptResolver * sr = nullptr;
  GNIO_ScriptConnector * sc = nullptr;
  GNIO_Dialer * dialer = nullptr;
  GNIO_DialerConfig config;
  const GNIO_AddressRule * rule = nullptr; // what later dials are held to
  std::deque<FakeSocket> sockets; // their addresses stay
  std::deque<Outcome> outcomes;

  World() {
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, START, 1700000000, &vc),
        GNIO_OK);
    const GNIO_Clock * c = gnio_virtual_clock_clock(vc);
    EXPECT_EQ(gnio_script_resolver_create(nullptr, c, &sr), GNIO_OK);
    EXPECT_EQ(gnio_script_connector_create(nullptr, c, &sc), GNIO_OK);
    gnio_dialer_config_default(&config);
    config.clock = c;
    config.resolver = gnio_script_resolver_resolver(sr);
    config.connector = gnio_script_connector_connector(sc);
  }

  GNIO_Result create() {
    return gnio_dialer_create(&config, &dialer);
  }

  // Close every connection, cancel what remains and destroy the dialer.
  ~World() {
    for (Outcome & o : outcomes) {
      if (o.conn) {
        gnio_conn_destroy(o.conn);
      } else if (!o.calls && o.dial) {
        (void)gnio_dial_cancel(o.dial);
      }
    }
    if (dialer) {
      run(60000000);
      size_t left = 0;
      EXPECT_EQ(gnio_dialer_destroy(dialer, &left), GNIO_OK)
          << left << " outstanding";
    }
    gnio_script_resolver_destroy(sr);
    gnio_script_connector_destroy(sc);
    gnio_virtual_clock_destroy(vc);
  }

  uint64_t now() const {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc)) - START;
  }

  void run(uint64_t until) {
    ASSERT_EQ(gnio_script_dial_run(vc, dialer, sr, sc, START + until),
        GNIO_OK);
  }

  /* ---- The script ---------------------------------------------------------- */

  void answer(uint64_t after_ms, GCU_Socket_Family family,
      const std::vector<std::string> & addresses, bool final = false,
      GNIO_ResolveStatus status = GNIO_RESOLVE_OK) {
    std::vector<GCU_Socket_Address> list;
    for (const std::string & s : addresses) {
      list.push_back(at(s));
    }
    GNIO_ResolveAnswer a;
    std::memset(&a, 0, sizeof a);
    a.family = family;
    a.status = status;
    a.addresses = list.empty() ? nullptr : list.data();
    a.count = list.size();
    a.final = final;
    ASSERT_EQ(gnio_script_resolver_answer(sr, after_ms, &a), GNIO_OK);
  }
  void v6(uint64_t after_ms, const std::vector<std::string> & a,
      bool final = false) {
    answer(after_ms, GCU_SOCKET_IPV6, a, final);
  }
  void v4(uint64_t after_ms, const std::vector<std::string> & a,
      bool final = false) {
    answer(after_ms, GCU_SOCKET_IPV4, a, final);
  }

  // The attempt to `address` completes `after_ms` after it starts, with an
  // error (0 for success).
  FakeSocket * plan(const std::string & address, uint64_t after_ms,
      int error = 0, uint64_t cancel_ms = 0) {
    GNIO_ScriptAttemptPlan p;
    std::memset(&p, 0, sizeof p);
    p.address = at(address);
    p.after_ms = after_ms;
    p.cancel_ms = cancel_ms;
    FakeSocket * s = nullptr;
    if (after_ms != GNIO_NEVER && !error) {
      sockets.emplace_back();
      s = &sockets.back();
      p.result = GNIO_OK;
      p.transport = s->transport();
    } else {
      p.result = GNIO_ERR_IO;
      p.os_error = error;
    }
    EXPECT_EQ(gnio_script_connector_plan(sc, &p), GNIO_OK);
    return s;
  }
  void hang(const std::string & address, uint64_t cancel_ms = 0) {
    (void)plan(address, GNIO_NEVER, 0, cancel_ms);
  }

  /* ---- Dialing -------------------------------------------------------------- */

  GNIO_DialOptions options() {
    outcomes.emplace_back();
    GNIO_DialOptions o;
    std::memset(&o, 0, sizeof o);
    o.address_rule = rule;
    o.handler.on_data = [](GNIO_Conn *, void *, const uint8_t *, size_t) {};
    o.user = &outcomes.back();
    o.on_dialed = [](void * user, GNIO_Dial * dial, GNIO_Result result,
                      GNIO_Conn * conn, const GNIO_DialReport * report) {
      Outcome * out = static_cast<Outcome *>(user);
      out->calls++;
      out->result = result;
      out->conn = conn;
      out->report = *report;
      out->at_ms = out->report.duration_ms;
      if (result == GNIO_OK) {
        out->peer = host_of(report->peer);
      }
      if (out->inside) {
        out->inside(dial, conn);
      }
    };
    return o;
  }

  Outcome * dial(const std::string & name) {
    GNIO_DialOptions o = options();
    Outcome * out = &outcomes.back();
    EXPECT_EQ(gnio_dial_name(dialer, nullptr, name.data(), name.size(), 80,
                  &o, &out->dial),
        GNIO_OK)
        << name;
    return out;
  }

  Outcome * dial_addresses(const std::vector<std::string> & texts) {
    std::vector<GCU_Socket_Address> list;
    for (const std::string & s : texts) {
      list.push_back(at(s));
    }
    GNIO_DialOptions o = options();
    Outcome * out = &outcomes.back();
    EXPECT_EQ(gnio_dial_address(dialer, nullptr, list.data(), list.size(), &o,
                  &out->dial),
        GNIO_OK);
    return out;
  }

  // Each attempt as "address@ms", in the order started.
  std::string attempts() const {
    std::string s;
    for (size_t i = 0; i < gnio_script_connector_attempts(sc); i++) {
      GNIO_ScriptAttempt a = gnio_script_connector_attempt(sc, i);
      s += (i ? " " : "") + host_of(a.address) + "@"
          + std::to_string(a.started_ms - START);
    }
    return s;
  }

  GNIO_DialerStats stats() const {
    GNIO_DialerStats st;
    EXPECT_EQ(gnio_dialer_stats(dialer, &st), GNIO_OK);
    return st;
  }

  GNIO_ScriptResolverCounts resolver() const {
    return gnio_script_resolver_counts(sr);
  }

};

} // namespace dialfx

#endif // GHOTI_IO_GNIO_TESTS_DIAL_FIXTURE_H
