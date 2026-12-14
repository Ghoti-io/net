/**
 * @file
 *
 * A connection over a scripted peer, under a virtual clock and a budget, with
 * a protocol that records what it is told.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GNIO_TESTS_NET_FIXTURE_H
#define GHOTI_IO_GNIO_TESTS_NET_FIXTURE_H

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include <cstdint>
#include <string>
#include <vector>

// A protocol that records every callback, in order, and does nothing else
// unless a test sets one of its hooks.
struct Recorder {
  GNIO_Conn * conn = nullptr;
  std::string data;              // every byte delivered, in order
  std::vector<size_t> deliveries; // the size of each on_data
  std::vector<std::string> events; // "open", "data", "eof", "hangup:N", ...
  bool ended = false;
  GNIO_EndReason end_reason = GNIO_END_OPEN;
  size_t callbacks_after_end = 0;
  void (*on_data_hook)(Recorder *) = nullptr;
  void (*on_end_hook)(Recorder *) = nullptr;

  static Recorder * self(void * ctx) {
    return static_cast<Recorder *>(ctx);
  }
  void note(const std::string & e) {
    if (ended) {
      callbacks_after_end++;
    }
    events.push_back(e);
  }
  static GNIO_ConnHandler handler() {
    GNIO_ConnHandler h{};
    h.on_open = [](GNIO_Conn *, void * ctx) { self(ctx)->note("open"); };
    h.on_data = [](GNIO_Conn *, void * ctx, const uint8_t * d, size_t n) {
      Recorder * r = self(ctx);
      r->note("data");
      r->data.append(reinterpret_cast<const char *>(d), n);
      r->deliveries.push_back(n);
      if (r->on_data_hook) {
        r->on_data_hook(r);
      }
    };
    h.on_read_eof = [](GNIO_Conn *, void * ctx) { self(ctx)->note("eof"); };
    h.on_hangup = [](GNIO_Conn *, void * ctx, size_t held) {
      self(ctx)->note("hangup:" + std::to_string(held));
    };
    h.on_drain = [](GNIO_Conn *, void * ctx) { self(ctx)->note("drain"); };
    h.on_tls_renegotiation = [](GNIO_Conn *, void * ctx) {
      self(ctx)->note("renegotiation");
    };
    h.on_end = [](GNIO_Conn *, void * ctx, GNIO_EndReason reason) {
      Recorder * r = self(ctx);
      r->note(std::string("end:") + gnio_end_reason_string(reason));
      r->ended = true;
      r->end_reason = reason;
      if (r->on_end_hook) {
        r->on_end_hook(r);
      }
    };
    return h;
  }
};

// The budget, the clock and the script outlive the connection; the
// destructor checks that everything the connection allocated came back.
struct Net {
  GNIO_Budget * budget = nullptr;
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_Conn * conn = nullptr;
  GNIO_Limits limits;

  // @p unix_start is the virtual clock's Unix second at the start.
  explicit Net(size_t window = GNIO_SCRIPT_UNLIMITED,
      uint64_t budget_bytes = 1 << 24,
      const GNIO_Allocator * base = nullptr,
      int64_t unix_start = 1700000000) {
    gnio_limits_default(&limits);
    EXPECT_EQ(gnio_budget_create(base, budget_bytes, &budget), GNIO_OK);
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, 1000, unix_start, &vc),
        GNIO_OK);
    EXPECT_EQ(gnio_script_create(nullptr, vc, window, &script), GNIO_OK);
  }

  GNIO_Result open(const GNIO_ConnHandler & h, void * ctx) {
    GNIO_Result r = gnio_conn_create(gnio_budget_allocator(budget), &limits,
        gnio_script_transport(script), gnio_virtual_clock_clock(vc), &h, ctx,
        &conn);
    return r;
  }

  void run() {
    ASSERT_EQ(gnio_script_run(script, conn), GNIO_OK);
  }

  std::string received() const {
    size_t n = 0;
    const uint8_t * p = gnio_script_received(script, &n);
    return n ? std::string(reinterpret_cast<const char *>(p), n) : "";
  }

  void send(const std::string & s) {
    ASSERT_EQ(gnio_script_send(script,
        reinterpret_cast<const uint8_t *>(s.data()), s.size()), GNIO_OK);
  }

  uint64_t now() const {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  }

  ~Net() {
    gnio_conn_destroy(conn);
    EXPECT_EQ(gnio_budget_in_use(budget), 0u)
        << "the connection left memory allocated";
    gnio_script_destroy(script);
    gnio_virtual_clock_destroy(vc);
    EXPECT_EQ(gnio_budget_destroy(budget), GNIO_OK);
  }
};

#endif // GHOTI_IO_GNIO_TESTS_NET_FIXTURE_H
