/**
 * @file
 *
 * The handshake's bound: its deadline, which runs from the accept and through
 * a revocation suspension, and the per-loop count of handshakes, which every
 * way a handshake ends gives back.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <algorithm>

using namespace tlsfx;

namespace {

// One connection under a counter, handshaking.
struct Hs {
  Recorder r;
  Counter k;
  Endpoint e;
  Net n;
  Client c;
  explicit Hs(uint64_t handshake_ms = 0) {
    EXPECT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    c.step(n);
    EXPECT_EQ(start_tls(n, e, &k, handshake_ms), GNIO_OK);
    EXPECT_EQ(k.in_progress, 1u);
  }
};

} // namespace

TEST(TlsHandshake, DefaultDeadlineIsTenSeconds) {
  GNIO_Timeouts t;
  gnio_timeouts_default(&t);
  EXPECT_EQ(t.handshake_ms, 10000u);
  Hs h;
  uint64_t t0 = h.n.now();
  ASSERT_EQ(gnio_script_advance(h.n.script, 9999), GNIO_OK);
  h.n.run();
  EXPECT_FALSE(h.r.ended);
  ASSERT_EQ(gnio_script_advance(h.n.script, 1), GNIO_OK);
  h.n.run();
  EXPECT_EQ(h.r.end_reason, GNIO_END_HANDSHAKE_DEADLINE);
  EXPECT_EQ(h.n.now() - t0, 10000u);
  // An orderly close, not a reset: the peer was sent nothing it could take
  // as data.
  EXPECT_TRUE(gnio_script_closed(h.n.script));
  EXPECT_FALSE(gnio_script_closed_abortively(h.n.script));
}

TEST(TlsHandshake, TheDeadlineRunsFromTheStartTimeGiven) {
  Recorder r;
  Endpoint e;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  uint64_t accepted = n.now();
  ASSERT_EQ(gnio_script_advance(n.script, 4000), GNIO_OK);
  n.run();
  ASSERT_EQ(start_tls(n, e, nullptr, 5000, accepted), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 999), GNIO_OK);
  n.run();
  EXPECT_FALSE(r.ended);
  EXPECT_EQ(gnio_conn_next_wakeup(n.conn), accepted + 5000);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_HANDSHAKE_DEADLINE);
}

// A start time far enough back that the deadline has passed already: the
// connection ends at the next call into it, never inside the one that armed
// the deadline (whose caller would otherwise see on_end before it returned).
TEST(TlsHandshake, DeadlineArmedForNowFiresAtTheNextCall) {
  Recorder r;
  Endpoint e;
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 20000), GNIO_OK);
  n.run();
  uint64_t long_ago = n.now() - 15000;
  ASSERT_EQ(start_tls(n, e, nullptr, 10000, long_ago), GNIO_OK);
  EXPECT_FALSE(r.ended) << "ended inside the call that armed the deadline";
  EXPECT_LE(gnio_conn_next_wakeup(n.conn), n.now());
  EXPECT_EQ(gnio_conn_tick(n.conn), GNIO_OK);
  EXPECT_EQ(r.end_reason, GNIO_END_HANDSHAKE_DEADLINE);
}

TEST(TlsHandshake, DeadlineCoversASuspension) {
  Recorder r;
  GNIO_ScriptFetcher * f = nullptr;
  Endpoint e(true, 0, false);
  Net n;
  Client c("toy.test", {}, nullptr, true);
  ASSERT_EQ(gnio_script_fetcher_create(nullptr, nullptr,
      GNIO_SCRIPT_FETCH_NEVER, 0, &f), GNIO_OK);
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
      &trust), GNIO_OK);
  e.settings.trust = trust;
  e.settings.fetcher = gnio_script_fetcher_fetcher(f);
  e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
  ASSERT_EQ(e.make(), GNIO_OK);
  ASSERT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  uint64_t t0 = n.now();
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  for (int i = 0; i < 50 && gnio_script_fetcher_counts(f).starts == 0; i++) {
    n.run();
    c.step(n);
  }
  ASSERT_EQ(gnio_script_fetcher_counts(f).starts, 1u);
  ASSERT_EQ(n.now(), t0);
  // Suspended for what would be 11 s: it ends at 10.
  ASSERT_EQ(gnio_script_advance(n.script, 9999), GNIO_OK);
  n.run();
  EXPECT_FALSE(r.ended);
  ASSERT_EQ(gnio_script_advance(n.script, 1), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_HANDSHAKE_DEADLINE);
  EXPECT_EQ(n.now() - t0, 10000u);
  EXPECT_EQ(gnio_script_fetcher_counts(f).cancels, 1u);
  // Orderly: closed, not reset.
  EXPECT_TRUE(gnio_script_closed(n.script));
  EXPECT_FALSE(gnio_script_closed_abortively(n.script));
  ASSERT_EQ(gnio_script_advance(n.script, 1000), GNIO_OK);
  n.run();
  gnio_conn_destroy(n.conn);
  n.conn = nullptr;
  gnio_script_fetcher_destroy(f);
}

TEST(TlsHandshake, TheDeadlineEndsWithTheHandshake) {
  Hs h;
  exchange(h.n, h.c);
  ASSERT_TRUE(h.c.connected());
  EXPECT_EQ(gnio_conn_next_wakeup(h.n.conn), GNIO_NEVER);
  ASSERT_EQ(gnio_script_advance(h.n.script, 60000), GNIO_OK);
  h.n.run();
  EXPECT_FALSE(h.r.ended);
}

TEST(TlsHandshake, PastTheLoopCapEndsAtOnce) {
  Recorder r1, r2;
  Counter k;
  k.cap = 1;
  Endpoint e;
  Net a, b;
  ASSERT_EQ(a.open(Recorder::handler(), &r1), GNIO_OK);
  ASSERT_EQ(b.open(Recorder::handler(), &r2), GNIO_OK);
  ASSERT_EQ(start_tls(a, e, &k), GNIO_OK);
  EXPECT_EQ(start_tls(b, e, &k), GNIO_ERR_LIMIT);
  EXPECT_EQ(r2.end_reason, GNIO_END_LIMIT);
  EXPECT_EQ(k.refused, 1u);
  EXPECT_EQ(k.in_progress, 1u);
  EXPECT_FALSE(r1.ended);
  b.run();
  EXPECT_TRUE(gnio_script_closed(b.script));
  size_t sent = 0;
  gnio_script_received(b.script, &sent);
  EXPECT_EQ(sent, 0u) << "a refused handshake sends nothing";
}

// Every way a handshake ends gives its place back.
TEST(TlsHandshake, CountReturnsOnCompletion) {
  Hs h;
  exchange(h.n, h.c);
  ASSERT_TRUE(h.c.connected());
  EXPECT_EQ(h.k.in_progress, 0u);
  EXPECT_EQ(h.k.ended, 1u);
  EXPECT_FALSE(h.r.ended);
}

TEST(TlsHandshake, CountReturnsOnFailure) {
  Hs h;
  h.n.send(std::string("\x16\x03\x01\x00\x05garba", 10));
  h.n.run();
  EXPECT_EQ(h.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(h.k.in_progress, 0u);
}

TEST(TlsHandshake, CountReturnsOnDeadline) {
  Hs h(500);
  ASSERT_EQ(gnio_script_advance(h.n.script, 500), GNIO_OK);
  h.n.run();
  EXPECT_EQ(h.r.end_reason, GNIO_END_HANDSHAKE_DEADLINE);
  EXPECT_EQ(h.k.in_progress, 0u);
}

TEST(TlsHandshake, CountReturnsOnPeerClose) {
  Hs h;
  ASSERT_EQ(gnio_script_fin(h.n.script), GNIO_OK);
  h.n.run();
  EXPECT_EQ(h.r.end_reason, GNIO_END_CLOSED);
  EXPECT_EQ(h.k.in_progress, 0u);
}

TEST(TlsHandshake, CountReturnsOnReset) {
  Hs h;
  ASSERT_EQ(gnio_script_reset(h.n.script), GNIO_OK);
  h.n.run();
  EXPECT_EQ(h.r.end_reason, GNIO_END_RESET);
  EXPECT_EQ(h.k.in_progress, 0u);
}

TEST(TlsHandshake, CountReturnsOnIoError) {
  {
    SCOPED_TRACE("read error");
    Hs h;
    ASSERT_EQ(gnio_script_read_error(h.n.script), GNIO_OK);
    h.n.run();
    EXPECT_EQ(h.r.end_reason, GNIO_END_IO);
    EXPECT_EQ(h.k.in_progress, 0u);
    EXPECT_EQ(h.k.ended, 1u);
  }
  {
    SCOPED_TRACE("write error, on the server's first flight");
    Recorder r;
    Counter k;
    Endpoint e;
    Net n;
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    Client c;
    // The script's actions run in order: writing fails before the hello.
    ASSERT_EQ(gnio_script_write_error(n.script), GNIO_OK);
    c.step(n);
    ASSERT_EQ(start_tls(n, e, &k), GNIO_OK);
    n.run();
    EXPECT_EQ(r.end_reason, GNIO_END_IO);
    EXPECT_EQ(k.begun, 1u);
    EXPECT_EQ(k.in_progress, 0u);
  }
}

TEST(TlsHandshake, CountReturnsOnClose) {
  for (bool destroy : {false, true}) {
    SCOPED_TRACE(destroy ? "destroy" : "close");
    Hs h;
    if (destroy) {
      gnio_conn_destroy(h.n.conn);
      h.n.conn = nullptr;
    } else {
      ASSERT_EQ(gnio_conn_close(h.n.conn, GNIO_END_LOCAL), GNIO_OK);
    }
    EXPECT_EQ(h.r.end_reason, GNIO_END_LOCAL);
    EXPECT_EQ(h.k.in_progress, 0u);
  }
}

TEST(TlsHandshake, CountReturnsOnOom) {
  // One of tls's allocations fails: at the start, then in each round of the
  // exchange in turn. Whatever it fails, the count comes back.
  size_t oom_ends = 0;
  for (size_t nth = 0; nth < 8; nth++) {
    SCOPED_TRACE(nth);
    Recorder r;
    Counter k;
    FailAlloc fa;
    Endpoint e(true, 0, false);
    ASSERT_EQ(e.make(&fa.a), GNIO_OK);
    Net n;
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    Client c;
    c.step(n);
    fa.fail_next = nth == 0 ? 1 : 0;
    GNIO_Result st = start_tls(n, e, &k);
    fa.fail_next = 0;
    if (nth == 0) {
      EXPECT_EQ(st, GNIO_ERR_OOM);
    }
    for (size_t i = 1; i < 40 && !r.ended && !c.connected(); i++) {
      fa.fail_next = i == nth ? 1 : 0;
      n.run();
      fa.fail_next = 0;
      c.step(n);
    }
    exchange(n, c);
    EXPECT_EQ(k.in_progress, 0u) << "the count was not given back";
    if (r.ended && r.end_reason == GNIO_END_OOM) {
      oom_ends++;
    }
  }
  EXPECT_GE(oom_ends, 2u) << "no allocation failure reached the handshake";
}

// After the handshake: sealing a write that needs tls's output to grow, with
// that allocation failing, ends the connection for want of memory.
TEST(TlsHandshake, OomSealingAWriteEndsWithOom) {
  Recorder r;
  FailAlloc fa;
  Endpoint e(true, 0, false);
  ASSERT_EQ(e.make(&fa.a), GNIO_OK);
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  Client c;
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  exchange(n, c);
  ASSERT_TRUE(c.connected());
  ASSERT_FALSE(r.ended);
  std::string big(16000, 'x');
  fa.fail_next = 1;
  GNIO_Result w = gnio_conn_write(n.conn,
      reinterpret_cast<const uint8_t *>(big.data()), big.size());
  n.run();
  fa.fail_next = 0;
  EXPECT_EQ(fa.failed, 1u) << "the write needed no allocation from tls";
  EXPECT_TRUE(w == GNIO_OK || w == GNIO_ERR_CANCELLED) << w;
  EXPECT_TRUE(r.ended);
  EXPECT_EQ(r.end_reason, GNIO_END_OOM);
}

// A staged close while the handshake is still running: no close_notify can
// be sent before it completes, so the connection ends at once, with a FIN
// and no alert, and gives the handshake count back then, not at the
// deadline. With part of the server's flight still unsent too.
TEST(TlsHandshake, AStagedCloseDuringTheHandshakeEndsAtOnce) {
  for (bool half_written : {false, true}) {
    SCOPED_TRACE(half_written ? "half the flight unsent" : "flight sent");
    Recorder r;
    Counter k;
    Endpoint e;
    Net n(half_written ? 200 : GNIO_SCRIPT_UNLIMITED);
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    Client c;
    c.step(n);
    ASSERT_EQ(start_tls(n, e, &k), GNIO_OK);
    n.run(); // the ClientHello is read and the server's flight queued
    ASSERT_FALSE(r.ended);
    ASSERT_EQ(k.in_progress, 1u);
    if (half_written) {
      ASSERT_GT(gnio_conn_output_buffered(n.conn), 0u)
          << "the flight went out whole";
    }
    uint64_t t0 = n.now();
    ASSERT_EQ(gnio_conn_close_staged(n.conn, 5000, 1 << 20), GNIO_OK);
    EXPECT_TRUE(r.ended) << "left to the handshake deadline";
    EXPECT_EQ(r.end_reason, GNIO_END_LOCAL);
    EXPECT_EQ(k.in_progress, 0u);
    EXPECT_EQ(n.now(), t0);
    n.run();
    EXPECT_TRUE(gnio_script_closed(n.script));
    EXPECT_FALSE(gnio_script_closed_abortively(n.script));
    ASSERT_FALSE(r.events.empty());
    EXPECT_EQ(r.events.back(), "end:" + std::string(
        gnio_end_reason_string(GNIO_END_LOCAL)));
  }
}

// One whole life of a TLS connection, from the start of TLS to the close:
// the handshake, a request and its reply, the server's close_notify and the
// client's. Every allocation of the connection and of tls is numbered, and
// `fail_at` fails one. Returns how many allocations the life made.
namespace sweep {
struct Outcome {
  bool ended = false;
  GNIO_EndReason reason = GNIO_END_OPEN;
  size_t in_progress = 0;
  size_t seen = 0;
  size_t failed = 0;
  std::string reply;
};
Outcome life(size_t fail_at) {
  Outcome o;
  Recorder r;
  Counter k;
  FailAlloc fa;
  Endpoint e(true, 0, false);
  EXPECT_EQ(e.make(&fa.a), GNIO_OK);
  {
    Net n(GNIO_SCRIPT_UNLIMITED, 1 << 24, &fa.a);
    Client c;
    fa.counting = true;
    fa.fail_at = fail_at;
    if (n.open(Recorder::handler(), &r) == GNIO_OK) {
      r.conn = n.conn;
      r.on_data_hook = [](Recorder * rec) {
        // A write refused for memory is the protocol's to act on, as any
        // protocol would: it gives up on the connection.
        GNIO_Result w = gnio_conn_write(rec->conn, u8("pong"), 4);
        if (w == GNIO_ERR_OOM) {
          (void)gnio_conn_close(rec->conn, GNIO_END_LOCAL);
          return;
        }
        (void)gnio_conn_shutdown_write(rec->conn);
      };
      c.step(n);
      (void)start_tls(n, e, &k);
      exchange(n, c);
      if (c.connected() && !r.ended) {
        c.write("ping");
        exchange(n, c);
      }
      // The client closes only a life that reached its end; a client still
      // waiting sends nothing, so that the connection's end cannot be the
      // FIN's doing.
      if (!gtls_conn_is_failed(c.conn) && c.connected()
          && c.plain == "pong") {
        (void)gtls_conn_close(c.conn);
        c.step(n);
        EXPECT_EQ(gnio_script_fin(n.script), GNIO_OK);
      }
      n.run();
      c.step(n);
      // No time passes in the script: a connection still open here would
      // be waiting on a deadline.
      o.ended = r.ended;
      o.reason = r.end_reason;
      o.reply = c.plain;
    } else {
      o.ended = true;
      o.reason = GNIO_END_OOM;
    }
    o.in_progress = k.in_progress;
    fa.counting = false;
    o.seen = fa.seen;
    o.failed = fa.failed;
  }
  return o;
}
} // namespace sweep

// The life with nothing failed, the control: it is served, and ends clean.
// Then each of its allocations fails in turn: every outcome ends the
// connection within the life (never waiting for a deadline), gives the
// handshake count back, and, when the failure was the connection's own,
// ends it for want of memory.
TEST(TlsHandshake, AnyOneAllocationFailingEndsTheConnection) {
  sweep::Outcome control = sweep::life(SIZE_MAX);
  ASSERT_TRUE(control.ended);
  EXPECT_EQ(control.reason, GNIO_END_CLOSED);
  EXPECT_EQ(control.reply, "pong");
  EXPECT_EQ(control.failed, 0u);
  ASSERT_GT(control.seen, 10u) << "too few allocations to sweep";
  size_t oom_ends = 0;
  for (size_t at = 0; at < control.seen; at++) {
    SCOPED_TRACE(at);
    sweep::Outcome o = sweep::life(at);
    EXPECT_EQ(o.failed, 1u);
    EXPECT_TRUE(o.ended) << "left waiting for a deadline";
    EXPECT_EQ(o.in_progress, 0u) << "the count was not given back";
    EXPECT_NE(o.reason, GNIO_END_HANDSHAKE_DEADLINE);
    if (o.reason == GNIO_END_OOM) {
      oom_ends++;
    } else {
      // Not ended for memory: the life went on to its clean end, the peer
      // saw the failure first, or the protocol's own write was refused and
      // it closed.
      EXPECT_TRUE(o.reason == GNIO_END_CLOSED
          || o.reason == GNIO_END_TLS_FAILED
          || o.reason == GNIO_END_TLS_TRUNCATED
          || o.reason == GNIO_END_LOCAL) << o.reason;
    }
  }
  EXPECT_GT(oom_ends, control.seen / 2) << oom_ends << " of " << control.seen;
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
