/**
 * @file
 *
 * A handshake suspended for revocation evidence: the fetcher it is handed
 * to, what goes on while it waits, and how it ends.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include "../src/conn/conn_internal.h"

#include <algorithm>

using namespace tlsfx;

namespace {

bool has(const std::vector<std::string> & v, const std::string & e) {
  return std::find(v.begin(), v.end(), e) != v.end();
}

// A server that asks for the client's certificate and fetches revocation
// evidence for it, over a gated transport, and a client that presents one
// naming where its evidence is.
struct Susp {
  Recorder r;
  FailAlloc fa;
  GNIO_ScriptFetcher * f = nullptr;
  std::vector<uint8_t> crl = load("root.crl");
  Endpoint e{true, 0, false};
  Net n;
  Gate g{gnio_script_transport(n.script)};
  Client c{"toy.test", {}, nullptr, true};
  Susp(GNIO_ScriptFetchMode mode, GTLS_RevocationMode rm, bool scripted = true,
      uint64_t delay_ms = 0, const GNIO_TlsFetcher * own = nullptr) {
    EXPECT_EQ(gnio_script_fetcher_create(nullptr, scripted ? n.script : nullptr,
        mode, delay_ms, &f), GNIO_OK);
    EXPECT_EQ(gnio_script_fetcher_set_answer(f, GCERT_EVIDENCE_CRL, crl.data(),
        crl.size()), GNIO_OK);
    GNIO_TlsRef * trust = nullptr;
    EXPECT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
        &trust), GNIO_OK);
    e.settings.trust = trust;
    e.settings.fetcher = own ? own : gnio_script_fetcher_fetcher(f);
    e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
    e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    e.sc->cfg.revocation_mode = rm;
    EXPECT_EQ(e.make(&fa.a), GNIO_OK);
    // The endpoint's contexts hold the store now.
    EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
    GNIO_ConnHandler h = Recorder::handler();
    EXPECT_EQ(gnio_conn_create(gnio_budget_allocator(n.budget), &n.limits,
        &g.t, gnio_virtual_clock_clock(n.vc), &h, &r, &n.conn), GNIO_OK);
    r.conn = n.conn;
    c.step(n);
    EXPECT_EQ(start_tls(n, e), GNIO_OK);
  }
  ~Susp() {
    // The connection first: its end cancels a fetch the fetcher still holds.
    gnio_conn_destroy(n.conn);
    n.conn = nullptr;
    gnio_script_fetcher_destroy(f);
  }
  GNIO_ScriptFetcherCounts counts() const {
    return gnio_script_fetcher_counts(f);
  }
  // Exchange until the server has suspended its handshake.
  void until_suspended() {
    for (int i = 0; i < 50 && !gnio_conn_tls_handshaking(n.conn); i++) {
      n.run();
      c.step(n);
    }
    for (int i = 0; i < 50 && counts().starts == 0; i++) {
      n.run();
      c.step(n);
    }
    ASSERT_EQ(counts().starts, 1u) << "the handshake did not suspend";
  }
};

} // namespace

TEST(TlsSuspension, ResumeWithoutSuspensionIsRefused) {
  Recorder r;
  Endpoint e;
  Net n;
  Client c;
  EXPECT_EQ(gnio_conn_tls_resume(nullptr), GNIO_ERR_INVALID);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  EXPECT_EQ(gnio_conn_tls_resume(n.conn), GNIO_ERR_INVALID) << "plaintext";
  c.step(n);
  ASSERT_EQ(start_tls(n, e), GNIO_OK);
  EXPECT_EQ(gnio_conn_tls_resume(n.conn), GNIO_ERR_INVALID) << "handshaking";
  exchange(n, c);
  ASSERT_TRUE(c.connected());
  EXPECT_EQ(gnio_conn_tls_resume(n.conn), GNIO_ERR_INVALID) << "connected";
  EXPECT_EQ(r.events, std::vector<std::string>{"open"});
}

TEST(TlsSuspension, AnAnsweredFetchCompletesTheHandshake) {
  Susp s(GNIO_SCRIPT_FETCH_ANSWER, GTLS_REVOCATION_HARD, true, 250);
  uint64_t t0 = s.n.now();
  exchange(s.n, s.c);
  GNIO_ScriptFetcherCounts k = s.counts();
  EXPECT_EQ(k.starts, 1u);
  EXPECT_GE(k.answers, 1u);
  EXPECT_EQ(k.resumes, 1u);
  EXPECT_EQ(k.cancels, 0u);
  EXPECT_EQ(k.pending, 0u);
  EXPECT_GE(s.n.now() - t0, 250u);
  EXPECT_EQ(s.r.events, std::vector<std::string>{"open"});
  GTLS_RevocationReport rep;
  EXPECT_EQ(gnio_conn_tls_revocation(s.n.conn, &rep), GTLS_OK);
  s.c.write("after");
  s.c.step(s.n);
  s.n.run();
  EXPECT_EQ(s.r.data, "after");
}

TEST(TlsSuspension, AnUnavailableFetchRefusesUnderHardMode) {
  Susp s(GNIO_SCRIPT_FETCH_UNAVAILABLE, GTLS_REVOCATION_HARD);
  // The accessors answer until on_end returns.
  static GTLS_Result failure;
  failure = GTLS_OK;
  s.r.on_end_hook = [](Recorder * r) {
    failure = gnio_conn_tls_failure(r->conn);
  };
  exchange(s.n, s.c);
  EXPECT_GE(s.counts().unavailable, 1u);
  EXPECT_EQ(s.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_FALSE(has(s.r.events, "open"));
  EXPECT_EQ(failure, GTLS_ERR_CERT_UNCHECKED);
  EXPECT_EQ(gtls_conn_peer_alert(s.c.conn), GTLS_ALERT_CERTIFICATE_UNKNOWN);
}

// While suspended, `tls` consumes everything fed to it, and the connection
// keeps reading: what the peer sends is taken, not left in the transport.
TEST(TlsSuspension, BytesKeepBeingFedWhileSuspended) {
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD);
  s.until_suspended();
  ASSERT_TRUE(s.c.connected()) << "a 1.3 client is connected once it sent "
                                  "its Finished";
  std::string more(3000, 'm');
  s.c.write(more);
  s.c.step(s.n);
  s.n.run();
  size_t queued = s.g.read_bytes;
  s.c.write(more);
  s.c.step(s.n);
  s.n.run();
  EXPECT_GT(s.g.read_bytes, queued) << "the connection stopped reading";
  EXPECT_TRUE(gnio_conn_tls_handshaking(s.n.conn));
  EXPECT_EQ(s.r.data, "");
  EXPECT_FALSE(s.r.ended);
}

TEST(TlsSuspension, PeerEofEndsWithoutStreamEof) {
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD);
  s.until_suspended();
  uint64_t before = gnio_conn_tls_forbidden_calls();
  ASSERT_EQ(gnio_script_fin(s.n.script), GNIO_OK);
  s.n.run();
  EXPECT_EQ(gnio_conn_tls_forbidden_calls(), before)
      << "stream_eof or close was called while suspended";
  EXPECT_EQ(s.r.end_reason, GNIO_END_CLOSED);
  EXPECT_EQ(s.counts().cancels, 1u);
  EXPECT_EQ(s.counts().pending, 0u);
}

TEST(TlsSuspension, ShutdownWhileSuspendedSendsNoCloseNotify) {
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD);
  s.until_suspended();
  uint64_t before = gnio_conn_tls_forbidden_calls();
  ASSERT_EQ(gnio_conn_close(s.n.conn, GNIO_END_LOCAL), GNIO_OK);
  s.n.run();
  EXPECT_EQ(gnio_conn_tls_forbidden_calls(), before);
  EXPECT_EQ(s.r.end_reason, GNIO_END_LOCAL);
}

TEST(TlsSuspension, FetcherCancelRunsOnce) {
  for (int how = 0; how < 3; how++) {
    SCOPED_TRACE(how);
    Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD);
    s.until_suspended();
    if (how == 0) {
      ASSERT_EQ(gnio_conn_close(s.n.conn, GNIO_END_LOCAL), GNIO_OK);
      s.n.run();
    } else if (how == 1) {
      ASSERT_EQ(gnio_script_reset(s.n.script), GNIO_OK);
      s.n.run();
    }
    gnio_conn_destroy(s.n.conn);
    s.n.conn = nullptr;
    EXPECT_EQ(s.counts().cancels, 1u);
    EXPECT_TRUE(s.r.ended);
  }
}

TEST(TlsSuspension, CancelComesBeforeOnEnd) {
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD);
  s.until_suspended();
  static Susp * self;
  static size_t at_end;
  self = &s;
  at_end = 99;
  s.r.on_end_hook = [](Recorder *) { at_end = self->counts().cancels; };
  ASSERT_EQ(gnio_conn_close(s.n.conn, GNIO_END_LOCAL), GNIO_OK);
  s.n.run();
  EXPECT_EQ(at_end, 1u);
}

// tls leaves a want open when its answer runs out of memory; the scripted
// fetcher then marks it unavailable, and the handshake resumes (soft mode:
// unchecked, served).
TEST(TlsSuspension, OomAnswerEndsByTheHandshakeDeadline) {
  {
    Susp s(GNIO_SCRIPT_FETCH_ANSWER, GTLS_REVOCATION_SOFT, false);
    s.until_suspended();
    s.fa.fail_next = 1;
    EXPECT_EQ(gnio_script_fetcher_finish(s.f), 1u);
    s.fa.fail_next = 0;
    EXPECT_EQ(s.counts().oom, 1u);
    EXPECT_GE(s.counts().unavailable, 1u);
    exchange(s.n, s.c);
    EXPECT_EQ(s.r.events, std::vector<std::string>{"open"})
        << "the want was left open after the OOM";
  }
  // A fetcher that leaves the want open: the resume is refused, and the
  // handshake deadline ends it.
  struct Bad {
    GNIO_Conn * conn = nullptr;
    GTLS_Conn * tls = nullptr;
    size_t cancels = 0;
  } bad;
  GNIO_TlsFetcher fetch{&bad,
      [](void * ctx, GNIO_Conn * c, GTLS_Conn * t) {
        static_cast<Bad *>(ctx)->conn = c;
        static_cast<Bad *>(ctx)->tls = t;
      },
      [](void * ctx, GNIO_Conn *, GTLS_Conn *) {
        static_cast<Bad *>(ctx)->cancels++;
      }};
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_SOFT, false, 0, &fetch);
  for (int i = 0; i < 50 && !bad.tls; i++) {
    s.n.run();
    s.c.step(s.n);
  }
  ASSERT_NE(bad.tls, nullptr);
  EXPECT_EQ(gnio_conn_tls_resume(s.n.conn), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_script_advance(s.n.script, 10000), GNIO_OK);
  s.n.run();
  EXPECT_EQ(s.r.end_reason, GNIO_END_HANDSHAKE_DEADLINE);
  EXPECT_EQ(bad.cancels, 1u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
