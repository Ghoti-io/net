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

#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/x509.h>

#include "../src/conn/conn_internal.h"

#include <algorithm>
#include <cstring>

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
      uint64_t delay_ms = 0, const GNIO_TlsFetcher * own = nullptr,
      size_t hold = 0) {
    if (hold) {
      n.limits.hold_bytes = hold;
    }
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
  std::memset(&rep, 0, sizeof rep);
  EXPECT_EQ(gnio_conn_tls_revocation(s.n.conn, &rep), GTLS_OK);
  // The client's own leaf, decided by the fetched list.
  ASSERT_GE(rep.count, 1u);
  EXPECT_EQ(rep.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(rep.outcome[0].source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(rep.outcome[0].fetched, GTLS_FETCH_ANSWERED);
  // The chain it presented.
  GTLS_PeerChain chain;
  std::memset(&chain, 0, sizeof chain);
  ASSERT_EQ(gnio_conn_tls_peer_chain(s.n.conn, &chain), GTLS_OK);
  ASSERT_GE(chain.count, 1u);
  EXPECT_EQ(std::vector<uint8_t>(chain.der[0], chain.der[0] + chain.der_len[0]),
      std::vector<uint8_t>(pki().client.begin(), pki().client.end()));
  EXPECT_GE(chain.path_count, 1u);
  s.c.write("after");
  s.c.step(s.n);
  s.n.run();
  EXPECT_EQ(s.r.data, "after");
}

// A shutdown asked for during the suspension waits for the handshake: once
// the fetch is answered and the handshake completes, the close_notify goes
// out, then the FIN.
TEST(TlsSuspension, AShutdownDuringTheSuspensionIsSentAfterTheHandshake) {
  // The fetch finishes when the test says.
  Susp s(GNIO_SCRIPT_FETCH_ANSWER, GTLS_REVOCATION_HARD, false);
  s.until_suspended();
  ASSERT_TRUE(gnio_conn_tls_handshaking(s.n.conn));
  ASSERT_EQ(gnio_conn_shutdown_write(s.n.conn), GNIO_OK);
  s.n.run();
  EXPECT_FALSE(gnio_script_peer_saw_fin(s.n.script)) << "FIN mid-handshake";
  EXPECT_FALSE(s.r.ended);
  EXPECT_EQ(gnio_script_fetcher_finish(s.f), 1u);
  exchange(s.n, s.c);
  ASSERT_TRUE(s.c.connected());
  s.n.run();
  s.c.step(s.n);
  EXPECT_TRUE(gnio_script_peer_saw_fin(s.n.script));
  EXPECT_EQ(gtls_conn_peer_closed(s.c.conn), 1)
      << "the FIN came without a close_notify";
  EXPECT_EQ(s.counts().resumes, 1u);
}

// A staged close during the suspension ends the connection at once,
// orderly, and cancels the fetch.
TEST(TlsSuspension, AStagedCloseDuringTheSuspensionEndsAtOnce) {
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD);
  s.until_suspended();
  ASSERT_TRUE(gnio_conn_tls_handshaking(s.n.conn));
  ASSERT_EQ(gnio_conn_close_staged(s.n.conn, 5000, 1 << 16), GNIO_OK);
  EXPECT_TRUE(s.r.ended);
  EXPECT_EQ(s.r.end_reason, GNIO_END_LOCAL);
  EXPECT_FALSE(gnio_script_closed_abortively(s.n.script));
  EXPECT_EQ(s.counts().cancels, 1u);
  EXPECT_EQ(s.counts().pending, 0u);
}

// An OCSP answer signed by a responder the server trusts only locally
// (tests/data/tls/client.ocsp, made by tools/make-ocsp-fixture.sh): with the
// settings' responders ref naming it, the client's leaf is checked good and
// the handshake completes under hard revocation; without it the answer's
// signer is unknown, nothing else decides, and the client is refused. Read
// at a second after the response was made (see the script).
namespace localresp {
const int64_t kWhen = 2400000000;
struct Run {
  bool opened = false;
  GNIO_EndReason end = GNIO_END_OPEN;
  GTLS_RevocationReport rep{};
};
Run run(bool with_responders) {
  Run out;
  std::vector<uint8_t> answer = load("client.ocsp");
  std::vector<uint8_t> rder = load("responder.der");
  GCERT_X509 rx;
  EXPECT_EQ(gcert_x509_parse(rder.data(), rder.size(), &rx), GCERT_OK);
  GCERT_OcspLocalResponder lr{&rx, nullptr};
  Recorder r;
  GNIO_ScriptFetcher * f = nullptr;
  Endpoint e(true, 0, false);
  Net n(GNIO_SCRIPT_UNLIMITED, 1 << 24, nullptr, kWhen);
  Client c("toy.test", {}, nullptr, true, nullptr, kWhen);
  EXPECT_EQ(gnio_script_fetcher_create(nullptr, n.script,
      GNIO_SCRIPT_FETCH_ANSWER, 0, &f), GNIO_OK);
  EXPECT_EQ(gnio_script_fetcher_set_answer(f, GCERT_EVIDENCE_OCSP,
      answer.data(), answer.size()), GNIO_OK);
  GNIO_TlsRef * trust = nullptr;
  GNIO_TlsRef * responders = nullptr;
  EXPECT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
      &trust), GNIO_OK);
  e.settings.trust = trust;
  if (with_responders) {
    EXPECT_EQ(gnio_tls_ref_create(nullptr, &lr, nullptr, nullptr,
        &responders), GNIO_OK);
    e.settings.responders = responders;
    e.sc->cfg.revocation_responder_count = 1;
  }
  e.settings.fetcher = gnio_script_fetcher_fetcher(f);
  e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
  e.sc->cfg.revocation_mode = GTLS_REVOCATION_HARD;
  EXPECT_EQ(e.make(), GNIO_OK);
  EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
  if (responders) {
    EXPECT_EQ(gnio_tls_ref_release(responders), GNIO_OK);
  }
  EXPECT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  r.conn = n.conn;
  c.step(n);
  EXPECT_EQ(start_tls(n, e), GNIO_OK);
  exchange(n, c);
  out.opened = has(r.events, "open");
  out.end = r.end_reason;
  if (out.opened) {
    EXPECT_EQ(gnio_conn_tls_revocation(n.conn, &out.rep), GTLS_OK);
  }
  gnio_conn_destroy(n.conn);
  n.conn = nullptr;
  gnio_script_fetcher_destroy(f);
  return out;
}
} // namespace localresp

TEST(TlsSuspension, ALocallyTrustedResponderDecidesTheCheck) {
  localresp::Run with = localresp::run(true);
  ASSERT_TRUE(with.opened) << "refused though the answer's signer is trusted "
                              "locally: end " << gnio_end_reason_string(with.end);
  ASSERT_GE(with.rep.count, 1u);
  EXPECT_EQ(with.rep.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(with.rep.outcome[0].source, GCERT_SOURCE_LOCAL_RESPONDER);
  EXPECT_EQ(with.rep.outcome[0].fetched, GTLS_FETCH_ANSWERED);
  localresp::Run without = localresp::run(false);
  EXPECT_FALSE(without.opened) << "served on an answer from an unknown signer";
  EXPECT_EQ(without.end, GNIO_END_TLS_FAILED);
}

TEST(TlsSuspension, AnUnavailableFetchRefusesUnderHardMode) {
  Susp s(GNIO_SCRIPT_FETCH_UNAVAILABLE, GTLS_REVOCATION_HARD);
  // The accessors answer until on_end returns.
  static GTLS_Result failure;
  static unsigned alert;
  failure = GTLS_OK;
  alert = 0;
  s.r.on_end_hook = [](Recorder * r) {
    failure = gnio_conn_tls_failure(r->conn);
    alert = gnio_conn_tls_alert(r->conn);
  };
  exchange(s.n, s.c);
  EXPECT_GE(s.counts().unavailable, 1u);
  EXPECT_EQ(s.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_FALSE(has(s.r.events, "open"));
  EXPECT_EQ(failure, GTLS_ERR_CERT_UNCHECKED);
  EXPECT_EQ(gtls_conn_peer_alert(s.c.conn), GTLS_ALERT_CERTIFICATE_UNKNOWN);
  EXPECT_EQ(alert, GTLS_ALERT_CERTIFICATE_UNKNOWN) << "the alert sent";
}

// While suspended, `tls` consumes everything fed to it, and the connection
// keeps reading: what the peer sends is taken, not left in the transport.
// The connection holds at most 1 KiB of ciphertext tls has not taken, so it
// can read on only while tls takes what it read.
TEST(TlsSuspension, BytesKeepBeingFedWhileSuspended) {
  Susp s(GNIO_SCRIPT_FETCH_NEVER, GTLS_REVOCATION_HARD, true, 0, nullptr,
      1024);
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
  EXPECT_GE(s.g.read_bytes - queued, 3000u) << "tls was not fed";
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
// An answer tls has no memory for leaves its want open, as tls documents;
// the scripted fetcher then marks it unavailable, so the handshake resumes.
TEST(TlsSuspension, AnOomAnswerIsMarkedUnavailableAndTheHandshakeResumes) {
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
TEST(TlsSuspension, AWantLeftOpenEndsByTheHandshakeDeadline) {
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
