/**
 * @file
 *
 * Post-handshake authentication through a connection: the request, what
 * goes on while it waits (reading that a pause does not stop, a revocation
 * check that leaves the connection connected), and how the protocol learns
 * the outcome.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <ghoti.io/certificate/revocation.h>

#include <algorithm>
#include <cstring>

using namespace tlsfx;

namespace {

// A protocol that also records the outcome of a post-handshake request.
struct PhaRec : Recorder {
  std::vector<GTLS_ClientAuthStatus> told;
  static GNIO_ConnHandler handler() {
    GNIO_ConnHandler h = Recorder::handler();
    h.on_tls_client_auth = [](GNIO_Conn *, void * ctx,
                               GTLS_ClientAuthStatus st) {
      PhaRec * r = static_cast<PhaRec *>(self(ctx));
      r->note("pha:" + std::to_string(static_cast<int>(st)));
      r->told.push_back(st);
    };
    return h;
  }
};

void offer_pha(GTLS_ContextConfig * cfg) {
  cfg->post_handshake_auth = 1;
}

int refuse_all(void *, const GTLS_Conn *, const GTLS_PeerChain *) {
  return 0;
}

// A server that may ask after the handshake, over a gated transport, and a
// client that offered it (and has a certificate, unless told not to).
struct Pha {
  PhaRec r;
  FailAlloc fa;
  Endpoint e{true, 0, false};
  Net n;
  Gate g{gnio_script_transport(n.script)};
  std::unique_ptr<Client> c;
  GNIO_ScriptFetcher * f = nullptr;
  Pha(bool client_offers = true, bool client_cert = true,
      bool policy_refuses = false, bool revocation = false,
      GNIO_ScriptFetchMode mode = GNIO_SCRIPT_FETCH_NEVER,
      bool complete = true) {
    GNIO_TlsRef * trust = nullptr;
    EXPECT_EQ(gnio_tls_ref_create(nullptr, pki().trust, nullptr, nullptr,
        &trust), GNIO_OK);
    e.settings.trust = trust;
    e.sc->cfg.post_handshake_auth = 1;
    if (policy_refuses) {
      e.sc->cfg.peer_policy = refuse_all;
    }
    if (revocation) {
      std::vector<uint8_t> crl = load("root.crl");
      EXPECT_EQ(gnio_script_fetcher_create(nullptr, n.script, mode, 0, &f),
          GNIO_OK);
      EXPECT_EQ(gnio_script_fetcher_set_answer(f, GCERT_EVIDENCE_CRL,
          crl.data(), crl.size()), GNIO_OK);
      e.settings.fetcher = gnio_script_fetcher_fetcher(f);
      e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      e.sc->cfg.revocation_mode = GTLS_REVOCATION_HARD;
    }
    EXPECT_EQ(e.make(&fa.a), GNIO_OK);
    EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
    GNIO_ConnHandler h = PhaRec::handler();
    EXPECT_EQ(gnio_conn_create(gnio_budget_allocator(n.budget), &n.limits,
        &g.t, gnio_virtual_clock_clock(n.vc), &h, &r, &n.conn), GNIO_OK);
    r.conn = n.conn;
    c.reset(new Client("toy.test", {}, client_offers ? offer_pha : nullptr,
        client_cert));
    c->step(n);
    EXPECT_EQ(start_tls(n, e), GNIO_OK);
    if (complete) {
      exchange(n, *c);
    }
  }
  ~Pha() {
    gnio_conn_destroy(n.conn);
    n.conn = nullptr;
    if (f) {
      gnio_script_fetcher_destroy(f);
    }
  }
  GTLS_ClientAuthStatus status() const {
    GTLS_ClientAuthStatus st = GTLS_CLIENT_AUTH_NOT_REQUESTED;
    EXPECT_EQ(gnio_conn_tls_client_auth(n.conn, &st, nullptr), GTLS_OK);
    return st;
  }
  GTLS_Result ask(GTLS_ClientAuthMode mode = GTLS_CLIENT_AUTH_REQUEST) {
    GTLS_Result res = GTLS_OK;
    EXPECT_EQ(gnio_conn_tls_request_client_auth(n.conn, mode, &res), GNIO_OK);
    return res;
  }
};

// Send @p total bytes from the client ahead of anything it answers: sealed
// and handed to the peer's script without feeding it what the server sent,
// so that its answer to a request already made comes after them.
void send_ahead(Pha & p, size_t total, char fill) {
  const size_t chunk = 16000;
  for (size_t sent = 0; sent < total;) {
    size_t n = std::min(chunk, total - sent);
    size_t w = 0;
    std::string data(n, fill);
    ASSERT_EQ(gtls_conn_write(p.c->conn, data.data(), n, &w), GTLS_OK);
    ASSERT_EQ(w, n);
    sent += n;
    const unsigned char * out = nullptr;
    size_t olen = 0;
    ASSERT_EQ(gtls_conn_stream_output(p.c->conn, &out, &olen), GTLS_OK);
    ASSERT_GT(olen, 0u);
    ASSERT_EQ(gnio_script_send(p.n.script, out, olen), GNIO_OK);
    gtls_conn_stream_consume(p.c->conn, olen);
  }
}

} // namespace

// The call is tls's own, on the connection, and nothing else.
TEST(TlsPha, TheRequestIsTlssOwnAnswer) {
  GTLS_Result res = GTLS_OK;
  EXPECT_EQ(gnio_conn_tls_request_client_auth(nullptr,
      GTLS_CLIENT_AUTH_REQUEST, &res), GNIO_ERR_INVALID);
  {
    Pha p;
    ASSERT_TRUE(p.c->connected());
    EXPECT_EQ(gnio_conn_tls_request_client_auth(p.n.conn,
        GTLS_CLIENT_AUTH_REQUEST, nullptr), GNIO_ERR_INVALID);
    EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_NOT_REQUESTED);
    EXPECT_EQ(p.ask(), GTLS_OK);
    EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_PENDING);
    // A second while one is outstanding is tls's refusal, not ours.
    EXPECT_EQ(p.ask(), GTLS_ERR_INVALID);
    // The request went out in the same call.
    EXPECT_GT(p.n.received().size(), 0u);
    EXPECT_TRUE(p.r.told.empty());
  }
  {
    // The client did not offer the extension: tls says so.
    Pha p(false);
    ASSERT_TRUE(p.c->connected());
    EXPECT_EQ(p.ask(), GTLS_ERR_UNSUPPORTED);
    EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
  {
    // A handshake that has not completed, and a connection with no TLS.
    PhaRec r;
    Net n;
    GNIO_ConnHandler h = PhaRec::handler();
    ASSERT_EQ(n.open(h, &r), GNIO_OK);
    EXPECT_EQ(gnio_conn_tls_request_client_auth(n.conn,
        GTLS_CLIENT_AUTH_REQUEST, &res), GNIO_ERR_INVALID);
    EXPECT_EQ(gnio_conn_start(n.conn), GNIO_OK);
    EXPECT_EQ(gnio_conn_tls_request_client_auth(n.conn,
        GTLS_CLIENT_AUTH_REQUEST, &res), GNIO_ERR_INVALID) << "no TLS";
  }
}

// The protocol is told once, when the answer is complete, and not before;
// the chain is the client's from then on.
TEST(TlsPha, TheOutcomeIsToldOnceAfterTheAnswer) {
  Pha p;
  ASSERT_EQ(p.ask(), GTLS_OK);
  p.n.run();
  EXPECT_TRUE(p.r.told.empty()) << "told before the client answered";
  GTLS_PeerChain chain;
  std::memset(&chain, 0, sizeof chain);
  EXPECT_EQ(gnio_conn_tls_peer_chain(p.n.conn, &chain), GTLS_OK);
  EXPECT_EQ(chain.count, 0u) << "an identity before the verdict";
  exchange(p.n, *p.c);
  ASSERT_EQ(p.r.told.size(), 1u);
  EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_AUTHENTICATED);
  std::memset(&chain, 0, sizeof chain);
  ASSERT_EQ(gnio_conn_tls_peer_chain(p.n.conn, &chain), GTLS_OK);
  ASSERT_GE(chain.count, 1u);
  EXPECT_TRUE(chain.post_handshake);
  // The connection goes on, and a client that is authenticated is asked no
  // more.
  p.c->write("after");
  exchange(p.n, *p.c);
  EXPECT_EQ(p.r.data, "after");
  EXPECT_EQ(p.ask(), GTLS_ERR_INVALID);
  EXPECT_EQ(p.r.told.size(), 1u);
  EXPECT_FALSE(p.r.ended);
}

// An empty answer under request is a decline the protocol hears; under
// require it is a refusal, which it hears before the connection ends.
TEST(TlsPha, ADeclineAndARefusalAreToldBeforeTheEnd) {
  {
    Pha p(true, false);
    ASSERT_EQ(p.ask(GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
    exchange(p.n, *p.c);
    ASSERT_EQ(p.r.told.size(), 1u);
    EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_DECLINED);
    EXPECT_FALSE(p.r.ended);
  }
  {
    Pha p(true, false);
    ASSERT_EQ(p.ask(GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    exchange(p.n, *p.c);
    ASSERT_EQ(p.r.told.size(), 1u);
    EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_REFUSED);
    ASSERT_TRUE(p.r.ended);
    EXPECT_EQ(p.r.end_reason, GNIO_END_TLS_FAILED);
    ASSERT_GE(p.r.events.size(), 2u);
    EXPECT_EQ(p.r.events[p.r.events.size() - 2],
        "pha:" + std::to_string(static_cast<int>(GTLS_CLIENT_AUTH_REFUSED)));
  }
  {
    // A certificate the policy refuses.
    Pha p(true, true, true);
    ASSERT_EQ(p.ask(), GTLS_OK);
    exchange(p.n, *p.c);
    ASSERT_EQ(p.r.told.size(), 1u);
    EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_REFUSED);
    ASSERT_TRUE(p.r.ended);
    EXPECT_EQ(p.r.end_reason, GNIO_END_TLS_FAILED);
    EXPECT_EQ(p.r.callbacks_after_end, 0u);
  }
}

// A request that never completes is not told, and the end does not tell it.
TEST(TlsPha, AConnectionThatEndsFirstTellsNothing) {
  Pha p;
  ASSERT_EQ(p.ask(), GTLS_OK);
  ASSERT_EQ(gnio_conn_close(p.n.conn, GNIO_END_LOCAL), GNIO_OK);
  p.n.run();
  EXPECT_TRUE(p.r.ended);
  EXPECT_TRUE(p.r.told.empty());
}

// While the request is outstanding the connection reads and feeds tls
// whatever the protocol's pause, and keeps what tls would not hold for the
// protocol, so that an answer behind a full buffer is reached.
TEST(TlsPha, TheAnswerBehindPipelinedDataIsReachedWhilePaused) {
  Pha p;
  ASSERT_EQ(gnio_conn_pause_read(p.n.conn), GNIO_OK);
  ASSERT_EQ(p.ask(), GTLS_OK);
  // More than tls takes records ahead of a following one for (its
  // application buffer takes the next record only while 16 KiB of room
  // is left in 64 KiB), and less than that and the connection's own room
  // together: the answer is reached only if the connection moves what tls
  // holds out of its way.
  std::string data(60000, 'x');
  send_ahead(p, data.size(), 'x');
  exchange(p.n, *p.c);
  ASSERT_EQ(p.r.told.size(), 1u) << "the answer was not reached";
  EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_TRUE(p.r.data.empty()) << "delivered while paused";
  ASSERT_EQ(gnio_conn_resume_read(p.n.conn), GNIO_OK);
  exchange(p.n, *p.c);
  EXPECT_EQ(p.r.data.size(), data.size());
  EXPECT_EQ(p.r.data, data);
}

// What is kept for the protocol is bounded: a client that sends far more
// than the buffers hold ahead of its answer is not answered, and the
// connection holds no more than it was given room for.
TEST(TlsPha, WhatIsKeptWhilePausedIsBounded) {
  Pha p;
  ASSERT_EQ(gnio_conn_pause_read(p.n.conn), GNIO_OK);
  ASSERT_EQ(p.ask(), GTLS_OK);
  send_ahead(p, 600000, 'y');
  exchange(p.n, *p.c);
  EXPECT_TRUE(p.r.told.empty());
  EXPECT_TRUE(p.r.data.empty());
  EXPECT_LT(gnio_budget_in_use(p.n.budget), 400000u);
  // What the connection keeps for the protocol is exactly its holding bound
  // (`hold_bytes`): full, and not a byte past it.
  EXPECT_EQ(gnio_conn_held(p.n.conn), p.n.limits.hold_bytes);
  EXPECT_FALSE(p.r.ended);
}

// Without a pending request a pause is a pause: what tls holds stays there.
TEST(TlsPha, WithoutARequestAPauseStillPauses) {
  Pha p;
  ASSERT_EQ(gnio_conn_pause_read(p.n.conn), GNIO_OK);
  send_ahead(p, 70000, 'z');
  exchange(p.n, *p.c);
  EXPECT_TRUE(p.r.data.empty());
  EXPECT_LT(gnio_budget_in_use(p.n.budget), 300000u);
}

// The answer's own revocation check waits for the fetcher with the
// connection connected: the protocol's bytes flow both ways, and the peer's
// end of stream is a connected connection's.
TEST(TlsPha, ASuspensionAfterTheHandshakeLeavesTheConnectionConnected) {
  Pha p(true, true, false, true, GNIO_SCRIPT_FETCH_NEVER);
  ASSERT_EQ(p.ask(), GTLS_OK);
  for (int i = 0; i < 50 && gnio_script_fetcher_counts(p.f).starts == 0; i++) {
    p.n.run();
    p.c->step(p.n);
  }
  ASSERT_EQ(gnio_script_fetcher_counts(p.f).starts, 1u)
      << "the check did not suspend";
  EXPECT_TRUE(p.r.told.empty()) << "the verdict came before the fetch";
  EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_PENDING);
  uint64_t before = gnio_conn_tls_forbidden_calls();
  // Both ways, while the check waits.
  p.c->write("up");
  ASSERT_EQ(gnio_conn_write(p.n.conn, reinterpret_cast<const uint8_t *>("down"),
      4), GNIO_OK);
  exchange(p.n, *p.c);
  EXPECT_EQ(p.r.data, "up");
  EXPECT_EQ(p.c->plain, "down");
  // The peer sends more and ends its stream without a close_notify: the
  // connection reads it, delivers it, and ends as a connected one does.
  p.c->write("more");
  exchange(p.n, *p.c);
  ASSERT_EQ(gnio_script_fin(p.n.script), GNIO_OK);
  p.n.run();
  EXPECT_EQ(p.r.data, "upmore");
  EXPECT_TRUE(p.r.ended);
  EXPECT_EQ(p.r.end_reason, GNIO_END_TLS_TRUNCATED);
  EXPECT_EQ(gnio_conn_tls_forbidden_calls(), before);
  EXPECT_EQ(gnio_script_fetcher_counts(p.f).cancels, 1u);
  EXPECT_EQ(gnio_script_fetcher_counts(p.f).pending, 0u);
}

// The connection may be closed in a suspension that began after the
// handshake: its close_notify goes out, and nothing tls forbids is called.
TEST(TlsPha, ACloseDuringTheSuspensionSendsTheCloseNotify) {
  Pha p(true, true, false, true, GNIO_SCRIPT_FETCH_NEVER);
  ASSERT_EQ(p.ask(), GTLS_OK);
  for (int i = 0; i < 50 && gnio_script_fetcher_counts(p.f).starts == 0; i++) {
    p.n.run();
    p.c->step(p.n);
  }
  ASSERT_EQ(gnio_script_fetcher_counts(p.f).starts, 1u);
  uint64_t before = gnio_conn_tls_forbidden_calls();
  ASSERT_EQ(gnio_conn_close_staged(p.n.conn, 1000, 1 << 16), GNIO_OK);
  exchange(p.n, *p.c);
  EXPECT_EQ(gnio_conn_tls_forbidden_calls(), before);
  EXPECT_TRUE(gtls_conn_peer_closed(p.c->conn)) << "no close_notify";
}

// The fetch answered, the verdict comes and the protocol is told.
TEST(TlsPha, AnAnsweredFetchGivesTheVerdict) {
  Pha p(true, true, false, true, GNIO_SCRIPT_FETCH_ANSWER);
  ASSERT_EQ(p.ask(), GTLS_OK);
  exchange(p.n, *p.c);
  ASSERT_EQ(p.r.told.size(), 1u);
  EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_AUTHENTICATED);
  GNIO_ScriptFetcherCounts k = gnio_script_fetcher_counts(p.f);
  EXPECT_EQ(k.starts, 1u);
  EXPECT_EQ(k.resumes, 1u);
  EXPECT_EQ(k.pending, 0u);
  p.c->write("after");
  exchange(p.n, *p.c);
  EXPECT_EQ(p.r.data, "after");
}

// The call is refused, with nothing changed, before the handshake has
// completed; the same connection takes it once it has.
TEST(TlsPha, ARequestIsRefusedBeforeTheHandshakeHasCompleted) {
  GTLS_Result res = GTLS_OK;
  Pha p(true, true, false, false, GNIO_SCRIPT_FETCH_NEVER, false);
  ASSERT_TRUE(gnio_conn_tls_handshaking(p.n.conn));
  EXPECT_EQ(gnio_conn_tls_request_client_auth(p.n.conn,
      GTLS_CLIENT_AUTH_REQUEST, &res), GNIO_ERR_INVALID);
  exchange(p.n, *p.c);
  ASSERT_FALSE(gnio_conn_tls_handshaking(p.n.conn));
  // The refusal left nothing pending: a request now is the first.
  EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(p.ask(), GTLS_OK);
}

// ... and once the connection is closing, with nothing changed.
TEST(TlsPha, ARequestIsRefusedOnAConnectionThatIsClosing) {
  GTLS_Result res = GTLS_OK;
  Pha p;
  ASSERT_EQ(gnio_conn_close_staged(p.n.conn, 1000, 65536), GNIO_OK);
  ASSERT_FALSE(p.r.ended) << "the close has not finished";
  EXPECT_EQ(gnio_conn_tls_request_client_auth(p.n.conn,
      GTLS_CLIENT_AUTH_REQUEST, &res), GNIO_ERR_INVALID);
  EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_NOT_REQUESTED);
}

// A staged close that begins with a request outstanding ends as any staged
// close does, and the protocol, which closed, is told nothing of it.
TEST(TlsPha, AStagedCloseWithARequestPendingEndsInTheOrdinaryWayAndTellsNothing) {
  Pha p;
  ASSERT_EQ(p.ask(), GTLS_OK);
  ASSERT_EQ(gnio_conn_close_staged(p.n.conn, 1000, 65536), GNIO_OK);
  exchange(p.n, *p.c);
  ASSERT_EQ(gnio_script_fin(p.n.script), GNIO_OK);
  p.n.run();
  ASSERT_EQ(gnio_script_advance(p.n.script, 5000), GNIO_OK);
  p.n.run();
  ASSERT_TRUE(p.r.ended);
  EXPECT_EQ(p.r.end_reason, GNIO_END_CLOSED);
  EXPECT_TRUE(p.r.told.empty());
  EXPECT_EQ(p.r.callbacks_after_end, 0u);
}

// The handshake's deadline is the handshake's: a revocation wait that
// begins after it is not under it.
TEST(TlsPha, TheHandshakeDeadlineDoesNotApplyToASuspensionAfterIt) {
  Pha p(true, true, false, true, GNIO_SCRIPT_FETCH_NEVER);
  ASSERT_EQ(p.ask(), GTLS_OK);
  for (int i = 0; i < 50 && gnio_script_fetcher_counts(p.f).starts == 0; i++) {
    p.n.run();
    p.c->step(p.n);
  }
  ASSERT_EQ(gnio_script_fetcher_counts(p.f).starts, 1u);
  // Three times the default handshake bound.
  ASSERT_EQ(gnio_script_advance(p.n.script, 30000), GNIO_OK);
  p.n.run();
  EXPECT_FALSE(p.r.ended);
  EXPECT_EQ(p.status(), GTLS_CLIENT_AUTH_PENDING);
}

// The outcome is told before what the client sent ahead of its answer and
// the protocol held back (a pause): a protocol that parses what follows
// takes the new identity for it. See `on_tls_client_auth`.
TEST(TlsPha, TheOutcomeIsToldBeforeWhatWasHeldBehindTheAnswer) {
  Pha p;
  ASSERT_EQ(gnio_conn_pause_read(p.n.conn), GNIO_OK);
  ASSERT_EQ(p.ask(), GTLS_OK);
  send_ahead(p, 5000, 'x');
  exchange(p.n, *p.c);
  ASSERT_EQ(p.r.told.size(), 1u);
  ASSERT_TRUE(p.r.data.empty());
  ASSERT_EQ(gnio_conn_resume_read(p.n.conn), GNIO_OK);
  exchange(p.n, *p.c);
  EXPECT_EQ(p.r.data.size(), 5000u);
  const std::string pha =
      "pha:" + std::to_string(static_cast<int>(GTLS_CLIENT_AUTH_AUTHENTICATED));
  auto at = [&](const std::string & e) {
    return std::find(p.r.events.begin(), p.r.events.end(), e) -
        p.r.events.begin();
  };
  EXPECT_LT(at(pha), at("data"));
}

// Just past what tls and the connection can hold between them (48 KiB of
// tls's 64 KiB, which takes a following record only while a record's worth
// of room is left, and the 16 KiB `hold_bytes`: about 64 KiB), the answer
// is not reached while the protocol stays paused, and is once it reads.
TEST(TlsPha, AnAnswerBehindMoreThanTheBuffersHoldWaitsForTheProtocol) {
  Pha p;
  ASSERT_EQ(gnio_conn_pause_read(p.n.conn), GNIO_OK);
  ASSERT_EQ(p.ask(), GTLS_OK);
  send_ahead(p, 70000, 'x');
  exchange(p.n, *p.c);
  EXPECT_TRUE(p.r.told.empty()) << "reached with the protocol paused";
  EXPECT_EQ(gnio_conn_held(p.n.conn), p.n.limits.hold_bytes);
  EXPECT_FALSE(p.r.ended);
  ASSERT_EQ(gnio_conn_resume_read(p.n.conn), GNIO_OK);
  exchange(p.n, *p.c);
  EXPECT_EQ(p.r.data.size(), 70000u);
  ASSERT_EQ(p.r.told.size(), 1u) << "the answer was lost behind the data";
  EXPECT_EQ(p.r.told[0], GTLS_CLIENT_AUTH_AUTHENTICATED);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
