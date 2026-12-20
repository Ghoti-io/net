/**
 * @file
 *
 * TLS early data through a connection: it reaches the protocol ahead of
 * everything else, through `on_early_data` or, without that member, through
 * `on_data` after `on_open`; a pause holds it; a connection that ends takes it
 * along; and it is counted once.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "tls_fixture.h"

#include <algorithm>
#include <cstring>

using namespace tlsfx;

namespace {

constexpr uint32_t kAllowance = 16384;

int accept_all(void *, const GTLS_EarlyOffer *) {
  return 1;
}

void offer_early(GTLS_ContextConfig * cfg) {
  cfg->max_early_data = kAllowance;
}

// A protocol that also takes early data: each piece is in `early` and in
// `data`'s order by its place in `events`.
struct EarlyRec : Recorder {
  std::string early;
  std::vector<size_t> pieces;
  std::vector<GNIO_Result> writes; // what a write answered inside each piece
  void (*on_early_hook)(EarlyRec *) = nullptr;
  static GNIO_ConnHandler handler(bool member) {
    GNIO_ConnHandler h = Recorder::handler();
    if (member) {
      h.on_early_data = [](GNIO_Conn * c, void * ctx, const uint8_t * d,
                            size_t n) {
        EarlyRec * r = static_cast<EarlyRec *>(self(ctx));
        r->note("early");
        r->early.append(reinterpret_cast<const char *>(d), n);
        r->pieces.push_back(n);
        r->writes.push_back(gnio_conn_write(c, u8("x"), 0));
        if (r->on_early_hook) {
          r->on_early_hook(r);
        }
      };
    }
    return h;
  }
  size_t count(const std::string & what) const {
    return static_cast<size_t>(
        std::count(events.begin(), events.end(), what));
  }
  size_t first(const std::string & what) const {
    return static_cast<size_t>(
        std::find(events.begin(), events.end(), what) - events.begin());
  }
};

std::string bytes_of(size_t n, unsigned seed) {
  std::string s(n, '\0');
  for (size_t i = 0; i < n; i++) {
    s[i] = static_cast<char>('a' + (seed + i * 7) % 26);
  }
  return s;
}

// A server that accepts early data, and a session from a first connection to
// it.
struct Server {
  Endpoint e{true, 0, false};
  GTLS_Session * session = nullptr;
  Server() {
    e.sc->cfg.max_early_data = kAllowance;
    e.sc->cfg.anti_replay = accept_all;
    EXPECT_EQ(e.make(), GNIO_OK);
    GTLS_TicketKey key;
    std::memset(&key, 0, sizeof key);
    std::memset(key.name, 0x31, sizeof key.name);
    std::memset(key.key, 0x42, sizeof key.key);
    key.not_before = 1700000000 - 10;
    key.not_after = 1700000000 + 3600;
    EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &key, 1700000000),
        GNIO_OK);
    Net n;
    Recorder r;
    Client c("toy.test", {}, offer_early);
    EXPECT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    c.step(n);
    EXPECT_EQ(start_tls(n, e), GNIO_OK);
    exchange(n, c);
    EXPECT_GT(gtls_conn_session_count(c.conn), 0u);
    EXPECT_EQ(gtls_conn_session(c.conn, 0, &session), GTLS_OK);
    EXPECT_EQ(gnio_conn_close(n.conn, GNIO_END_LOCAL), GNIO_OK);
  }
  ~Server() {
    gtls_session_free(session);
  }
};

// A resumed connection whose ClientHello and early data are queued and not
// yet run.
struct Resumed {
  EarlyRec r;
  Net n;
  Client c;
  Resumed(Server & s, const std::string & early, bool member = true,
      size_t cut = 0, size_t hold = 0)
      : c("toy.test", {}, offer_early, false, s.session) {
    if (hold) {
      n.limits.hold_bytes = hold;
    }
    EXPECT_EQ(c.session_result, GTLS_OK);
    size_t w = 0;
    EXPECT_EQ(gtls_conn_write_early(c.conn, early.data(), early.size(), &w),
        GTLS_OK);
    EXPECT_EQ(w, early.size());
    EXPECT_EQ(n.open(EarlyRec::handler(member), &r), GNIO_OK);
    c.step(n, cut);
    EXPECT_EQ(start_tls(n, s.e), GNIO_OK);
  }
  // Write after the handshake, and run until nothing moves.
  void later(const std::string & s) {
    c.write(s);
    exchange(n, c);
  }
};

} // namespace

TEST(TlsEarly, TheMemberTakesThemBeforeOnOpenAndOrdinaryBytesFollow) {
  Server s;
  const std::string early = bytes_of(200, 1);
  for (size_t cut : {size_t{1}, size_t{7}, size_t{0}}) {
    for (size_t hold : {size_t{0}, size_t{64}}) {
      SCOPED_TRACE(std::to_string(cut) + " " + std::to_string(hold));
      Resumed t(s, early, true, cut, hold);
      exchange(t.n, t.c, cut);
      ASSERT_TRUE(t.c.connected());
      EXPECT_EQ(t.r.early, early) << "[check: early-member]";
      EXPECT_LT(t.r.first("early"), t.r.first("open"));
      EXPECT_EQ(t.r.first("open") + 1, t.r.events.size())
          << "[check: early-before-open] every piece came in the handshake";
      EXPECT_TRUE(t.r.data.empty()) << "[check: early-not-ordinary]";
      for (size_t piece : t.r.pieces) {
        EXPECT_LE(piece, hold ? hold : early.size());
      }
      // Writes are refused until the handshake completes.
      for (GNIO_Result w : t.r.writes) {
        EXPECT_EQ(w, GNIO_ERR_REFUSED);
      }
      GTLS_EarlyStatus st = GTLS_EARLY_NONE;
      EXPECT_EQ(gnio_conn_tls_early_status(t.n.conn, &st), GTLS_OK);
      EXPECT_EQ(st, GTLS_EARLY_ACCEPTED);
      t.later("and later");
      EXPECT_EQ(t.r.data, "and later");
      EXPECT_EQ(t.r.early, early);
    }
  }
}

TEST(TlsEarly, WithoutTheMemberTheyComeThroughOnDataAfterOnOpen) {
  Server s;
  const std::string early = bytes_of(200, 2);
  for (size_t cut : {size_t{1}, size_t{7}, size_t{0}}) {
    SCOPED_TRACE(cut);
    Resumed t(s, early, false, cut, 64);
    exchange(t.n, t.c, cut);
    ASSERT_TRUE(t.c.connected());
    t.later("and later");
    EXPECT_EQ(t.r.first("open"), 0u) << "[check: early-default-after-open]";
    EXPECT_EQ(t.r.data, early + "and later");
    EXPECT_TRUE(t.r.early.empty());
  }
}

TEST(TlsEarly, APauseHoldsThemAndTheyComeFirstWhenReadingResumes) {
  Server s;
  const std::string early = bytes_of(40, 3);
  for (bool member : {true, false}) {
    // A hold smaller than the early data: it takes several pieces.
    for (size_t hold : {size_t{16}, size_t{0}}) {
      SCOPED_TRACE(std::to_string(member) + " " + std::to_string(hold));
      Resumed t(s, early, member, 0, hold);
      ASSERT_EQ(gnio_conn_pause_read(t.n.conn), GNIO_OK);
      exchange(t.n, t.c);
      ASSERT_TRUE(t.c.connected());
      t.later("late");
      EXPECT_EQ(t.r.events, std::vector<std::string>{"open"});
      EXPECT_EQ(gnio_conn_held(t.n.conn), early.size())
          << "[check: early-held]";
      ASSERT_EQ(gnio_conn_resume_read(t.n.conn), GNIO_OK);
      exchange(t.n, t.c);
      if (member) {
        EXPECT_EQ(t.r.early, early);
        EXPECT_EQ(t.r.data, "late") << "[check: early-resume-order]";
        EXPECT_EQ(t.r.first("data"), 1 + t.r.pieces.size())
            << "[check: early-before-ordinary]";
      } else {
        EXPECT_EQ(t.r.data, early + "late")
            << "[check: early-before-ordinary]";
      }
      EXPECT_EQ(gnio_conn_held(t.n.conn), 0u);
    }
  }
}

TEST(TlsEarly, APauseFromInsideTheCallStopsTheNextPiece) {
  Server s;
  const std::string early = bytes_of(40, 4);
  Resumed t(s, early, true, 0, 16);
  t.r.conn = t.n.conn;
  t.r.on_early_hook = [](EarlyRec * r) {
    if (r->pieces.size() == 1) {
      EXPECT_EQ(gnio_conn_pause_read(r->conn), GNIO_OK);
    }
  };
  exchange(t.n, t.c);
  EXPECT_EQ(t.r.pieces, std::vector<size_t>{16});
  EXPECT_EQ(gnio_conn_held(t.n.conn), early.size() - 16);
  ASSERT_EQ(gnio_conn_resume_read(t.n.conn), GNIO_OK);
  exchange(t.n, t.c);
  EXPECT_EQ(t.r.early, early);
}

TEST(TlsEarly, AConnectionClosedInsideTheCallGetsNoFurtherOne) {
  Server s;
  const std::string early = bytes_of(40, 5);
  Resumed t(s, early, true, 0, 16);
  t.r.conn = t.n.conn;
  t.r.on_early_hook = [](EarlyRec * r) {
    EXPECT_EQ(gnio_conn_close(r->conn, GNIO_END_LOCAL), GNIO_OK);
  };
  exchange(t.n, t.c);
  EXPECT_EQ(t.r.pieces.size(), 1u) << "[check: early-after-end]";
  EXPECT_TRUE(t.r.ended);
  EXPECT_EQ(t.r.callbacks_after_end, 0u);
  EXPECT_EQ(t.r.count("open"), 0u);
  EXPECT_EQ(gnio_conn_held(t.n.conn), 0u);
}

TEST(TlsEarly, AConnectionThatFailsInTheWindowEndsWithNoFurtherCall) {
  Server s;
  const std::string early = bytes_of(40, 6);
  Resumed t(s, early, true, 0, 16);
  t.r.conn = t.n.conn;
  t.r.on_early_hook = [](EarlyRec * r) {
    EXPECT_EQ(gnio_conn_pause_read(r->conn), GNIO_OK);
  };
  // The server has the first flight and nothing of the client's second.
  t.n.run();
  ASSERT_EQ(t.r.pieces.size(), 1u);
  const uint8_t junk[] = {23, 3, 3, 0, 32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
      11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
      29, 30, 31, 32};
  ASSERT_EQ(gnio_script_send(t.n.script, junk, sizeof junk), GNIO_OK);
  t.n.run();
  ASSERT_TRUE(t.r.ended);
  EXPECT_EQ(t.r.end_reason, GNIO_END_TLS_FAILED);
  EXPECT_EQ(t.r.pieces.size(), 1u);
  EXPECT_EQ(t.r.count("open"), 0u);
  EXPECT_EQ(t.r.callbacks_after_end, 0u);
}

TEST(TlsEarly, AClosedConnectionWithEarlyBytesUnreadIsNotOrderly) {
  Server s;
  for (bool unread : {true, false}) {
    SCOPED_TRACE(unread);
    Resumed t(s, bytes_of(40, 7));
    if (unread) {
      ASSERT_EQ(gnio_conn_pause_read(t.n.conn), GNIO_OK);
    }
    exchange(t.n, t.c);
    ASSERT_EQ(gnio_conn_shutdown_write(t.n.conn), GNIO_OK);
    exchange(t.n, t.c);
    ASSERT_TRUE(gnio_script_peer_saw_fin(t.n.script));
    ASSERT_EQ(gnio_conn_close(t.n.conn, GNIO_END_LOCAL), GNIO_OK);
    EXPECT_EQ(gnio_script_closed_abortively(t.n.script), unread)
        << "[check: early-unread-abortive]";
  }
}

TEST(TlsEarly, APeerThatGoesWhilePausedIsReportedWithThemHeld) {
  Server s;
  const std::string early = bytes_of(40, 8);
  Resumed t(s, early);
  ASSERT_EQ(gnio_conn_pause_read(t.n.conn), GNIO_OK);
  exchange(t.n, t.c);
  // A FIN and no close_notify: a truncated stream.
  ASSERT_EQ(gnio_script_fin(t.n.script), GNIO_OK);
  t.n.run();
  EXPECT_EQ(t.r.count("hangup:40"), 1u) << "[check: early-hangup-held]";
  EXPECT_FALSE(t.r.ended) << "[check: early-truncated-waits]";
  ASSERT_EQ(gnio_conn_resume_read(t.n.conn), GNIO_OK);
  t.n.run();
  EXPECT_EQ(t.r.early, early) << "[check: early-truncated-waits]";
  ASSERT_TRUE(t.r.ended);
  EXPECT_EQ(t.r.end_reason, GNIO_END_TLS_TRUNCATED);
}

TEST(TlsEarly, AStagedCloseDiscardsThemAgainstItsBound) {
  Server s;
  const std::string early = bytes_of(40, 9);
  for (uint64_t bound : {uint64_t{39}, uint64_t{100000}}) {
    SCOPED_TRACE(bound);
    Resumed t(s, early);
    ASSERT_EQ(gnio_conn_pause_read(t.n.conn), GNIO_OK);
    exchange(t.n, t.c);
    ASSERT_EQ(gnio_conn_close_staged(t.n.conn, 1000, bound), GNIO_OK);
    if (bound < early.size()) {
      ASSERT_TRUE(t.r.ended) << "[check: early-linger-counted]";
      EXPECT_EQ(t.r.end_reason, GNIO_END_LINGER_LIMIT);
      continue;
    }
    EXPECT_EQ(gnio_conn_held(t.n.conn), 0u);
    ASSERT_EQ(gnio_conn_resume_read(t.n.conn), GNIO_OK);
    exchange(t.n, t.c);
    EXPECT_TRUE(t.r.early.empty()) << "[check: early-linger-discards]";
    ASSERT_EQ(gnio_script_fin(t.n.script), GNIO_OK);
    t.n.run();
    ASSERT_TRUE(t.r.ended);
    EXPECT_FALSE(gnio_script_closed_abortively(t.n.script));
  }
}

// The read rate counts the plaintext the protocol is given, early bytes
// included and once: a window asking for all 40 of them is met, and one
// asking for a byte more is not.
TEST(TlsEarly, TheReadRateCountsThemOnce) {
  Server s;
  const std::string early = bytes_of(40, 10);
  for (bool member : {true, false}) {
    for (uint64_t asked : {uint64_t{40}, uint64_t{41}}) {
      SCOPED_TRACE(std::to_string(member) + " " + std::to_string(asked));
      Resumed t(s, early, member);
      const GNIO_Progress rule = {0, 1000, asked, 0};
      ASSERT_EQ(gnio_conn_set_read_progress(t.n.conn, &rule), GNIO_OK);
      exchange(t.n, t.c);
      ASSERT_EQ(member ? t.r.early : t.r.data, early);
      ASSERT_FALSE(t.r.ended);
      ASSERT_EQ(gnio_script_advance(t.n.script, 1000), GNIO_OK);
      t.n.run();
      if (asked == early.size()) {
        EXPECT_FALSE(t.r.ended) << "[check: early-counted]";
      } else {
        EXPECT_TRUE(t.r.ended) << "[check: early-counted-once]";
        EXPECT_EQ(t.r.end_reason, GNIO_END_READ_RATE);
      }
    }
  }
}

TEST(TlsEarly, TheStatusNeedsTls) {
  GTLS_EarlyStatus st = GTLS_EARLY_NONE;
  EXPECT_EQ(gnio_conn_tls_early_status(nullptr, &st), GTLS_ERR_INVALID);
  Net n;
  Recorder r;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  EXPECT_EQ(gnio_conn_tls_early_status(n.conn, &st), GTLS_ERR_INVALID);
  ASSERT_EQ(gnio_conn_close(n.conn, GNIO_END_LOCAL), GNIO_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
