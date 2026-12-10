/**
 * @file
 *
 * The scripted transport itself: what each action does, and what the peer
 * records.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "net_fixture.h"

#include <string>
#include <vector>

namespace {

const uint8_t * u8(const char * s) {
  return reinterpret_cast<const uint8_t *>(s);
}

// A protocol that records when its data and its timeouts came.
struct Timed : Recorder {
  std::vector<std::pair<GNIO_Timeout, uint64_t>> fired;
  std::vector<uint64_t> at; // the time of each on_data

  GNIO_ConnHandler handler() {
    GNIO_ConnHandler h = Recorder::handler();
    h.on_data = [](GNIO_Conn * conn, void * ctx, const uint8_t * d,
                    size_t n) {
      Timed * t = static_cast<Timed *>(static_cast<Recorder *>(ctx));
      t->note("data");
      t->data.append(reinterpret_cast<const char *>(d), n);
      t->deliveries.push_back(n);
      t->at.push_back(gnio_conn_now_ms(conn));
    };
    h.on_timeout = [](GNIO_Conn * conn, void * ctx, GNIO_Timeout which) {
      Timed * t = static_cast<Timed *>(static_cast<Recorder *>(ctx));
      t->fired.emplace_back(which, gnio_conn_now_ms(conn));
    };
    return h;
  }
};

} // namespace

TEST(Script, CreateRefusesAMissingClockOrOutput) {
  GNIO_Script * s = nullptr;
  EXPECT_EQ(gnio_script_create(nullptr, nullptr, 0, &s), GNIO_ERR_INVALID);
  GNIO_VirtualClock * vc = nullptr;
  ASSERT_EQ(gnio_virtual_clock_create(nullptr, 0, 0, &vc), GNIO_OK);
  EXPECT_EQ(gnio_script_create(nullptr, vc, 0, nullptr), GNIO_ERR_INVALID);
  gnio_virtual_clock_destroy(vc);
  gnio_script_destroy(nullptr);
  EXPECT_EQ(gnio_script_transport(nullptr), nullptr);
}

TEST(Script, ActionArgumentsAreChecked) {
  Net n;
  EXPECT_EQ(gnio_script_send(n.script, nullptr, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_send(n.script, nullptr, 0), GNIO_OK);
  EXPECT_EQ(gnio_script_send_cuts(n.script, u8("ab"), 2, 0), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_call(n.script, nullptr, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_send(nullptr, u8("a"), 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_advance(nullptr, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_peer_read(nullptr, 1), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_fin(nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_reset(nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_run(nullptr, nullptr), GNIO_ERR_INVALID);
}

TEST(Script, ActionsRunInOrderAndLaterOnesOnTheNextRun) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  std::string order;
  n.send("a");
  ASSERT_EQ(gnio_script_call(n.script, [](void * ctx) {
    *static_cast<std::string *>(ctx) += "call;";
  }, &order), GNIO_OK);
  n.send("b");
  n.run();
  EXPECT_EQ(r.data, "ab");
  EXPECT_EQ(order, "call;");
  n.send("c");
  n.run();
  EXPECT_EQ(r.data, "abc");
  EXPECT_EQ(order, "call;");
}

TEST(Script, AdvanceMovesTheVirtualClock) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  uint64_t before = n.now();
  ASSERT_EQ(gnio_script_advance(n.script, 2500), GNIO_OK);
  n.run();
  EXPECT_EQ(n.now(), before + 2500);
}

TEST(Script, TheWindowOpensOnlyAsThePeerReads) {
  Recorder r; // outlives the connection
  Net n(2);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("abcdef"), 6), GNIO_OK);
  EXPECT_EQ(n.received(), "ab");
  ASSERT_EQ(gnio_script_peer_read(n.script, 3), GNIO_OK);
  n.run();
  EXPECT_EQ(n.received(), "abcde");
}

TEST(Script, AResetFailsTheConnectionsWritesToo) {
  Recorder r; // outlives the connection
  Net n(0);
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_write(n.conn, u8("abc"), 3), GNIO_OK);
  ASSERT_EQ(gnio_conn_pause_read(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_reset(n.script), GNIO_OK);
  ASSERT_EQ(gnio_script_peer_read(n.script, 10), GNIO_OK);
  n.run();
  EXPECT_EQ(r.end_reason, GNIO_END_RESET);
  EXPECT_EQ(n.received(), "");
}

TEST(Script, ActionsAfterTheEndStillRunButTellTheConnectionNothing) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  ASSERT_EQ(gnio_script_reset(n.script), GNIO_OK);
  bool called = false;
  ASSERT_EQ(gnio_script_peer_read(n.script, 10), GNIO_OK);
  ASSERT_EQ(gnio_script_call(n.script, [](void * ctx) {
    *static_cast<bool *>(ctx) = true;
  }, &called), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 10), GNIO_OK);
  n.run();
  EXPECT_TRUE(called);
  EXPECT_EQ(r.data, "");
  EXPECT_EQ(r.callbacks_after_end, 0u);
}

TEST(Script, NothingFollowsTheEndOfThePeersStream) {
  GNIO_VirtualClock * vc = nullptr;
  ASSERT_EQ(gnio_virtual_clock_create(nullptr, 0, 0, &vc), GNIO_OK);
  for (int end = 0; end < 3; end++) {
    GNIO_Script * s = nullptr;
    ASSERT_EQ(gnio_script_create(nullptr, vc, 0, &s), GNIO_OK);
    ASSERT_EQ(gnio_script_send(s, u8("ok"), 2), GNIO_OK);
    GNIO_Result r = end == 0 ? gnio_script_fin(s)
        : end == 1 ? gnio_script_reset(s) : gnio_script_read_error(s);
    ASSERT_EQ(r, GNIO_OK);
    EXPECT_EQ(gnio_script_send(s, u8("late"), 4), GNIO_ERR_INVALID) << end;
    EXPECT_EQ(gnio_script_send_cuts(s, u8("late"), 4, 1), GNIO_ERR_INVALID)
        << end;
    EXPECT_EQ(gnio_script_fin(s), GNIO_ERR_INVALID) << end;
    EXPECT_EQ(gnio_script_read_error(s), GNIO_ERR_INVALID) << end;
    // A reset may follow a fin or a read error (a peer that aborts after
    // closing), but not another reset; then the write side has nothing left.
    EXPECT_EQ(gnio_script_reset(s), end == 1 ? GNIO_ERR_INVALID : GNIO_OK);
    EXPECT_EQ(gnio_script_write_error(s), GNIO_ERR_INVALID) << end;
    // Time, the peer's reading and the test's own calls still may.
    EXPECT_EQ(gnio_script_advance(s, 5), GNIO_OK);
    EXPECT_EQ(gnio_script_peer_read(s, 5), GNIO_OK);
    gnio_script_destroy(s);
  }
  gnio_virtual_clock_destroy(vc);
}

TEST(Script, EachCutIsReadAlone) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  n.send("ab");
  n.send("c");
  n.send("def");
  n.run();
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(r.data, "abcdef");
  EXPECT_EQ(r.deliveries, (std::vector<size_t>{2, 1, 3}));
}

TEST(Script, AResetLosesTheBytesNotYetRead) {
  Recorder r; // outlives the connection
  Net n;
  ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
  n.send("lost");
  ASSERT_EQ(gnio_script_reset(n.script), GNIO_OK);
  n.run();
  ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  EXPECT_EQ(r.data, "");
  EXPECT_EQ(r.end_reason, GNIO_END_RESET);
  EXPECT_TRUE(gnio_script_closed_abortively(n.script));
}

// Two connections on one clock: each one's timers fire at their own times,
// interleaved with the other's actions, and neither waits for the other's
// script to finish.
TEST(Script, SeveralConnectionsShareOneClock) {
  Timed a, b;
  Net na;
  GNIO_Script * sb = nullptr;
  ASSERT_EQ(gnio_script_create(nullptr, na.vc, GNIO_SCRIPT_UNLIMITED, &sb),
      GNIO_OK);
  GNIO_Conn * cb = nullptr;
  GNIO_ConnHandler hb = b.handler();
  ASSERT_EQ(na.open(a.handler(), static_cast<Recorder *>(&a)), GNIO_OK);
  ASSERT_EQ(gnio_conn_create(gnio_budget_allocator(na.budget), &na.limits,
                gnio_script_transport(sb), gnio_virtual_clock_clock(na.vc),
                &hb, static_cast<Recorder *>(&b), &cb), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(na.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_start(cb), GNIO_OK);
  uint64_t t0 = na.now();
  ASSERT_EQ(gnio_conn_set_deadline(na.conn, t0 + 3000), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(cb, t0 + 1500), GNIO_OK);

  na.send("a0");
  ASSERT_EQ(gnio_script_advance(na.script, 2000), GNIO_OK);
  na.send("a2");
  ASSERT_EQ(gnio_script_advance(na.script, 5000), GNIO_OK);

  ASSERT_EQ(gnio_script_advance(sb, 1000), GNIO_OK);
  ASSERT_EQ(gnio_script_send(sb, u8("b1"), 2), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(sb, 4000), GNIO_OK);
  ASSERT_EQ(gnio_script_send(sb, u8("b5"), 2), GNIO_OK);

  GNIO_ScriptConn set[] = {{na.script, na.conn}, {sb, cb}};
  ASSERT_EQ(gnio_script_run_many(set, 2), GNIO_OK);
  EXPECT_EQ(na.now(), t0 + 7000);
  ASSERT_EQ(a.fired.size(), 1u);
  EXPECT_EQ(a.fired[0].second, t0 + 3000);
  ASSERT_EQ(b.fired.size(), 1u);
  EXPECT_EQ(b.fired[0].second, t0 + 1500);
  EXPECT_EQ(a.data, "a0a2");
  EXPECT_EQ(b.data, "b1b5");
  EXPECT_EQ(a.at, (std::vector<uint64_t>{t0, t0 + 2000}));
  EXPECT_EQ(b.at, (std::vector<uint64_t>{t0 + 1000, t0 + 5000}));

  GNIO_ScriptConn twice[] = {{na.script, na.conn}, {na.script, cb}};
  EXPECT_EQ(gnio_script_run_many(twice, 2), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_script_run_many(set, 0), GNIO_ERR_INVALID);
  gnio_conn_destroy(cb);
  gnio_script_destroy(sb);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
