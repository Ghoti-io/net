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

namespace {

const uint8_t * u8(const char * s) {
  return reinterpret_cast<const uint8_t *>(s);
}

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
  n.send("ignored");
  ASSERT_EQ(gnio_script_call(n.script, [](void * ctx) {
    *static_cast<bool *>(ctx) = true;
  }, &called), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(n.script, 10), GNIO_OK);
  n.run();
  EXPECT_TRUE(called);
  EXPECT_EQ(r.data, "");
  EXPECT_EQ(r.callbacks_after_end, 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
