/**
 * @file
 *
 * The toy line protocol over a scripted peer: the connection's mechanisms
 * driven the way a protocol drives them.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "net_fixture.h"
#include "toy_line.h"

#include <string>

namespace {

struct Toy {
  ToyLine t; // outlives the connection, which tells it on_end
  Net n;
  explicit Toy(size_t window = GNIO_SCRIPT_UNLIMITED) : n(window) {}
  void open() {
    ASSERT_EQ(n.open(ToyLine::handler(), &t), GNIO_OK);
    t.conn = n.conn;
    ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  }
};

const std::string kSession = "EHLO client\r\nECHO hi there\r\nNOOP\r\n"
                             "STARTTLS\r\nFROB\r\nQUIT\r\n";
const std::string kReplies = "220 toy ready\r\n250 toy\r\n250 hi there\r\n"
                             "250 ok\r\n454 TLS not available\r\n"
                             "500 unknown command\r\n221 bye\r\n";

} // namespace

TEST(Toy, ASessionGetsItsRepliesAndEndsCleanly) {
  Toy x;
  x.open();
  x.n.send(kSession);
  ASSERT_EQ(gnio_script_fin(x.n.script), GNIO_OK);
  x.n.run();
  EXPECT_EQ(x.n.received(), kReplies);
  EXPECT_TRUE(gnio_script_peer_saw_fin(x.n.script));
  EXPECT_EQ(x.t.end_reason, GNIO_END_CLOSED);
  EXPECT_EQ(x.t.callbacks_after_end, 0u);
}

// The cut the peer chose must not change what the protocol does: every cut
// size, from one byte at a time to the whole session at once, gives the same
// replies.
TEST(Toy, EveryCutSizeGivesTheSameReplies) {
  for (size_t cut = 1; cut <= kSession.size(); cut++) {
    Toy x;
    x.open();
    ASSERT_EQ(gnio_script_send_cuts(x.n.script,
                  reinterpret_cast<const uint8_t *>(kSession.data()),
                  kSession.size(), cut), GNIO_OK);
    ASSERT_EQ(gnio_script_fin(x.n.script), GNIO_OK);
    x.n.run();
    EXPECT_EQ(x.n.received(), kReplies) << "cut " << cut;
    EXPECT_EQ(x.t.end_reason, GNIO_END_CLOSED) << "cut " << cut;
  }
}

TEST(Toy, EveryTwoWaySplitGivesTheSameReplies) {
  for (size_t at = 1; at < kSession.size(); at++) {
    Toy x;
    x.open();
    x.n.send(kSession.substr(0, at));
    x.n.send(kSession.substr(at));
    ASSERT_EQ(gnio_script_fin(x.n.script), GNIO_OK);
    x.n.run();
    EXPECT_EQ(x.n.received(), kReplies) << "split at " << at;
  }
}

// Backpressure both ways through a protocol: replies the output bound
// refuses make the protocol pause reading; when the peer reads, the replies
// go out in order and reading resumes.
TEST(Toy, ASlowReaderPausesTheProtocolAndEveryReplyStillArrivesInOrder) {
  Toy x(0);
  x.n.limits.max_output_bytes = 64;
  x.open();
  x.n.send("BIG 40\nBIG 40\nBIG 40\nECHO done\n");
  bool paused_seen = false;
  struct Probe {
    Toy * x;
    bool * seen;
  } probe{&x, &paused_seen};
  ASSERT_EQ(gnio_script_call(x.n.script, [](void * ctx) {
    auto * p = static_cast<Probe *>(ctx);
    *p->seen = gnio_conn_is_paused(p->x->n.conn);
    EXPECT_LE(gnio_conn_output_buffered(p->x->n.conn), 64u);
  }, &probe), GNIO_OK);
  for (int i = 0; i < 20; i++) {
    ASSERT_EQ(gnio_script_peer_read(x.n.script, 10), GNIO_OK);
  }
  x.n.run();
  EXPECT_TRUE(paused_seen);
  std::string big = "250 " + std::string(40, 'x') + "\r\n";
  EXPECT_EQ(x.n.received(),
      "220 toy ready\r\n" + big + big + big + "250 done\r\n");
  EXPECT_FALSE(gnio_conn_is_paused(x.n.conn));
}

TEST(Toy, AReplyLargerThanTheWholeOutputBoundEndsTheConnection) {
  Toy x;
  x.n.limits.max_output_bytes = 64;
  x.open();
  x.n.send("BIG 100\n");
  x.n.run();
  EXPECT_EQ(x.t.end_reason, GNIO_END_LIMIT);
}

TEST(Toy, ALineLongerThanTheLimitEndsTheConnectionUntruncated) {
  Toy x;
  x.t.max_line = 16;
  x.open();
  x.n.send("ECHO 0123456789abcdef\n");
  x.n.run();
  EXPECT_EQ(x.t.end_reason, GNIO_END_LIMIT);
  EXPECT_TRUE(x.t.commands.empty());
}

// After QUIT the protocol has closed its sending side, and still reads what
// the peer sends (and answers none of it) until the peer closes too.
TEST(Toy, QuitHalfClosesAndInputIsStillRead) {
  Toy x;
  x.open();
  x.n.send("QUIT\r\n");
  x.n.run();
  EXPECT_TRUE(gnio_script_peer_saw_fin(x.n.script));
  EXPECT_EQ(x.t.end_reason, GNIO_END_OPEN);
  x.n.send("ECHO late\r\n");
  x.n.run();
  ASSERT_EQ(x.t.commands.size(), 2u);
  EXPECT_EQ(x.t.commands[1], "ECHO late");
  EXPECT_EQ(x.n.received(), "220 toy ready\r\n221 bye\r\n");
  ASSERT_EQ(gnio_script_fin(x.n.script), GNIO_OK);
  x.n.run();
  EXPECT_EQ(x.t.end_reason, GNIO_END_CLOSED);
}

// The peer goes away while the protocol is stalled on output (and so has
// paused reading): it is told at once, through the holding read.
TEST(Toy, APeerThatHangsUpWhileTheProtocolIsStalledIsNoticed) {
  Toy x(0);
  x.n.limits.max_output_bytes = 32;
  x.open();
  x.n.send("BIG 20\nNOOP\n");
  x.n.run();
  ASSERT_TRUE(gnio_conn_is_paused(x.n.conn));
  ASSERT_EQ(gnio_script_fin(x.n.script), GNIO_OK);
  x.n.run();
  EXPECT_EQ(x.t.hangups, 1u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
