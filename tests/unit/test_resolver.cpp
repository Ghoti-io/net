/**
 * @file
 *
 * What the dialer makes of a resolver's answers, one address family at a
 * time (RFC 8305, section 3).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "dial_fixture.h"

using dialfx::Outcome;
using dialfx::World;

TEST(Resolver, NotFoundForOneFamilyIsAnEmptyAnswer) {
  World w;
  w.answer(0, GCU_SOCKET_IPV6, {}, false, GNIO_RESOLVE_NOT_FOUND);
  w.v4(10, {"192.0.2.1"}, true);
  (void)w.plan("192.0.2.1", 5);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(1000);
  ASSERT_EQ(out->calls, 1);
  EXPECT_EQ(out->result, GNIO_OK);
  // IPv6 has answered, so the IPv4 addresses are not held back.
  EXPECT_EQ(w.attempts(), "192.0.2.1@10");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
