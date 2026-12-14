/**
 * @file
 *
 * What the dialer makes of a resolver's answers, one address family at a
 * time (RFC 8305, section 3), and the system resolver behind the interface.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "dial_fixture.h"
#include "loop_fixture.h"

#include <ghoti.io/cutil/resolver.h>

#include <mutex>
#include <vector>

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

TEST(Resolver, SystemStartsAaaaBeforeA) {
  if (!GCU_LOOP_SUPPORTED) {
    GTEST_SKIP() << "this build has no event loop";
  }
  // One query thread, so the queries run in the order they were started.
  struct Asked {
    std::mutex lock;
    std::vector<GCU_Socket_Family> families;
  } asked;
  GCU_Resolver_Config rc;
  gcu_resolver_config_default(&rc);
  rc.max_running = 1;
  rc.query_data = &asked;
  rc.query = [](void * data, const char *, GCU_Socket_Family family,
                 GCU_Socket_Type, GCU_Socket_Address *, size_t, size_t * n,
                 int *, int *) {
    Asked * a = static_cast<Asked *>(data);
    std::lock_guard<std::mutex> hold(a->lock);
    a->families.push_back(family);
    *n = 0;
    return GCU_RESOLVER_NOT_FOUND;
  };
  GNIO_Resolver resolver;
  ASSERT_EQ(gnio_resolver_system(nullptr, &rc, &resolver), GNIO_OK);
  loopfx::Loop loop;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.resolver = &resolver;
  config.own_resolver = true;
  loopfx::Dialer dialer(loop, &config);
  loopfx::Client c;
  ASSERT_EQ(dialer.dial(c, "host.example", 80), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  EXPECT_EQ(c.report.failure, GNIO_DIAL_NOT_FOUND);
  std::lock_guard<std::mutex> hold(asked.lock);
  EXPECT_EQ(asked.families,
      (std::vector<GCU_Socket_Family>{GCU_SOCKET_IPV6, GCU_SOCKET_IPV4}));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
