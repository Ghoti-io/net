/**
 * @file
 *
 * The resolver that judges: a name with an address the rule refuses fails
 * whole, and nothing is connected to.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "dial_fixture.h"
#include "loop_fixture.h"
#include "tls_fixture.h"

#include <ghoti.io/cutil/resolver.h>

#include <atomic>
#include <string>

using dialfx::Outcome;
using dialfx::World;

namespace {

// A dialer whose scripted answers are judged by a rule. What it connects to is
// in attempts(), and every address there completes at once.
struct Judged : World {
  GNIO_Resolver judged{};
  const GNIO_Allocator * memory = nullptr;

  GNIO_Result make(unsigned allow) {
    const GNIO_AddressRule rule = {allow};
    EXPECT_EQ(gnio_resolver_judged(memory, gnio_script_resolver_resolver(sr),
                  true, &rule, &judged),
        GNIO_OK);
    config.resolver = &judged;
    config.own_resolver = true;
    return create();
  }

  // Dial a name and run it to its end.
  Outcome * resolve() {
    Outcome * out = dial("host.example");
    run(60000);
    EXPECT_EQ(out->calls, 1);
    return out;
  }
};

const char * const LOOPBACK = "127.0.0.1";
const char * const PRIVATE = "10.0.0.1";
const char * const METADATA = "169.254.169.254";

} // namespace

TEST(ResolverJudged, AnAddressTheRuleAllowsIsConnectedTo) {
  Judged w;
  w.v6(0, {});
  w.v4(5, {LOOPBACK}, true);
  (void)w.plan(LOOPBACK, 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  Outcome * out = w.resolve();
  EXPECT_EQ(out->result, GNIO_OK);
  EXPECT_EQ(w.attempts(), "127.0.0.1@5");
  EXPECT_STREQ(w.resolver().last_name, "host.example");
  EXPECT_EQ(w.resolver().last_port, 80);
}

TEST(ResolverJudged, AZeroRuleRefusesLoopback) {
  Judged w;
  w.v6(0, {});
  w.v4(5, {LOOPBACK}, true);
  (void)w.plan(LOOPBACK, 1);
  ASSERT_EQ(w.make(0), GNIO_OK);
  Outcome * out = w.resolve();
  EXPECT_EQ(out->result, GNIO_ERR_IO);
  EXPECT_EQ(out->report.failure, GNIO_DIAL_NOT_ALLOWED);
  EXPECT_STREQ(gnio_dial_failure_string(out->report.failure), "not allowed");
  EXPECT_EQ(w.attempts(), "");
}

TEST(ResolverJudged, NoRuleIsAZeroRule) {
  Judged w;
  w.v4(5, {"192.0.2.1"}, true);
  (void)w.plan("192.0.2.1", 1);
  ASSERT_EQ(gnio_resolver_judged(nullptr, gnio_script_resolver_resolver(w.sr),
                true, nullptr, &w.judged),
      GNIO_OK);
  w.config.resolver = &w.judged;
  w.config.own_resolver = true;
  ASSERT_EQ(w.create(), GNIO_OK);
  EXPECT_NE(w.resolve()->result, GNIO_OK);
  EXPECT_EQ(w.attempts(), "");
}

// One address the rule allows and one it refuses, in either order: neither is
// connected to, whichever the attempts would have reached first.
TEST(ResolverJudged, AMixedNameIsRefusedWhole) {
  for (const auto & list : {std::vector<std::string>{LOOPBACK, PRIVATE},
           std::vector<std::string>{PRIVATE, LOOPBACK}}) {
    Judged w;
    w.v6(0, {});
    w.v4(5, list, true);
    (void)w.plan(LOOPBACK, 1);
    (void)w.plan(PRIVATE, 1);
    ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
    EXPECT_NE(w.resolve()->result, GNIO_OK) << list[0];
    EXPECT_EQ(w.attempts(), "") << "with " << list[0] << " first";
  }
}

// The other family's answer refuses the name too, whichever comes first.
TEST(ResolverJudged, AnAddressInTheOtherFamilyRefusesTheNameToo) {
  for (const bool v6_first : {true, false}) {
    Judged w;
    w.v6(v6_first ? 0 : 9, {"::ffff:10.0.0.1"}, !v6_first);
    w.v4(5, {LOOPBACK}, v6_first);
    (void)w.plan(LOOPBACK, 1);
    ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
    EXPECT_NE(w.resolve()->result, GNIO_OK) << v6_first;
    EXPECT_EQ(w.attempts(), "") << "IPv6 first: " << v6_first;
  }
}

TEST(ResolverJudged, AnAnswerInPartsIsJudgedWhole) {
  Judged w;
  w.v4(5, {LOOPBACK});
  w.v4(9, {PRIVATE}, true);
  (void)w.plan(LOOPBACK, 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  EXPECT_NE(w.resolve()->result, GNIO_OK);
  EXPECT_EQ(w.attempts(), "");
}

TEST(ResolverJudged, EveryPartOfAnAllowedAnswerIsPassedOn) {
  Judged w;
  w.v4(5, {"127.0.0.1"});
  w.v4(9, {"127.0.0.2"});
  // Then the rest of the family fails: what came before it still counts.
  w.answer(10, GCU_SOCKET_IPV4, {}, true, GNIO_RESOLVE_TRY_AGAIN);
  (void)w.plan("127.0.0.1", 1, 111);
  (void)w.plan("127.0.0.2", 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  Outcome * out = w.resolve();
  EXPECT_EQ(out->result, GNIO_OK);
  EXPECT_EQ(out->peer, "127.0.0.2");
}

// The refusal needs a control, or it would hold for a name nothing answers: a
// name with a loopback address beside the metadata one is refused until, and
// only until, the metadata class is allowed.
TEST(ResolverJudged, TheMetadataClassAloneKeepsANameOut) {
  const unsigned lenient = GNIO_ADDRESS_LINK_LOCAL | GNIO_ADDRESS_PRIVATE
      | GNIO_ADDRESS_LOOPBACK;
  for (const unsigned allow : {lenient, lenient | GNIO_ADDRESS_METADATA}) {
    Judged w;
    w.v4(0, {LOOPBACK, METADATA}, true);
    (void)w.plan(LOOPBACK, 1);
    (void)w.plan(METADATA, 1);
    ASSERT_EQ(w.make(allow), GNIO_OK);
    const bool connected = w.resolve()->result == GNIO_OK;
    EXPECT_EQ(connected, allow != lenient) << allow;
    EXPECT_EQ(w.attempts().empty(), allow == lenient) << allow;
  }
}

// The name is asked for once: a second answer could be another one.
TEST(ResolverJudged, ANameIsLookedUpOnceAndALiteralNever) {
  Judged w;
  w.v4(0, {LOOPBACK}, true);
  (void)w.plan(LOOPBACK, 1);
  (void)w.plan(LOOPBACK, 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  EXPECT_EQ(w.resolve()->result, GNIO_OK);
  EXPECT_EQ(w.resolver().starts, 1u);
  Outcome * literal = w.dial(LOOPBACK);
  w.run(120000);
  EXPECT_EQ(literal->result, GNIO_OK);
  EXPECT_EQ(w.resolver().starts, 1u);
}

// The inner resolver's own failures are told as they were, not as a refusal.
TEST(ResolverJudged, AFailureIsPassedOnAsItWas) {
  Judged w;
  w.answer(0, GCU_SOCKET_IPV6, {}, false, GNIO_RESOLVE_NOT_FOUND);
  w.answer(3, GCU_SOCKET_IPV4, {}, true, GNIO_RESOLVE_NOT_FOUND);
  ASSERT_EQ(w.make(0), GNIO_OK);
  EXPECT_EQ(w.resolve()->report.failure, GNIO_DIAL_NOT_FOUND);
}

namespace {

// Dials with a rule of their own, over a resolver that judges nothing.
struct Ruled : World {
  GNIO_AddressRule own{};
  Ruled() { rule = &own; }

  Outcome * finish(Outcome * out) {
    own.allow = GNIO_ADDRESS_ALL; // it was copied
    run(now() + 60000);
    own.allow = 0;
    EXPECT_EQ(out->calls, 1);
    return out;
  }
};

} // namespace

TEST(DialRule, ANameWithOneAddressItRefusesIsRefusedWhole) {
  for (const bool v6_first : {true, false}) {
    Ruled w;
    w.v6(v6_first ? 0 : 9, {"2606:4700::1111"}, !v6_first);
    w.v4(5, {PRIVATE}, v6_first);
    (void)w.plan("2606:4700::1111", 1);
    ASSERT_EQ(w.create(), GNIO_OK);
    Outcome * out = w.finish(w.dial("host.example"));
    EXPECT_EQ(out->result, GNIO_ERR_IO);
    EXPECT_EQ(out->report.failure, GNIO_DIAL_NOT_ALLOWED);
    EXPECT_EQ(w.attempts(), "") << "IPv6 first: " << v6_first;
  }
}

TEST(DialRule, WhatItAllowsIsConnectedToAndWithoutOneNothingIsJudged) {
  for (const bool ruled : {true, false}) {
    Ruled w;
    w.v4(5, {PRIVATE}, true);
    (void)w.plan(PRIVATE, 1);
    ASSERT_EQ(w.create(), GNIO_OK);
    w.own.allow = GNIO_ADDRESS_PRIVATE;
    if (!ruled) {
      w.rule = nullptr;
    }
    EXPECT_EQ(w.finish(w.dial("host.example"))->result, GNIO_OK) << ruled;
    EXPECT_EQ(w.attempts(), "10.0.0.1@5") << ruled;
  }
}

TEST(DialRule, AnAddressThatIsNotLookedUpIsJudgedToo) {
  Ruled w;
  for (int i = 0; i < 3; i++) {
    (void)w.plan(LOOPBACK, 1);
  }
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * literal = w.finish(w.dial(LOOPBACK));
  EXPECT_EQ(literal->result, GNIO_ERR_IO);
  EXPECT_EQ(literal->report.failure, GNIO_DIAL_NOT_ALLOWED);
  // A public one in front changes nothing.
  Outcome * listed =
      w.finish(w.dial_addresses({"192.31.196.1", LOOPBACK}));
  EXPECT_EQ(listed->report.failure, GNIO_DIAL_NOT_ALLOWED);
  EXPECT_EQ(w.attempts(), "");
  w.own.allow = GNIO_ADDRESS_LOOPBACK;
  EXPECT_EQ(w.finish(w.dial(LOOPBACK))->result, GNIO_OK);
}

TEST(DialRule, ACanceledDialWithdrawsItsLookup) {
  Ruled w;
  w.v4(50, {LOOPBACK}, true);
  ASSERT_EQ(w.create(), GNIO_OK);
  Outcome * out = w.dial("a.test");
  EXPECT_EQ(gnio_dial_cancel(out->dial), GNIO_OK);
  out->dial = nullptr;
  EXPECT_EQ(w.resolver().cancels, 1u);
  EXPECT_EQ(gnio_dialer_outstanding(w.dialer), 0u);
  w.run(60000);
  EXPECT_EQ(out->calls, 0);
}

TEST(ResolverJudged, ALookupTheInnerResolverRefusesIsRefused) {
  Judged w;
  ASSERT_EQ(w.make(0), GNIO_OK);
  gnio_script_resolver_fail_start(w.sr, GNIO_ERR_LIMIT);
  GNIO_DialOptions o = w.options();
  EXPECT_EQ(gnio_dial_name(w.dialer, nullptr, "a.test", 6, 80, &o, nullptr),
      GNIO_ERR_LIMIT);
}

// It may answer from within its own start.
TEST(ResolverJudged, AnAnswerFromWithinStartIsTaken) {
  Judged w;
  w.v6(GNIO_SCRIPT_IN_START, {"::1"});
  w.v4(GNIO_SCRIPT_IN_START, {LOOPBACK}, true);
  (void)w.plan("::1", 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  EXPECT_EQ(w.resolve()->result, GNIO_OK);
  EXPECT_EQ(w.attempts(), "::1@0");
}

// A dial canceled while the inner resolver works withdraws its lookup there.
TEST(ResolverJudged, ACanceledDialWithdrawsTheInnerLookup) {
  Judged w;
  w.v6(1, {"::1"});
  w.v4(50, {LOOPBACK}, true);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  Outcome * out = w.dial("host.example");
  w.run(10);
  EXPECT_EQ(gnio_dial_cancel(out->dial), GNIO_OK);
  out->dial = nullptr;
  out->calls = 1; // nothing is told of a canceled dial
  EXPECT_EQ(w.resolver().cancels, 1u);
  w.run(1000);
  EXPECT_EQ(w.attempts(), "");
}

// Memory refused at each point it is asked for ends the dial, and is never
// read as an address that was judged.
TEST(ResolverJudged, NoMemoryEndsTheDialAndLeaksNothing) {
  for (size_t at = 0; at < 3; at++) {
    tlsfx::FailAlloc memory;
    Judged w;
    w.memory = &memory.a;
    w.v6(0, {"::1"});
    w.v4(5, {LOOPBACK}, true);
    ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
    memory.counting = true;
    memory.fail_at = at; // the record, one family's addresses, the other's
    GNIO_DialOptions o = w.options();
    Outcome * out = &w.outcomes.back();
    GNIO_Result r = gnio_dial_name(w.dialer, nullptr, "a.test", 6, 80, &o,
        &out->dial);
    if (at == 0) {
      EXPECT_EQ(r, GNIO_ERR_OOM);
      out->calls = 1;
    } else {
      ASSERT_EQ(r, GNIO_OK);
      w.run(60000);
      EXPECT_EQ(out->calls, 1);
      EXPECT_EQ(out->result, GNIO_ERR_OOM) << at;
    }
    EXPECT_EQ(memory.failed, 1u) << at;
  }
}

// An address there was no memory to keep has still been judged.
TEST(ResolverJudged, ARefusedAddressIsRefusedWithoutMemoryToKeepIt) {
  tlsfx::FailAlloc memory;
  Judged w;
  w.memory = &memory.a;
  w.v6(0, {"fd00::1"});
  w.v4(5, {LOOPBACK}, true);
  (void)w.plan(LOOPBACK, 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  memory.counting = true;
  memory.fail_at = 1;
  EXPECT_NE(w.resolve()->result, GNIO_OK);
  EXPECT_EQ(memory.failed, 1u);
  EXPECT_EQ(w.attempts(), "");
}

// Nor does running out of memory end the judging of what comes after it: the
// part that was kept is not connected to when a later one is refused.
TEST(ResolverJudged, WhatComesAfterMemoryRanOutIsJudgedToo) {
  tlsfx::FailAlloc memory;
  Judged w;
  w.memory = &memory.a;
  w.v4(1, {LOOPBACK});
  w.v4(2, {"127.0.0.2"});
  w.v4(3, {PRIVATE}, true);
  (void)w.plan(LOOPBACK, 1);
  ASSERT_EQ(w.make(GNIO_ADDRESS_LOOPBACK), GNIO_OK);
  memory.counting = true;
  memory.fail_at = 2; // the record, the first part, then the second
  EXPECT_NE(w.resolve()->result, GNIO_OK);
  EXPECT_EQ(memory.failed, 1u);
  EXPECT_EQ(w.attempts(), "");
}

TEST(ResolverJudged, WhatItCannotBeMadeFromIsRefused) {
  GNIO_Resolver none{};
  GNIO_Resolver out{};
  EXPECT_EQ(gnio_resolver_judged(nullptr, &none, false, nullptr, &out),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_resolver_judged(nullptr, nullptr, false, nullptr, nullptr),
      GNIO_ERR_INVALID);
}

// The inner resolver is destroyed with it only when it was given.
TEST(ResolverJudged, TheInnerResolverIsDestroyedOnlyIfOwned) {
  for (const bool own : {true, false}) {
    World w;
    GNIO_Resolver out{};
    ASSERT_EQ(gnio_resolver_judged(nullptr, gnio_script_resolver_resolver(w.sr),
                  own, nullptr, &out),
        GNIO_OK);
    out.destroy(out.ctx);
    EXPECT_EQ(w.resolver().destroys, own ? 1u : 0u);
  }
}

// Over real sockets and the system's resolver: "localhost" is loopback, so a
// zero rule keeps it out and the class lets it in. No name server is asked.
TEST(ResolverJudged, TheSystemsResolverIsJudged) {
  if (!GCU_LOOP_SUPPORTED) {
    GTEST_SKIP() << "this build has no event loop";
  }
  for (const unsigned allow : {0u, unsigned(GNIO_ADDRESS_LOOPBACK)}) {
    loopfx::Loop loop;
    loopfx::EchoServer server(loop);
    const uint16_t port = server.listen("127.0.0.1");
    ASSERT_NE(port, 0);
    const GNIO_AddressRule rule = {allow};
    GNIO_Resolver resolver;
    ASSERT_EQ(gnio_resolver_judged(nullptr, nullptr, false, &rule, &resolver),
        GNIO_OK);
    GNIO_DialerConfig config;
    gnio_dialer_config_default(&config);
    config.resolver = &resolver;
    config.own_resolver = true;
    loopfx::Client c;
    loopfx::Dialer dialer(loop, &config);
    ASSERT_EQ(dialer.dial(c, "localhost", port), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    EXPECT_EQ(c.result == GNIO_OK, allow != 0) << allow;
    if (allow == 0) {
      EXPECT_EQ(c.report.attempts, 0u);
    }
    c.destroy();
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
