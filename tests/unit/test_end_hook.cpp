/**
 * @file
 *
 * The end hook and the connection counts, on a driven connection over a
 * scripted peer under a virtual clock: once per started connection, after
 * on_end, with why and how much, and nothing of what was carried.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/conn/conn_internal.h"
#include "tls_fixture.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

using namespace tlsfx;

namespace {

// A driver with counts and an end hook of its own, as a server or a dialer
// is.
struct Driven {
  Recorder r; // outlives the connection
  Net n;
  GNIO_ConnCounters counts{};
  GNIO_ConnInfo info{};
  std::vector<GNIO_EndReport> reports;
  std::vector<bool> after_on_end; // for each report: on_end had returned
  std::vector<std::string> listeners;

  Driven() {
    EXPECT_EQ(gcu_socket_address_parse(&info.peer, "192.0.2.7", 40000),
        GCU_SOCKET_OK);
    EXPECT_EQ(gcu_socket_address_parse(&info.local, "198.51.100.1", 443),
        GCU_SOCKET_OK);
    info.listener_name = "front";
  }

  void open() {
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    GNIO_ConnDriver d{};
    d.wakeup_changed = [](void *) {};
    d.ctx = this;
    d.info = &info;
    d.counters = &counts;
    d.hook.user = this;
    d.hook.fn = [](void * user, const GNIO_EndReport * report) {
      Driven * self = static_cast<Driven *>(user);
      self->reports.push_back(*report);
      self->after_on_end.push_back(self->r.ended);
      self->listeners.push_back(report->listener ? report->listener : "");
    };
    gnio_conn_set_driver(n.conn, &d);
  }

  void start() {
    open();
    ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  }

  uint64_t ends(GNIO_EndReason why) const {
    return gnio_counter_read(&counts.ends[why]);
  }

  ~Driven() {
    // A driven connection is freed by its driver.
    if (n.conn) {
      gnio_conn_destroy(n.conn);
      gnio_conn_release(n.conn);
      n.conn = nullptr;
    }
  }
};

} // namespace

TEST(EndHook, CalledOncePerConnection) {
  Driven d;
  d.start();
  d.n.send("hello");
  d.n.run();
  ASSERT_EQ(gnio_conn_write(d.n.conn, u8("goodbye"), 7), GNIO_OK);
  d.n.run();
  ASSERT_EQ(gnio_virtual_clock_advance(d.n.vc, 250), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_OK);
  gnio_conn_destroy(d.n.conn); // a second end of an ended connection
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_TRUE(d.after_on_end[0]);
  const GNIO_EndReport & e = d.reports[0];
  EXPECT_EQ(e.reason, GNIO_END_LOCAL);
  EXPECT_EQ(e.reason, d.r.end_reason);
  EXPECT_FALSE(e.timed_out);
  EXPECT_EQ(e.tls_failure, GTLS_OK);
  EXPECT_EQ(e.tls_alert, 0u);
  EXPECT_EQ(e.bytes_in, 5u);
  EXPECT_EQ(e.bytes_out, 7u);
  EXPECT_EQ(e.duration_ms, 250u);
  EXPECT_EQ(e.peer.port, 40000u);
  EXPECT_EQ(e.local.port, 443u);
  EXPECT_FALSE(e.dialed);
  EXPECT_EQ(d.listeners[0], "front");
  EXPECT_EQ(d.ends(GNIO_END_LOCAL), 1u);
  EXPECT_EQ(gnio_counter_read(&d.counts.bytes_in), 5u);
  EXPECT_EQ(gnio_counter_read(&d.counts.bytes_out), 7u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_started), 0u);
}

TEST(EndHook, AConnectionNeverStartedIsNotReported) {
  Driven d;
  d.open();
  gnio_conn_destroy(d.n.conn);
  EXPECT_TRUE(d.reports.empty());
  for (size_t i = 0; i < GNIO_END_COUNT; i++) {
    EXPECT_EQ(gnio_counter_read(&d.counts.ends[i]), 0u) << i;
  }
}

TEST(EndHook, ReportsTheTimerThatEndedIt) {
  Driven d;
  d.start();
  ASSERT_EQ(gnio_conn_set_deadline(d.n.conn, d.n.now() + 100), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(d.n.script, 100), GNIO_OK);
  d.n.run();
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_EQ(d.reports[0].reason, GNIO_END_DEADLINE);
  EXPECT_TRUE(d.reports[0].timed_out);
  EXPECT_EQ(d.reports[0].timer, GNIO_TIMEOUT_DEADLINE);
  EXPECT_EQ(d.ends(GNIO_END_DEADLINE), 1u);
}

TEST(EndHook, ACloseInsideOnTimeoutIsATimeout) {
  Driven d;
  d.open();
  GNIO_ConnHandler h = Recorder::handler();
  h.on_timeout = [](GNIO_Conn * c, void *, GNIO_Timeout) {
    (void)gnio_conn_close(c, GNIO_END_LOCAL);
  };
  gnio_conn_set_handler(d.n.conn, &h, &d.r);
  ASSERT_EQ(gnio_conn_start(d.n.conn), GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(d.n.conn, d.n.now() + 100), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(d.n.script, 100), GNIO_OK);
  d.n.run();
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_EQ(d.reports[0].reason, GNIO_END_LOCAL);
  EXPECT_TRUE(d.reports[0].timed_out);
  EXPECT_EQ(d.reports[0].timer, GNIO_TIMEOUT_DEADLINE);
}

TEST(EndHook, CountsACompletedHandshake) {
  Driven d;
  Endpoint e;
  Client c;
  d.open();
  c.step(d.n);
  ASSERT_EQ(start_tls(d.n, e), GNIO_OK);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_started), 1u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_completed), 0u);
  exchange(d.n, c);
  ASSERT_TRUE(c.connected());
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_completed), 1u);
  ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_OK);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_completed), 1u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_failed), 0u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_timed_out), 0u);
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_EQ(d.reports[0].tls_failure, GTLS_OK);
  // Ciphertext: what the transport carried, both ways.
  EXPECT_GT(d.reports[0].bytes_in, 200u);
  size_t sent = 0;
  (void)gnio_script_received(d.n.script, &sent);
  EXPECT_EQ(d.reports[0].bytes_out, sent);
}

TEST(EndHook, CountsAHandshakeThatTimedOut) {
  Driven d;
  Endpoint e;
  d.open();
  ASSERT_EQ(start_tls(d.n, e, nullptr, 100), GNIO_OK);
  ASSERT_EQ(gnio_script_advance(d.n.script, 100), GNIO_OK);
  d.n.run();
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_EQ(d.reports[0].reason, GNIO_END_HANDSHAKE_DEADLINE);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_timed_out), 1u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_failed), 0u);
}

TEST(EndHook, CountsAHandshakeThatFailed) {
  Driven d;
  Endpoint e;
  d.open();
  ASSERT_EQ(start_tls(d.n, e), GNIO_OK);
  d.n.send("GET / HTTP/1.1\r\n\r\n");
  d.n.run();
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_EQ(d.reports[0].reason, GNIO_END_TLS_FAILED);
  EXPECT_NE(d.reports[0].tls_failure, GTLS_OK);
  EXPECT_NE(d.reports[0].tls_alert, 0u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_failed), 1u);
  EXPECT_EQ(gnio_counter_read(&d.counts.handshakes_completed), 0u);
  EXPECT_EQ(d.ends(GNIO_END_TLS_FAILED), 1u);
}

// The report has no field for what was carried; this holds it to that. The
// report, the text it points to and the counts are searched for the payload,
// each way, for a ticket key and for the server name the client sent.
TEST(Observability, NoSentinelReachesAHookOrCounter) {
  Driven d;
  Endpoint e;
  Client c;
  // A ticket key whose name and bytes are marked too.
  GTLS_TicketKey key;
  std::memset(&key, 0, sizeof key);
  std::memcpy(key.name, "SENTINEL", 8);
  std::memset(key.key, 'S', sizeof key.key);
  key.not_before = 1700000000;
  key.not_after = 1700000000 + 3600;
  ASSERT_EQ(gnio_tls_endpoint_rotate_ticket_key(e.ep, &key, 1700000000),
      GNIO_OK);
  d.open();
  c.step(d.n);
  ASSERT_EQ(start_tls(d.n, e), GNIO_OK);
  exchange(d.n, c);
  ASSERT_TRUE(c.connected());
  c.write("SENTINEL-FROM-CLIENT");
  c.step(d.n);
  d.n.run();
  ASSERT_EQ(d.r.data, "SENTINEL-FROM-CLIENT");
  ASSERT_EQ(gnio_conn_write(d.n.conn, u8("SENTINEL-FROM-SERVER"), 20),
      GNIO_OK);
  d.n.run();
  ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_OK);
  ASSERT_EQ(d.reports.size(), 1u);
  std::string seen(reinterpret_cast<const char *>(&d.reports[0]),
      sizeof d.reports[0]);
  seen.append(reinterpret_cast<const char *>(&d.counts), sizeof d.counts);
  seen += d.listeners[0];
  for (const char * secret : {"SENTINEL", "SSSSSSSS", "toy.test"}) {
    EXPECT_EQ(seen.find(secret), std::string::npos) << secret;
  }
  // The one string the report points to is the listener's configured name.
  EXPECT_EQ(d.listeners[0], "front");
  EXPECT_EQ(static_cast<const void *>(d.reports[0].listener),
      static_cast<const void *>(d.info.listener_name));
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
