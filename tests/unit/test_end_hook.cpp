/**
 * @file
 *
 * The end hook and the connection counts, on an observed connection over a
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

// A connection observed with counts and an end hook of the test's own, as a
// server's and a dialer's are.
struct Observed {
  Recorder r; // outlives the connection
  GNIO_ConnCounters counts{};
  std::vector<GNIO_EndReport> reports;
  std::vector<bool> after_on_end; // for each report: on_end had returned
  std::vector<std::string> listeners;
  GNIO_ConnObserver observer{};
  Net n; // destroyed first, while the hook's vectors are there

  Observed() {
    EXPECT_EQ(
        gcu_socket_address_parse(&observer.info.peer, "192.0.2.7", 40000),
        GCU_SOCKET_OK);
    EXPECT_EQ(
        gcu_socket_address_parse(&observer.info.local, "198.51.100.1", 443),
        GCU_SOCKET_OK);
    observer.info.listener_name = "front";
    observer.counters = &counts;
    observer.hook.user = this;
    observer.hook.fn = [](void * user, const GNIO_EndReport * report) {
      Observed * self = static_cast<Observed *>(user);
      self->reports.push_back(*report);
      self->after_on_end.push_back(self->r.ended);
      self->listeners.push_back(report->listener ? report->listener : "");
    };
  }

  void open() {
    ASSERT_EQ(n.open(Recorder::handler(), &r), GNIO_OK);
    r.conn = n.conn;
    gnio_conn_set_observer(n.conn, &observer);
  }

  void start() {
    open();
    ASSERT_EQ(gnio_conn_start(n.conn), GNIO_OK);
  }

  uint64_t ends(GNIO_EndReason why) const {
    return gnio_counter_read(&counts.ends[why]);
  }
};

} // namespace

namespace {

// What the accessors answered inside on_end, after the clock had moved on:
// the connection has ended, so its age has stopped.
struct Seen {
  uint64_t bytes_in = 0;
  uint64_t bytes_out = 0;
  uint64_t age_ms = 0;
  GNIO_VirtualClock * clock = nullptr;
  int calls = 0;
} seen;

void look(Recorder * r) {
  if (seen.clock != nullptr) {
    EXPECT_EQ(gnio_virtual_clock_advance(seen.clock, 70), GNIO_OK);
  }
  seen.bytes_in = gnio_conn_bytes_in(r->conn);
  seen.bytes_out = gnio_conn_bytes_out(r->conn);
  seen.age_ms = gnio_conn_age_ms(r->conn);
  seen.calls++;
}

void expect_report_seen(const Observed & d) {
  ASSERT_EQ(d.reports.size(), 1u);
  EXPECT_EQ(seen.calls, 1);
  EXPECT_EQ(seen.bytes_in, d.reports[0].bytes_in);
  EXPECT_EQ(seen.bytes_out, d.reports[0].bytes_out);
  EXPECT_EQ(seen.age_ms, d.reports[0].duration_ms);
}

} // namespace

// The connection's own figures are the end hook's, live: while it runs, inside
// on_end and afterwards; plaintext, a staged close and a reset.
TEST(EndHook, TheAccessorsSayWhatTheReportSays) {
  EXPECT_EQ(gnio_conn_bytes_in(nullptr), 0u);
  EXPECT_EQ(gnio_conn_bytes_out(nullptr), 0u);
  EXPECT_EQ(gnio_conn_age_ms(nullptr), 0u);
  enum { kLocal, kStaged, kReset };
  for (int how : {kLocal, kStaged, kReset}) {
    SCOPED_TRACE(how);
    Observed d;
    d.r.on_end_hook = look;
    seen = Seen{};
    seen.clock = d.n.vc;
    d.open();
    // Not started, it has no age, whatever the clock says.
    ASSERT_EQ(gnio_virtual_clock_advance(d.n.vc, 40), GNIO_OK);
    EXPECT_EQ(gnio_conn_age_ms(d.n.conn), 0u);
    ASSERT_EQ(gnio_conn_start(d.n.conn), GNIO_OK);
    d.n.send("hello");
    d.n.run();
    ASSERT_EQ(gnio_conn_write(d.n.conn, u8("goodbye"), 7), GNIO_OK);
    d.n.run();
    ASSERT_EQ(gnio_virtual_clock_advance(d.n.vc, 250), GNIO_OK);
    EXPECT_EQ(gnio_conn_bytes_in(d.n.conn), 5u);
    EXPECT_EQ(gnio_conn_bytes_out(d.n.conn), 7u);
    EXPECT_EQ(gnio_conn_age_ms(d.n.conn), 250u);
    if (how == kLocal) {
      ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_OK);
    } else if (how == kStaged) {
      ASSERT_EQ(gnio_conn_close_staged(d.n.conn, 100, 100), GNIO_OK);
      ASSERT_EQ(gnio_script_advance(d.n.script, 100), GNIO_OK);
      d.n.run();
    } else {
      ASSERT_EQ(gnio_script_reset(d.n.script), GNIO_OK);
      d.n.run();
    }
    expect_report_seen(d);
    EXPECT_EQ(seen.bytes_in, 5u);
    EXPECT_EQ(seen.bytes_out, 7u);
    ASSERT_EQ(gnio_virtual_clock_advance(d.n.vc, 1000), GNIO_OK);
    EXPECT_EQ(gnio_conn_age_ms(d.n.conn), d.reports[0].duration_ms);
  }
}

// Over TLS they are the ciphertext the transport carried, as the report's are.
TEST(EndHook, TheAccessorsSayWhatTheReportSaysOverTls) {
  Observed d;
  Endpoint e;
  Client c;
  d.r.on_end_hook = look;
  seen = Seen{};
  seen.clock = d.n.vc;
  d.open();
  c.step(d.n);
  ASSERT_EQ(start_tls(d.n, e), GNIO_OK);
  exchange(d.n, c);
  ASSERT_TRUE(c.connected());
  size_t sent = 0;
  (void)gnio_script_received(d.n.script, &sent);
  EXPECT_EQ(gnio_conn_bytes_out(d.n.conn), sent);
  EXPECT_GT(gnio_conn_bytes_in(d.n.conn), 200u);
  ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_OK);
  expect_report_seen(d);
  EXPECT_GT(seen.bytes_in, 200u);
}

TEST(EndHook, CalledOncePerConnection) {
  Observed d;
  d.start();
  d.n.send("hello");
  d.n.run();
  ASSERT_EQ(gnio_conn_write(d.n.conn, u8("goodbye"), 7), GNIO_OK);
  d.n.run();
  ASSERT_EQ(gnio_virtual_clock_advance(d.n.vc, 250), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_OK);
  ASSERT_EQ(gnio_conn_close(d.n.conn, GNIO_END_LOCAL), GNIO_ERR_INVALID);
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
  Observed d;
  d.open();
  gnio_conn_destroy(d.n.conn);
  d.n.conn = nullptr;
  EXPECT_TRUE(d.reports.empty());
  for (size_t i = 0; i < GNIO_END_COUNT; i++) {
    EXPECT_EQ(gnio_counter_read(&d.counts.ends[i]), 0u) << i;
  }
}

TEST(EndHook, ReportsTheTimerThatEndedIt) {
  Observed d;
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

// Every progress rule's end is a timeout, and says which rule.
TEST(EndHook, ReportsTheStallAndRateRules) {
  struct Row {
    GNIO_Progress rule;
    bool write;
    GNIO_EndReason reason;
    GNIO_Timeout timer;
  } rows[] = {
    {{0, 0, 0, 100}, false, GNIO_END_READ_STALL, GNIO_TIMEOUT_READ_STALL},
    {{0, 100, 1, 0}, false, GNIO_END_READ_RATE, GNIO_TIMEOUT_READ_RATE},
    {{0, 0, 0, 100}, true, GNIO_END_WRITE_STALL, GNIO_TIMEOUT_WRITE_STALL},
    {{0, 100, 1, 0}, true, GNIO_END_WRITE_RATE, GNIO_TIMEOUT_WRITE_RATE},
  };
  for (const Row & row : rows) {
    SCOPED_TRACE(gnio_end_reason_string(row.reason));
    Observed d;
    if (row.write) {
      // A peer that takes nothing.
      gnio_script_destroy(d.n.script);
      ASSERT_EQ(gnio_script_create(nullptr, d.n.vc, 0, &d.n.script), GNIO_OK);
    }
    d.start();
    if (row.write) {
      ASSERT_EQ(gnio_conn_write(d.n.conn, u8("waiting"), 7), GNIO_OK);
      ASSERT_EQ(gnio_conn_set_write_progress(d.n.conn, &row.rule), GNIO_OK);
    } else {
      ASSERT_EQ(gnio_conn_set_read_progress(d.n.conn, &row.rule), GNIO_OK);
    }
    ASSERT_EQ(gnio_script_advance(d.n.script, 100), GNIO_OK);
    d.n.run();
    ASSERT_EQ(d.reports.size(), 1u);
    EXPECT_EQ(d.reports[0].reason, row.reason);
    EXPECT_TRUE(d.reports[0].timed_out);
    EXPECT_EQ(d.reports[0].timer, row.timer);
  }
  // The protocol may end a connection for one of these itself, outside any
  // timer's call.
  for (const Row & row : rows) {
    SCOPED_TRACE(gnio_end_reason_string(row.reason));
    Observed d;
    d.start();
    ASSERT_EQ(gnio_conn_close(d.n.conn, row.reason), GNIO_OK);
    d.n.run();
    ASSERT_EQ(d.reports.size(), 1u);
    EXPECT_EQ(d.reports[0].reason, row.reason);
    EXPECT_TRUE(d.reports[0].timed_out);
    EXPECT_EQ(d.reports[0].timer, row.timer);
  }
}

TEST(EndHook, ACloseInsideOnTimeoutIsATimeout) {
  Observed d;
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
  Observed d;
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
  Observed d;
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
  Observed d;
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
// each way, for a ticket key, for the server name the client sent and for a
// resumed connection's pre-shared key.
TEST(Observability, NoSentinelReachesAHookOrCounter) {
  Observed d;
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
      static_cast<const void *>(d.observer.info.listener_name));

  // A resumed connection, keyed by the pre-shared key its ticket stands for.
  // The client's copy of the session holds that key among its bytes.
  ASSERT_GT(gtls_conn_session_count(c.conn), 0u);
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(c.conn, 0, &session), GTLS_OK);
  size_t len = 0;
  ASSERT_EQ(gtls_session_serialize(session, nullptr, 0, &len),
      GTLS_ERR_LIMIT);
  std::string blob(len, '\0');
  ASSERT_EQ(gtls_session_serialize(session, &blob[0], len, &len), GTLS_OK);
  Observed again;
  Client resumed("toy.test", {}, nullptr, false, session);
  ASSERT_EQ(resumed.session_result, GTLS_OK);
  again.open();
  resumed.step(again.n);
  ASSERT_EQ(start_tls(again.n, e), GNIO_OK);
  exchange(again.n, resumed);
  ASSERT_TRUE(resumed.connected());
  ASSERT_EQ(gtls_conn_resumed(resumed.conn), 1);
  ASSERT_EQ(gnio_conn_close(again.n.conn, GNIO_END_LOCAL), GNIO_OK);
  ASSERT_EQ(again.reports.size(), 1u);
  seen.assign(reinterpret_cast<const char *>(&again.reports[0]),
      sizeof again.reports[0]);
  seen.append(
      reinterpret_cast<const char *>(&again.counts), sizeof again.counts);
  seen += again.listeners[0];
  for (const char * secret : {"SENTINEL", "SSSSSSSS", "toy.test"}) {
    EXPECT_EQ(seen.find(secret), std::string::npos) << "resumed: " << secret;
  }
  // No run of the session's bytes, and so none of the key's; runs that are
  // mostly zero say nothing.
  const size_t run = 12;
  for (size_t i = 0; i + run <= blob.size(); i++) {
    std::string piece = blob.substr(i, run);
    if (std::count(piece.begin(), piece.end(), '\0') > 4) {
      continue;
    }
    ASSERT_EQ(seen.find(piece), std::string::npos) << "session byte " << i;
  }
  gtls_session_free(session);
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
