/**
 * @file
 *
 * The dialer over real sockets on the loopback interface: the system's
 * resolver and cutil's connect, the socket transport a dialed connection
 * runs on, and what is released when.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/net/net.h>

#include "../../src/dial/connector_internal.h"
#include "loop_fixture.h"

#include <ghoti.io/cutil/resolver.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#define E_REFUSED WSAECONNREFUSED
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#define E_REFUSED ECONNREFUSED
#endif

#ifdef __linux__
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using loopfx::Client;
using loopfx::Dialer;
using loopfx::EchoServer;
using loopfx::Loop;
using loopfx::address;

#define NEEDS_A_LOOP()                                                        \
  if (!GCU_LOOP_SUPPORTED) {                                                  \
    GTEST_SKIP() << "this build has no event loop";                           \
  }

namespace {

// A port with nothing listening on it. The socket bound to it stays open and
// never listens, so that no other process is given the port meanwhile.
struct ClosedPort {
  GCU_Socket * s = nullptr;
  uint16_t port = 0;
  ClosedPort() {
    EXPECT_EQ(
        gcu_socket_create(&s, GCU_SOCKET_IPV4, GCU_SOCKET_STREAM, nullptr),
        GCU_SOCKET_OK);
    GCU_Socket_Address a = address("127.0.0.1");
    EXPECT_EQ(gcu_socket_bind(s, &a), GCU_SOCKET_OK);
    EXPECT_EQ(gcu_socket_local_address(s, &a), GCU_SOCKET_OK);
    port = a.port;
  }
  ~ClosedPort() {
    (void)gcu_socket_close(s);
  }
  ClosedPort(const ClosedPort &) = delete;
  ClosedPort & operator=(const ClosedPort &) = delete;
};

void echo_once(Loop & loop, Client & c, const std::string & word) {
  ASSERT_EQ(c.send(word), GNIO_OK);
  EXPECT_TRUE(loop.until([&] { return c.read.size() >= word.size(); }));
  EXPECT_EQ(c.read, word);
}

} // namespace

TEST(DialLoopback, LocalhostConnectsToAListenerOnEitherFamily) {
  NEEDS_A_LOOP();
  Loop loop;
  for (const char * ip : {"127.0.0.1", "::1"}) {
    SCOPED_TRACE(ip);
    EchoServer server(loop);
    uint16_t port = server.listen(ip);
    if (!port) {
      ASSERT_STREQ(ip, "::1") << "this host has no IPv6 loopback";
      continue;
    }
    Dialer dialer(loop);
    Client c;
    ASSERT_EQ(dialer.dial(c, "localhost", port), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    if (c.result != GNIO_OK && std::string(ip) == "::1") {
      // A hosts file may name only 127.0.0.1 as localhost.
      EXPECT_EQ(c.report.failure, GNIO_DIAL_REFUSED);
      continue;
    }
    ASSERT_EQ(c.result, GNIO_OK) << c.report.failure;
    echo_once(loop, c, "over the loopback");
    EXPECT_EQ(server.accepted, 1u);
    c.destroy();
  }
}

TEST(DialLoopback, AnIpv6AddressIsConnectedTo) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("::1");
  ASSERT_NE(port, 0) << "this host has no IPv6 loopback";
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("::1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK) << c.report.os_error;
  EXPECT_EQ(gnio_conn_info(c.conn)->peer.family, GCU_SOCKET_IPV6);
  echo_once(loop, c, "over IPv6");
  EXPECT_EQ(server.accepted, 1u);
  c.destroy();
}

#ifndef __linux__
TEST(DialLoop, TheNextAddressIsTriedWhenTheStaggerIsDue) {
  GTEST_SKIP() << "a full accept queue drops what arrives on Linux; elsewhere the "
                  "connect may be refused";
}

TEST(DialLoop, ADialNothingAnswersEndsAtItsDeadline) {
  GTEST_SKIP() << "a full accept queue drops what arrives on Linux; elsewhere the "
                  "connect may be refused";
}
#else
namespace {

// A loopback address whose connects get no answer: a listener that accepts
// nothing, with its queue full, so that the system drops what arrives.
struct Unanswering {
  int listener = -1;
  std::vector<int> queued;
  uint16_t port = 0;

  Unanswering() {
    struct sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t len = sizeof at;
    if (listener < 0
        || bind(listener, reinterpret_cast<sockaddr *>(&at), len)
        || listen(listener, 0)
        || getsockname(listener, reinterpret_cast<sockaddr *>(&at), &len)) {
      return;
    }
    // Fill the queue until a connect stays waiting.
    for (int i = 0; i < 8; i++) {
      int fd = socket(AF_INET, SOCK_STREAM, 0);
      queued.push_back(fd);
      (void)fcntl(fd, F_SETFL, O_NONBLOCK);
      (void)connect(fd, reinterpret_cast<sockaddr *>(&at), len);
      struct pollfd p{fd, POLLOUT, 0};
      if (poll(&p, 1, 200) == 0) {
        port = ntohs(at.sin_port);
        return;
      }
    }
  }
  ~Unanswering() {
    for (int fd : queued) {
      (void)close(fd);
    }
    if (listener >= 0) {
      (void)close(listener);
    }
  }
};

} // namespace

// The loop's timer is what starts the next attempt when the first says
// nothing.
TEST(DialLoop, TheNextAddressIsTriedWhenTheStaggerIsDue) {
  NEEDS_A_LOOP();
  Unanswering silent;
  ASSERT_NE(silent.port, 0);
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  GCU_Socket_Address both[2] = {
      address("127.0.0.1", silent.port), address("127.0.0.1", port)};
  GNIO_DialOptions o = c.options();
  ASSERT_EQ(gnio_dial_address(dialer.d, loop.gcu, both, 2, &o, &c.dial),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK) << c.report.failure;
  EXPECT_EQ(gnio_conn_info(c.conn)->peer.port, port);
  EXPECT_EQ(c.report.attempts, 2u);
  c.destroy();
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
}

// And what ends a dial that nothing answers.
TEST(DialLoop, ADialNothingAnswersEndsAtItsDeadline) {
  NEEDS_A_LOOP();
  Unanswering silent;
  ASSERT_NE(silent.port, 0);
  Loop loop;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.timeouts.dial_ms = 300;
  Dialer dialer(loop, &config);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", silent.port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  EXPECT_EQ(c.result, GNIO_ERR_IO);
  EXPECT_EQ(c.report.failure, GNIO_DIAL_DEADLINE);
  EXPECT_GE(c.report.duration_ms, 300u);
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
}
#endif // __linux__

TEST(DialLoop, ADialedConnectionsDeadlinePasses) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  ASSERT_EQ(gnio_conn_set_deadline(c.conn,
                gnio_clock_monotonic_ms(gnio_clock_system()) + 100),
      GNIO_OK);
  EXPECT_TRUE(loop.until([&] { return c.ended != GNIO_END_OPEN; }));
  EXPECT_EQ(c.ended, GNIO_END_DEADLINE);
  c.destroy();
}

// How many connected sockets of this process have `port` at the end asked for,
// how many of those send small writes at once, the most output the system
// holds unsent for one of them, and its largest receive buffer.
struct SocketsAt {
  int found = 0;
  int no_delay = 0;
  int most_unsent = 0;
  int most_unread = 0;
};
static SocketsAt sockets_at(uint16_t port, bool peer) {
  SocketsAt n;
#ifdef _WIN32
  using Handle = SOCKET;
  using Length = int;
  const int step = 4; // as handles are
#else
  using Handle = int;
  using Length = socklen_t;
  const int step = 1;
#endif
  for (int i = 0; i < 8192; i += step) {
    const Handle s = static_cast<Handle>(i);
    sockaddr_in far_end{};
    sockaddr_in near_end{};
    Length far_len = sizeof far_end;
    Length near_len = sizeof near_end;
    if (getpeername(s, reinterpret_cast<sockaddr *>(&far_end), &far_len) != 0
        || getsockname(s, reinterpret_cast<sockaddr *>(&near_end), &near_len)
            != 0
        || far_end.sin_family != AF_INET
        || ntohs(peer ? far_end.sin_port : near_end.sin_port) != port) {
      continue;
    }
    n.found++;
    int on = 0;
    Length on_len = sizeof on;
    n.no_delay += getsockopt(s, IPPROTO_TCP, TCP_NODELAY,
                      reinterpret_cast<char *>(&on), &on_len) == 0
        && on != 0;
#ifdef __linux__
    int unsent = 0;
    Length unsent_len = sizeof unsent;
    EXPECT_EQ(
        getsockopt(s, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &unsent, &unsent_len), 0);
    n.most_unsent = std::max(n.most_unsent, unsent);
    int unread = 0;
    Length unread_len = sizeof unread;
    EXPECT_EQ(getsockopt(s, SOL_SOCKET, SO_RCVBUF, &unread, &unread_len), 0);
    n.most_unread = std::max(n.most_unread, unread);
#endif
  }
  return n;
}

// A small write does not wait for the peer to acknowledge the one before it,
// on an accepted socket or on a dialed one.
TEST(DialLoop, BothEndsSendSmallWritesAtOnce) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  // The accepted end has been set by the time its protocol answers.
  const uint8_t x = 'x';
  ASSERT_EQ(gnio_conn_write(c.conn, &x, 1), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return !c.read.empty(); }));
  const SocketsAt dialed = sockets_at(port, true);
  const SocketsAt accepted = sockets_at(port, false);
  EXPECT_EQ(dialed.found, 1);
  EXPECT_EQ(dialed.no_delay, 1);
  EXPECT_EQ(accepted.found, 1);
  EXPECT_EQ(accepted.no_delay, 1);
  c.destroy();
}

#ifdef __linux__
// What the system holds of a dialed connection's output is bounded as an
// accepted one's is; test_server shows what the bound does.
TEST(DialLoop, BothEndsBoundWhatTheSystemHoldsUnsent) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  GNIO_Limits defaults;
  gnio_limits_default(&defaults);
  struct {
    uint64_t asked;
    uint64_t want;
  } const rows[] = {{defaults.max_unsent_bytes, defaults.max_unsent_bytes},
      {0, defaults.max_unsent_bytes}, {24 * 1024, 24 * 1024}};
  for (const auto & row : rows) {
    SCOPED_TRACE(row.asked);
    GNIO_DialerConfig config;
    gnio_dialer_config_default(&config);
    config.limits.max_unsent_bytes = row.asked;
    Dialer dialer(loop, &config);
    Client c;
    ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
    echo_once(loop, c, "x");
    const SocketsAt dialed = sockets_at(port, true);
    const SocketsAt accepted = sockets_at(port, false);
    EXPECT_EQ(dialed.found, 1);
    EXPECT_EQ(static_cast<uint64_t>(dialed.most_unsent), row.want);
    EXPECT_EQ(static_cast<uint64_t>(accepted.most_unsent),
        defaults.max_unsent_bytes);
    c.destroy();
    ASSERT_TRUE(loop.until([&] {
      return sockets_at(port, true).found + sockets_at(port, false).found == 0;
    }));
  }
}

// The same for a dialed connection's input: a bound under the size a buffer
// starts with is seen at once, and the accepted end keeps its own.
TEST(DialLoop, ADialedConnectionBoundsWhatTheSystemHoldsUnread) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.limits.max_unread_bytes = 48 * 1024;
  Dialer dialer(loop, &config);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  echo_once(loop, c, "x");
  EXPECT_EQ(sockets_at(port, true).most_unread, 48 * 1024);
  EXPECT_GT(sockets_at(port, false).most_unread, 48 * 1024);
  c.destroy();
}
#else
TEST(DialLoop, BothEndsBoundWhatTheSystemHoldsUnsent) {
  GTEST_SKIP() << "TCP_NOTSENT_LOWAT and what is unsent are Linux's";
}
TEST(DialLoop, ADialedConnectionBoundsWhatTheSystemHoldsUnread) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
#endif

TEST(DialLoop, ADialedConnectionKnowsWhoItIsWith) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  EXPECT_EQ(c.calls, 0);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  const GNIO_ConnInfo * info = gnio_conn_info(c.conn);
  ASSERT_NE(info, nullptr);
  EXPECT_EQ(info->peer.port, port);
  EXPECT_NE(info->local.port, 0);
  echo_once(loop, c, "hello");
}

TEST(DialLoop, ADialedConnectionKnowsTheLoopItRunsOn) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  EXPECT_EQ(gnio_conn_loop(c.conn), loop.gcu);
  EXPECT_EQ(gnio_conn_info(c.conn)->loop, nullptr);
  // The socket lets go of a dialed connection before its end is told, and a
  // fetcher's cancel comes in between.
  (void)gnio_conn_close(c.conn, GNIO_END_LOCAL);
  EXPECT_EQ(c.ended, GNIO_END_LOCAL);
  EXPECT_EQ(c.loop_at_end, loop.gcu);
}

TEST(DialLoop, TheCallersConnectionOutlivesItsSocket) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  Client c;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK);
  // The server ends it; the connection stays the caller's to destroy, after
  // its socket has gone.
  echo_once(loop, c, "bye");
  server.stop();
  ASSERT_TRUE(loop.until([&] { return c.ended != GNIO_END_OPEN; }));
  for (int i = 0; i < 20; i++) {
    (void)gcu_loop_run_once(loop.gcu, 1);
  }
  EXPECT_EQ(gnio_conn_end_reason(c.conn), c.ended);
  EXPECT_EQ(gnio_conn_info(c.conn)->peer.port, port);
  c.destroy();
}

TEST(DialLoop, DestroyingTheLoopEndsADialedConnection) {
  NEEDS_A_LOOP();
  Loop loop;
  Client c;
  {
    EchoServer server(loop);
    uint16_t port = server.listen("127.0.0.1");
    ASSERT_NE(port, 0);
    Dialer dialer(loop);
    ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
  }
  loop.destroy();
  EXPECT_NE(c.ended, GNIO_END_OPEN);
  c.destroy();
}

// A dialed connection whose timer cannot be started ends, and its protocol
// is told: it must not be left open over a transport that has let go of it.
static void ends_when_its_timer_cannot_start(bool inside_a_callback) {
  loopfx::LoopMemory memory;
  {
    Loop loop(&memory.a);
    EchoServer server(loop);
    uint16_t port = server.listen("127.0.0.1");
    ASSERT_NE(port, 0);
    Dialer dialer(loop);
    Client c;
    GNIO_DialOptions o = c.options();
    static loopfx::LoopMemory * inside_memory;
    static Loop * inside_loop;
    inside_memory = &memory;
    inside_loop = &loop;
    if (inside_a_callback) {
      // The connection's first timer is started on the way out of the call
      // that starts it, on_open's.
      o.handler.on_open = [](GNIO_Conn *, void *) {
        inside_memory->exhaust(*inside_loop);
      };
    }
    GCU_Socket_Address a = address("127.0.0.1", port);
    ASSERT_EQ(gnio_dial_address(dialer.d, loop.gcu, &a, 1, &o, &c.dial),
        GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
    for (int i = 0; i < 5; i++) {
      (void)gcu_loop_run_once(loop.gcu, 1); // the dial's own timers go
    }
    if (!inside_a_callback) {
      // A deadline sooner than the timer in flight cancels it, to start it
      // again from its completion: fill its place first.
      (void)gnio_conn_set_deadline(c.conn,
          gnio_clock_monotonic_ms(gnio_clock_system()) + 60000);
      memory.exhaust(loop);
    }
    EXPECT_TRUE(loop.until([&] { return c.ended != GNIO_END_OPEN; }));
    EXPECT_EQ(c.ended, GNIO_END_OOM);
    if (c.ended != GNIO_END_OPEN) {
      EXPECT_EQ(c.send("after"), GNIO_ERR_INVALID);
    }
    memory.restore(loop);
    // Only an ended connection can be destroyed safely if this failed.
    if (c.ended == GNIO_END_OPEN) {
      c.conn = nullptr;
    }
    c.destroy();
  }
}

namespace {

// What a dialed connection is doing when its loop is destroyed.
enum class Doing { NOTHING, HOLDING, WRITING };

// The far end of a dial: a server on a loop of its own, so that destroying
// the dialer's loop leaves it be.
struct Far {
  Doing doing;
  Loop loop;
  GNIO_Server * server = nullptr;
  GNIO_Loop * attached = nullptr;
  GNIO_Conn * conn = nullptr;

  explicit Far(Doing d) : doing(d) {
    GNIO_ServerConfig cfg;
    gnio_server_config_default(&cfg);
    cfg.limits.hold_bytes = 16;
    EXPECT_EQ(gnio_server_create(&cfg, &server), GNIO_OK);
    EXPECT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
  }
  uint16_t listen() {
    GNIO_ListenerConfig c;
    std::memset(&c, 0, sizeof c);
    c.ctx = this;
    c.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                      void ** out) {
      *out = ctx;
      h->on_open = [](GNIO_Conn * conn, void * ctx) {
        Far * f = static_cast<Far *>(ctx);
        f->conn = conn;
        if (f->doing == Doing::NOTHING) {
          (void)gnio_conn_shutdown_write(conn); // the dialed end reads an end
        } else if (f->doing == Doing::HOLDING) {
          std::string more(64, 'x');
          (void)gnio_conn_write(conn,
              reinterpret_cast<const uint8_t *>(more.data()), more.size());
        } else {
          (void)gnio_conn_pause_read(conn); // takes nothing
        }
      };
      h->on_data = [](GNIO_Conn *, void *, const uint8_t *, size_t) {};
      h->on_end = [](GNIO_Conn * conn, void * ctx, GNIO_EndReason) {
        static_cast<Far *>(ctx)->conn = nullptr;
        gnio_conn_destroy(conn);
      };
      return GNIO_OK;
    };
    GCU_Socket_Address a = address("127.0.0.1");
    GNIO_Listener * l = nullptr;
    EXPECT_EQ(gnio_server_listen(server, &a, &c, &l), GNIO_OK);
    GCU_Socket_Address bound;
    EXPECT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
    return bound.port;
  }
  void turn() {
    (void)gcu_loop_run_once(loop.gcu, 1);
  }
  ~Far() {
    EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
    loop.destroy();
    EXPECT_EQ(gnio_server_detach_loop(attached), GNIO_OK);
    EXPECT_EQ(gnio_server_destroy(server, nullptr), GNIO_OK);
  }
};

void destroy_the_loop_under_a_dialed_connection(Doing doing) {
  Far remote(doing);
  uint16_t port = remote.listen();
  Loop loop;
  GNIO_DialerConfig cfg;
  gnio_dialer_config_default(&cfg);
  // A write goes to the system hold_bytes at a time: the whole of this one,
  // so that nothing is left to try once it is in flight.
  cfg.limits.hold_bytes = doing == Doing::WRITING ? 32 << 20 : 16;
  cfg.limits.max_output_bytes = 32 << 20;
  Client c;
  bool eof = false;
  {
    Dialer dialer(loop, &cfg);
    GNIO_DialOptions o = c.options();
    o.handler.on_read_eof = [](GNIO_Conn * conn, void * ctx) {
      (void)conn;
      static_cast<Client *>(ctx)->read = "eof";
    };
    GCU_Socket_Address at = address("127.0.0.1", port);
    ASSERT_EQ(gnio_dial_address(dialer.d, loop.gcu, &at, 1, &o, &c.dial),
        GNIO_OK);
    ASSERT_TRUE(loop.until([&] {
      remote.turn();
      return c.calls && remote.conn;
    }));
    ASSERT_EQ(c.result, GNIO_OK);
  }
  if (doing == Doing::HOLDING) {
    ASSERT_EQ(gnio_conn_pause_read(c.conn), GNIO_OK);
  } else if (doing == Doing::WRITING) {
    std::string much(32 << 20, 'w'); // more than the system buffers
    ASSERT_EQ(c.send(much), GNIO_OK);
  }
  size_t was = 0;
  int still = 0;
  ASSERT_TRUE(loop.until([&] {
    remote.turn();
    if (doing == Doing::NOTHING) {
      eof = c.read == "eof";
      return eof;
    }
    if (doing == Doing::HOLDING) {
      return gnio_conn_held(c.conn) == 16;
    }
    size_t queued = gnio_conn_output_buffered(c.conn);
    still = queued == was ? still + 1 : 0;
    was = queued;
    return still > 20; // the output no longer moving
  }));
  for (int i = 0; i < 5; i++) {
    (void)gcu_loop_run_once(loop.gcu, 1);
    remote.turn();
  }
  loop.destroy();
  EXPECT_EQ(c.ended, GNIO_END_IO) << "the loop took the connection with it";
  if (c.ended == GNIO_END_OPEN) {
    c.conn = nullptr; // its transport is gone
  }
  c.destroy();
}

} // namespace

// A dialed connection is the caller's, and its loop's destroy ends it,
// whatever it is doing: reading nothing with nothing to write, holding a full
// buffer, or with a write the system holds.
TEST(DialLoop, DestroyingTheLoopEndsAnIdleDialedConnection) {
  NEEDS_A_LOOP();
  destroy_the_loop_under_a_dialed_connection(Doing::NOTHING);
}

TEST(DialLoop, DestroyingTheLoopEndsAPausedDialedConnection) {
  NEEDS_A_LOOP();
  destroy_the_loop_under_a_dialed_connection(Doing::HOLDING);
}

TEST(DialLoop, DestroyingTheLoopEndsADialedConnectionWithAWriteHeld) {
  NEEDS_A_LOOP();
  destroy_the_loop_under_a_dialed_connection(Doing::WRITING);
}

TEST(DialLoop, AConnectionWhoseTimerCannotStartIsEnded) {
  NEEDS_A_LOOP();
  ends_when_its_timer_cannot_start(false);
}

TEST(DialLoop, ATimerThatCannotStartInsideACallbackEndsTheConnection) {
  NEEDS_A_LOOP();
  ends_when_its_timer_cannot_start(true);
}

TEST(DialLoop, DestroyingTheLoopEndsAConnectionWithADeadline) {
  NEEDS_A_LOOP();
  Loop loop;
  // A listener nothing accepts from: the connection is complete in its
  // backlog, and stays open.
  GCU_Socket * listener = nullptr;
  ASSERT_EQ(gcu_socket_create(&listener, GCU_SOCKET_IPV4, GCU_SOCKET_STREAM,
                nullptr),
      GCU_SOCKET_OK);
  GCU_Socket_Address at = address("127.0.0.1");
  ASSERT_EQ(gcu_socket_bind(listener, &at), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_listen(listener, 4), GCU_SOCKET_OK);
  ASSERT_EQ(gcu_socket_local_address(listener, &at), GCU_SOCKET_OK);
  Client c;
  {
    Dialer dialer(loop);
    ASSERT_EQ(dialer.dial(c, at), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
  }
  ASSERT_EQ(gnio_conn_set_deadline(c.conn,
                gnio_clock_monotonic_ms(gnio_clock_system()) + 60000),
      GNIO_OK);
  loop.destroy();
  EXPECT_NE(c.ended, GNIO_END_OPEN);
  if (c.ended == GNIO_END_OPEN) {
    c.conn = nullptr; // its transport is gone
  }
  c.destroy();
  (void)gcu_socket_close(listener);
}

// A dial that cannot be timed is refused by the call: nothing is told later,
// and nothing is left.
TEST(DialLoop, ADialWhoseTimerCannotStartIsRefusedByTheCall) {
  NEEDS_A_LOOP();
  loopfx::LoopMemory memory;
  Loop loop(&memory.a);
  Dialer dialer(loop);
  Client c;
  memory.exhaust(loop);
  EXPECT_EQ(dialer.dial(c, address("127.0.0.1", 9)), GNIO_ERR_OOM);
  EXPECT_EQ(c.dial, nullptr);
  EXPECT_EQ(c.calls, 0);
  EXPECT_EQ(gnio_dialer_outstanding(dialer.d), 0u);
  EXPECT_EQ(dialer.dial(c, "localhost", 9), GNIO_ERR_OOM);
  EXPECT_EQ(c.dial, nullptr);
  EXPECT_EQ(c.calls, 0);
  memory.restore(loop);
  EXPECT_TRUE(
      loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
  EXPECT_EQ(c.calls, 0);
  if (gnio_dialer_outstanding(dialer.d)) {
    dialer.d = nullptr; // leaked: it cannot be destroyed
  }
}

namespace {

// A name server that answers nothing until it is let.
struct HeldNames {
  std::atomic<int> entered{0};
  // Wait, without the loop, for a lookup to be in the query.
  bool one_is_in() {
    for (int i = 0; i < 2000 && !entered; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return entered > 0;
  }
  std::mutex m;
  std::condition_variable cv;
  bool open = false;
  void let() {
    std::lock_guard<std::mutex> lock(m);
    open = true;
    cv.notify_all();
  }
};

GCU_Resolver_Result held_query(void * data, const char *, GCU_Socket_Family,
    GCU_Socket_Type, GCU_Socket_Address *, size_t, size_t * count,
    int * error, int * os_error) {
  HeldNames * h = static_cast<HeldNames *>(data);
  h->entered++;
  std::unique_lock<std::mutex> lock(h->m);
  h->cv.wait(lock, [h] { return h->open; });
  *count = 0;
  *error = 0;
  *os_error = 0;
  return GCU_RESOLVER_NOT_FOUND;
}

GNIO_Result full_start(void *, GNIO_Lookup *, GCU_Loop *, const char *, size_t,
    uint16_t) {
  return GNIO_ERR_LIMIT;
}

void full_cancel(void *, GNIO_Lookup *) {}

} // namespace

// Each dial by name is two of cutil's lookups, so its default queue would
// refuse the 133rd long before the dialer's own limit.
TEST(DialLoop, TheDialersOwnResolverHoldsEveryLookupItsLimitAllows) {
  NEEDS_A_LOOP();
  HeldNames names;
  GCU_Resolver_Config held;
  gcu_resolver_config_default(&held);
  held.query = held_query;
  held.query_data = &names;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.resolver_config = &held;
  size_t limit = static_cast<size_t>(config.limits.max_dial_lookups);
  std::vector<std::unique_ptr<Client>> clients;
  Loop loop;
  Dialer dialer(loop, &config);
  // Let them answer however the test leaves, so the dialer can be destroyed.
  struct Let {
    HeldNames & names;
    ~Let() {
      names.let();
    }
  } let{names};
  for (size_t i = 0; i < limit; i++) {
    clients.emplace_back(new Client);
    ASSERT_EQ(dialer.dial(*clients.back(), "held.test", 80), GNIO_OK) << i;
  }
  Client over;
  EXPECT_EQ(dialer.dial(over, "held.test", 80), GNIO_ERR_LIMIT);
  GNIO_DialerStats st;
  ASSERT_EQ(gnio_dialer_stats(dialer.d, &st), GNIO_OK);
  EXPECT_EQ(st.refused_lookups, 1u);
}

TEST(DialLoop, AResolversOwnLimitIsCounted) {
  NEEDS_A_LOOP();
  GNIO_Resolver full;
  std::memset(&full, 0, sizeof full);
  full.start = full_start;
  full.cancel = full_cancel;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.resolver = &full;
  Loop loop;
  Dialer dialer(loop, &config);
  Client c;
  EXPECT_EQ(dialer.dial(c, "full.test", 80), GNIO_ERR_LIMIT);
  GNIO_DialerStats st;
  ASSERT_EQ(gnio_dialer_stats(dialer.d, &st), GNIO_OK);
  EXPECT_EQ(st.refused_lookups, 1u);
  EXPECT_EQ(st.lookups_in_flight, 0u);
}

namespace {

// A name of two addresses: the broadcast address, which no stream reaches
// and no source serves, then this host.
GCU_Resolver_Result two_addresses(void * data, const char *,
    GCU_Socket_Family family, GCU_Socket_Type,
    GCU_Socket_Address * addresses, size_t capacity, size_t * count,
    int * error, int * os_error) {
  uint16_t port = *static_cast<uint16_t *>(data);
  *count = 0;
  *error = 0;
  *os_error = 0;
  if (family != GCU_SOCKET_IPV4 || capacity < 2) {
    return GCU_RESOLVER_NOT_FOUND;
  }
  addresses[0] = address("255.255.255.255", port);
  addresses[1] = address("127.0.0.1", port);
  *count = 2;
  return GCU_RESOLVER_OK;
}

} // namespace

// RFC 6724, rule 1, with the system's own sources: an address nothing can
// send to goes after one that can be sent to, so it is never attempted. The
// policy table puts that address first where the sources are not known.
TEST(DialLoop, AnAddressWithNoSourceIsTriedLast) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  GCU_Resolver_Config two;
  gcu_resolver_config_default(&two);
  two.query = two_addresses;
  two.query_data = &port;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.resolver_config = &two;
  GNIO_AddressPolicy table[16];
  size_t rows = gnio_address_policy_default(table, 15);
  ASSERT_LT(rows, 16u);
  table[rows].prefix.address = address("255.255.255.255", 0);
  table[rows].prefix.bits = 32;
  table[rows].precedence = 100;
  table[rows].label = 4;
  config.policy = table;
  config.policy_count = rows + 1;
#ifdef _WIN32
  // The test rests on the system having no source for the broadcast address.
  // Windows has none for a socket without SO_BROADCAST: connect() fails with
  // WSAEACCES. Wine lets the connect through, so there the address cannot be
  // one without a source.
  GCU_Socket_Address broadcast = address("255.255.255.255", 9);
  GCU_Socket_Source source;
  ASSERT_EQ(gcu_socket_source_addresses(&broadcast, 1, &source), GCU_SOCKET_OK);
  if (source.available && GetProcAddress(GetModuleHandleA("ntdll.dll"),
                              "wine_get_version")) {
    GTEST_SKIP() << "Wine connects a datagram socket to the broadcast address "
                    "without SO_BROADCAST, which Windows refuses";
  }
#endif
  Dialer dialer(loop, &config);
  Client c;
  ASSERT_EQ(dialer.dial(c, "two.test", port), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  ASSERT_EQ(c.result, GNIO_OK) << c.report.failure;
  EXPECT_EQ(c.report.attempts, 1u);
  c.destroy();
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
}

namespace {

// The system resolver with one thread and room for two lookups to wait, its
// name server held.
struct NarrowResolver {
  HeldNames & names;
  GCU_Resolver_Config config;
  GNIO_Resolver resolver;
  GNIO_DialerConfig dialer;
  explicit NarrowResolver(HeldNames & held) : names(held) {
    names.open = false;
    names.entered = 0;
    gcu_resolver_config_default(&config);
    config.query = held_query;
    config.query_data = &names;
    config.max_running = 1;
    config.max_queued = 2;
    EXPECT_EQ(gnio_resolver_system(nullptr, &config, &resolver), GNIO_OK);
    gnio_dialer_config_default(&dialer);
    dialer.resolver = &resolver;
    dialer.own_resolver = true;
  }
  ~NarrowResolver() {
    names.let();
  }
};

// Lets the name server answer however the test leaves, so that the dialer,
// declared before this, can be destroyed.
struct LetGo {
  HeldNames & names;
  ~LetGo() {
    names.let();
  }
};

} // namespace

// A canceled dial's lookups leave the resolver's queue to the dials after it.
TEST(DialLoop, ACanceledDialGivesUpItsPlaceInTheResolver) {
  NEEDS_A_LOOP();
  // Static: a query canceled out of the resolver may outlive the test.
  static HeldNames names;
  NarrowResolver narrow(names);
  Loop loop;
  Dialer dialer(loop, &narrow.dialer);
  LetGo let{narrow.names};
  Client first;
  Client second;
  ASSERT_EQ(dialer.dial(first, "first.test", 80), GNIO_OK);
  ASSERT_TRUE(narrow.names.one_is_in());
  ASSERT_EQ(gnio_dial_cancel(first.dial), GNIO_OK);
  EXPECT_EQ(dialer.dial(second, "second.test", 80), GNIO_OK);
  narrow.names.let();
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
}

// A dial whose second lookup cannot start gives back the first.
TEST(DialLoop, ADialWhoseSecondLookupCannotStartLeavesNoneBehind) {
  NEEDS_A_LOOP();
  // Static: a query canceled out of the resolver may outlive the test.
  static HeldNames names;
  NarrowResolver narrow(names);
  Loop loop;
  Dialer dialer(loop, &narrow.dialer);
  LetGo let{narrow.names};
  Client first;
  Client refused;
  Client after;
  ASSERT_EQ(dialer.dial(first, "first.test", 80), GNIO_OK);
  ASSERT_TRUE(narrow.names.one_is_in());
  // One lookup waits for the first dial: room for one more, and not two.
  ASSERT_EQ(dialer.dial(refused, "refused.test", 80), GNIO_ERR_LIMIT);
  ASSERT_EQ(gnio_dial_cancel(first.dial), GNIO_OK);
  EXPECT_EQ(dialer.dial(after, "after.test", 80), GNIO_OK);
  if (!after.dial) {
    // The lookup left behind would be answered into memory already freed: the
    // loop is not run again, and is leaked with the dialer.
    dialer.d = nullptr;
    loop.gcu = nullptr;
    return;
  }
  narrow.names.let();
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
}

namespace {

// An allocator that keeps what is freed, overwritten, so that what reads it
// reads nonsense.
struct Poisoned {
  GNIO_Allocator a;
  std::vector<void *> freed;
  Poisoned() {
    a = *gnio_allocator_default();
    a.ctx = this;
    a.malloc_fn = [](void *, size_t n) -> void * {
      size_t * p = static_cast<size_t *>(std::malloc(n + 16));
      if (!p) {
        return nullptr;
      }
      *p = n;
      return reinterpret_cast<char *>(p) + 16;
    };
    a.free_fn = [](void * ctx, void * memory) {
      if (memory) {
        size_t n = *reinterpret_cast<size_t *>(
            static_cast<char *>(memory) - 16);
        std::memset(memory, 0xA5, n);
        static_cast<Poisoned *>(ctx)->freed.push_back(memory);
      }
    };
    a.calloc_fn = [](void * ctx, size_t n, size_t size) -> void * {
      Poisoned * self = static_cast<Poisoned *>(ctx);
      void * p = self->a.malloc_fn(ctx, n * size);
      if (p) {
        std::memset(p, 0, n * size);
      }
      return p;
    };
    a.realloc_fn = [](void * ctx, void * memory, size_t n) -> void * {
      Poisoned * self = static_cast<Poisoned *>(ctx);
      void * p = self->a.malloc_fn(ctx, n);
      if (p && memory) {
        size_t had = *reinterpret_cast<size_t *>(
            static_cast<char *>(memory) - 16);
        std::memcpy(p, memory, had < n ? had : n);
        self->a.free_fn(ctx, memory);
      }
      return p;
    };
  }
  ~Poisoned() {
    for (void * p : freed) {
      std::free(static_cast<char *>(p) - 16);
    }
  }
};

} // namespace

// on_open runs before on_dialed: a protocol may be done with its connection
// there, and on_dialed still has one to look at.
TEST(DialLoop, OnOpenMayDestroyTheConnection) {
  NEEDS_A_LOOP();
  struct Seen {
    int calls = 0;
    GNIO_EndReason reason = GNIO_END_OPEN;
  } seen;
  Poisoned memory;
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.allocator = &memory.a;
  Dialer dialer(loop, &config);
  GNIO_DialOptions o;
  std::memset(&o, 0, sizeof o);
  o.handler.on_data = [](GNIO_Conn *, void *, const uint8_t *, size_t) {};
  o.handler.on_open = [](GNIO_Conn * conn, void *) {
    gnio_conn_destroy(conn);
  };
  o.user = &seen;
  o.on_dialed = [](void * user, GNIO_Dial *, GNIO_Result, GNIO_Conn * conn,
                    const GNIO_DialReport *) {
    Seen * s = static_cast<Seen *>(user);
    s->calls++;
    if (conn) {
      s->reason = gnio_conn_end_reason(conn);
    }
  };
  GCU_Socket_Address at = address("127.0.0.1", port);
  ASSERT_EQ(gnio_dial_address(dialer.d, loop.gcu, &at, 1, &o, nullptr),
      GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return seen.calls; }));
  EXPECT_EQ(seen.reason, GNIO_END_LOCAL);
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(dialer.d); }));
}

namespace {

// Refuses one allocation, the `fail`th from 0, and counts what is live.
struct FailsOne {
  GNIO_Allocator a;
  long fail = -1;
  std::atomic<long> made{0};
  std::atomic<long> live{0};
  bool take() {
    return made++ != fail;
  }
  FailsOne() {
    a = *gnio_allocator_default();
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) -> void * {
      FailsOne * f = static_cast<FailsOne *>(ctx);
      if (!f->take()) {
        return nullptr;
      }
      f->live++;
      return std::malloc(n ? n : 1);
    };
    a.calloc_fn = [](void * ctx, size_t n, size_t size) -> void * {
      FailsOne * f = static_cast<FailsOne *>(ctx);
      if (!f->take()) {
        return nullptr;
      }
      f->live++;
      return std::calloc(n ? n : 1, size ? size : 1);
    };
    a.realloc_fn = [](void * ctx, void * p, size_t n) -> void * {
      FailsOne * f = static_cast<FailsOne *>(ctx);
      if (!f->take()) {
        return nullptr;
      }
      if (!p) {
        f->live++;
      }
      return std::realloc(p, n ? n : 1);
    };
    a.free_fn = [](void * ctx, void * p) {
      if (p) {
        static_cast<FailsOne *>(ctx)->live--;
        std::free(p);
      }
    };
  }
};

} // namespace

// Refuses the buffers of a connection held this many bytes.
const size_t HOLD = 12347;
void * no_buffers(void *, size_t n) {
  return n == HOLD ? nullptr : std::malloc(n ? n : 1);
}

// Dials with no memory for the connection's buffers, and leaves the process:
// 0 when the dial said so.
void dial_without_buffers() {
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  GNIO_Allocator memory{nullptr, no_buffers,
      [](void *, size_t n, size_t z) { return std::calloc(n, z); },
      [](void *, void * p, size_t n) { return std::realloc(p, n); },
      [](void *, void * p) { std::free(p); }};
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.allocator = &memory;
  config.limits.hold_bytes = HOLD;
  GNIO_Dialer * d = nullptr;
  if (gnio_dialer_create(&config, &d) != GNIO_OK) {
    std::_Exit(2);
  }
  Client c;
  GNIO_DialOptions o = c.options();
  GCU_Socket_Address at = address("127.0.0.1", port);
  if (gnio_dial_address(d, loop.gcu, &at, 1, &o, &c.dial) != GNIO_OK) {
    std::_Exit(3);
  }
  bool told = loop.until([&] { return c.calls; });
  std::_Exit(told && c.result == GNIO_ERR_OOM ? 0 : 1);
}

TEST(DialLoop, AConnectionWithNoMemoryForItsBuffersIsNotHandedOver) {
  NEEDS_A_LOOP();
  // In a process of its own: a connection handed over without them crashes.
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(dial_without_buffers(), ::testing::ExitedWithCode(0), "");
}

// Every allocation of a dial and its connection, refused in turn: the dial
// says no memory, or the connection it gives works or has ended, and nothing
// is left allocated.
TEST(DialLoop, EveryAllocationMayFail) {
  NEEDS_A_LOOP();
  for (const bool by_name : {false, true}) {
    bool reached_the_end = false;
    for (long n = 0; n < 200 && !reached_the_end; n++) {
      SCOPED_TRACE((by_name ? "by name " : "by address ") + std::to_string(n));
      Loop loop;
      EchoServer server(loop);
      uint16_t port = server.listen("127.0.0.1");
      ASSERT_NE(port, 0);
      FailsOne memory;
      memory.fail = n;
      {
        GNIO_DialerConfig config;
        gnio_dialer_config_default(&config);
        config.allocator = &memory.a;
        GNIO_Dialer * d = nullptr;
        GNIO_Result made = gnio_dialer_create(&config, &d);
        if (made != GNIO_OK) {
          ASSERT_EQ(made, GNIO_ERR_OOM);
        } else {
          Client c;
          GNIO_DialOptions o = c.options();
          GCU_Socket_Address at = address("127.0.0.1", port);
          GNIO_Result r = by_name
              ? gnio_dial_name(d, loop.gcu, "localhost", 9, port, &o, &c.dial)
              : gnio_dial_address(d, loop.gcu, &at, 1, &o, &c.dial);
          if (r != GNIO_OK) {
            EXPECT_EQ(r, GNIO_ERR_OOM);
          } else {
            ASSERT_TRUE(loop.until([&] { return c.calls; }));
            if (c.result != GNIO_OK) {
              EXPECT_EQ(c.result, GNIO_ERR_OOM) << c.report.failure;
            } else {
              GNIO_Result sent = c.send("x");
              if (sent == GNIO_OK) {
                EXPECT_TRUE(loop.until([&] {
                  return !c.read.empty() || c.ended != GNIO_END_OPEN;
                }));
              } else if (c.ended == GNIO_END_OPEN) {
                EXPECT_EQ(sent, GNIO_ERR_OOM);
              }
            }
          }
          c.destroy();
          EXPECT_TRUE(loop.until([&] {
            if (gnio_dialer_destroy(d, nullptr) != GNIO_OK) {
              return false;
            }
            d = nullptr;
            return true;
          }));
        }
      }
      reached_the_end = memory.made <= n;
      // A connection's socket is released on a later turn of the loop.
      EXPECT_TRUE(loop.until([&] { return memory.live == 0; }))
          << memory.live;
      if (::testing::Test::HasFailure()) {
        return;
      }
    }
    EXPECT_TRUE(reached_the_end);
  }
}

// A dialer whose canceled dials' lookups are still in its name server is
// destroyed without waiting for them.
TEST(DialLoop, TheDialersResolverIsDestroyedWithLookupsInIt) {
  NEEDS_A_LOOP();
  // Static: the queries outlive the dialer.
  static HeldNames names;
  names.open = false;
  names.entered = 0;
  GCU_Resolver_Config held;
  gcu_resolver_config_default(&held);
  held.query = held_query;
  held.query_data = &names;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.resolver_config = &held;
  FailsOne memory;
  config.allocator = &memory.a;
  Loop loop;
  GNIO_Dialer * d = nullptr;
  ASSERT_EQ(gnio_dialer_create(&config, &d), GNIO_OK);
  LetGo let{names};
  Client c[3];
  for (Client & one : c) {
    GNIO_DialOptions o = one.options();
    ASSERT_EQ(gnio_dial_name(d, loop.gcu, "held.test", 9, 80, &o, &one.dial),
        GNIO_OK);
  }
  ASSERT_TRUE(names.one_is_in());
  for (Client & one : c) {
    ASSERT_EQ(gnio_dial_cancel(one.dial), GNIO_OK);
  }
  // Their timers go on the loop's next turns; their lookups are gone at once.
  EXPECT_TRUE(loop.until([&] { return !gnio_dialer_outstanding(d); }));
  EXPECT_EQ(gnio_dialer_destroy(d, nullptr), GNIO_OK);
  EXPECT_EQ(memory.live, 0);
  names.let();
  for (int i = 0; i < 10; i++) {
    (void)gcu_loop_run_once(loop.gcu, 1);
  }
  for (const Client & one : c) {
    EXPECT_EQ(one.calls, 0);
  }
}

namespace {

struct Answering {
  GCU_Resolver_Result result;
  int error;
};

GCU_Resolver_Result failing_query(void * data, const char *,
    GCU_Socket_Family, GCU_Socket_Type, GCU_Socket_Address *, size_t,
    size_t * count, int * error, int * os_error) {
  const Answering * a = static_cast<const Answering *>(data);
  *count = 0;
  *error = a->error;
  *os_error = 0;
  return a->result;
}

} // namespace

// How the system's resolver fails is what the dial says, with the system's
// own number for it.
TEST(DialLoop, TheSystemResolversFailuresAreTold) {
  NEEDS_A_LOOP();
  struct Row {
    Answering answer;
    GNIO_Result result;
    GNIO_DialFailure failure;
  } rows[] = {
    {{GCU_RESOLVER_NOT_FOUND, 0}, GNIO_ERR_IO, GNIO_DIAL_NOT_FOUND},
    {{GCU_RESOLVER_TRY_AGAIN, 1234}, GNIO_ERR_IO, GNIO_DIAL_TRY_AGAIN},
    {{GCU_RESOLVER_ERR_OS, 1234}, GNIO_ERR_IO, GNIO_DIAL_RESOLVER},
    {{GCU_RESOLVER_ERR_OOM, 0}, GNIO_ERR_OOM, GNIO_DIAL_NONE},
  };
  for (const Row & row : rows) {
    SCOPED_TRACE(row.answer.result);
    Answering answer = row.answer;
    GCU_Resolver_Config config_;
    gcu_resolver_config_default(&config_);
    config_.query = failing_query;
    config_.query_data = &answer;
    GNIO_DialerConfig config;
    gnio_dialer_config_default(&config);
    config.resolver_config = &config_;
    Loop loop;
    Dialer dialer(loop, &config);
    Client c;
    ASSERT_EQ(dialer.dial(c, "failing.test", 80), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    EXPECT_EQ(c.result, row.result);
    EXPECT_EQ(c.report.failure, row.failure);
    EXPECT_EQ(c.report.os_error, row.answer.error);
  }
}

TEST(DialLoop, APortWithNoListenerIsRefused) {
  NEEDS_A_LOOP();
  Loop loop;
  Dialer dialer(loop);
  Client c;
  ClosedPort closed;
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", closed.port)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  EXPECT_EQ(c.result, GNIO_ERR_IO);
  EXPECT_EQ(c.report.failure, GNIO_DIAL_REFUSED);
  EXPECT_EQ(c.report.os_error, E_REFUSED);
  EXPECT_EQ(c.conn, nullptr);
}

#ifdef _WIN32
TEST(DialLoop, ASocketTheHostWillNotGiveIsALocalFailure) {
  GTEST_SKIP() << "no limit on descriptors (RLIMIT_NOFILE) to run out of sockets";
}
#else
// With every descriptor spent there is no socket to connect: the dial says it
// was this host, and why, not that the address could not be reached.
TEST(DialLoop, ASocketTheHostWillNotGiveIsALocalFailure) {
  NEEDS_A_LOOP();
  Loop loop;
  Dialer dialer(loop);
  Client c;
  struct Limit {
    rlimit before{};
    bool held = false;
    ~Limit() {
      if (held) {
        (void)setrlimit(RLIMIT_NOFILE, &before);
      }
    }
  } limit;
  ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &limit.before), 0);
  ASSERT_EQ(dialer.dial(c, address("127.0.0.1", 9)), GNIO_OK);
  rlimit none = limit.before;
  none.rlim_cur = 0; // no new descriptor; the open ones stay
  ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &none), 0);
  limit.held = true;
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  EXPECT_EQ(c.result, GNIO_ERR_IO);
  EXPECT_EQ(c.report.failure, GNIO_DIAL_LOCAL);
  EXPECT_EQ(c.report.os_error, EMFILE);
  EXPECT_STREQ(gnio_dial_failure_string(c.report.failure), "local");
}
#endif

// A connect() that fails before it has begun carries its error too.
TEST(DialLoop, AConnectThatFailsAtOnceSaysWhy) {
  NEEDS_A_LOOP();
  Loop loop;
  Dialer dialer(loop);
  Client c;
  // TCP to the limited broadcast address is refused inside connect().
  ASSERT_EQ(dialer.dial(c, address("255.255.255.255", 9)), GNIO_OK);
  ASSERT_TRUE(loop.until([&] { return c.calls; }));
  EXPECT_EQ(c.report.failure, GNIO_DIAL_UNREACHABLE);
#ifdef _WIN32
  EXPECT_NE(c.report.os_error, 0); // which one is Winsock's to say
#else
  EXPECT_EQ(c.report.os_error, ENETUNREACH);
#endif
}

TEST(DialLoop, ADialThroughSocketsNeedsALoop) {
  NEEDS_A_LOOP();
  Loop loop;
  Dialer dialer(loop);
  Client c;
  GNIO_DialOptions o = c.options();
  GCU_Socket_Address a = address("127.0.0.1", 9);
  EXPECT_EQ(gnio_dial_address(dialer.d, nullptr, &a, 1, &o, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_dial_name(dialer.d, nullptr, "localhost", 9, 9, &o, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_dialer_outstanding(dialer.d), 0u);
}

TEST(DialLoop, LoserSocketClosesOnlyAfterItsCompletion) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  Dialer dialer(loop);
  struct Seen {
    int closes = 0;
    int pending = 0;
  } seen;
  GNIO_SystemConnector * connector = gnio_dialer_system_connector(dialer.d);
  ASSERT_NE(connector, nullptr);
  connector->hook_ctx = &seen;
  connector->close_socket = [](void * ctx, GCU_Socket * socket,
                                const GCU_Loop_Op * op) {
    Seen * s = static_cast<Seen *>(ctx);
    s->closes++;
    s->pending += gcu_loop_op_is_pending(op);
    (void)gcu_socket_close(socket);
  };
  Client c;
#ifdef _WIN32
  // Windows may have finished a loopback connect before a cancel reaches it
  // (CancelIoEx: the operation can still complete normally), and the socket is
  // then the connection's, not the connector's to close. So dial where nothing
  // answers: 192.0.2.0/24 is reserved for documentation (RFC 5737).
  const GCU_Socket_Address to = address("192.0.2.1", 9);
#else
  const GCU_Socket_Address to = address("127.0.0.1", port);
#endif
  ASSERT_EQ(dialer.dial(c, to), GNIO_OK);
  // Cancel with the connect in flight.
  ASSERT_TRUE(loop.until([&] {
    GNIO_DialerStats st;
    (void)gnio_dialer_stats(dialer.d, &st);
    return st.attempts == 1;
  }));
#ifdef _WIN32
  if (c.calls) {
    GTEST_SKIP() << "no connect could be left in flight: this host refused the "
                    "documentation address at once";
  }
#endif
  ASSERT_EQ(c.calls, 0);
  ASSERT_EQ(gnio_dial_cancel(c.dial), GNIO_OK);
  ASSERT_TRUE(loop.until(
      [&] { return !gnio_dialer_outstanding(dialer.d); }));
  EXPECT_EQ(seen.closes, 1);
  EXPECT_EQ(seen.pending, 0);
  EXPECT_EQ(c.calls, 0);
}

TEST(DialLoop, AServerWaitsForADialerThatHoldsItsBudget) {
  NEEDS_A_LOOP();
  Loop loop;
  EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  GNIO_Server * other = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &other), GNIO_OK);
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.budget = gnio_server_budget(other);
  Client c;
  {
    Dialer dialer(loop, &config);
    size_t held = 0;
    EXPECT_EQ(gnio_server_destroy(other, &held), GNIO_ERR_REFUSED);
    EXPECT_GE(held, 1u);
    ASSERT_EQ(dialer.dial(c, address("127.0.0.1", port)), GNIO_OK);
    ASSERT_TRUE(loop.until([&] { return c.calls; }));
    ASSERT_EQ(c.result, GNIO_OK);
  }
  // The dialer is gone; its connection still holds the budget.
  EXPECT_EQ(gnio_server_destroy(other, nullptr), GNIO_ERR_REFUSED);
  c.destroy();
  // Its socket is released on a later turn of the loop.
  EXPECT_TRUE(loop.until(
      [&] { return gnio_server_destroy(other, nullptr) == GNIO_OK; }));
}

TEST(DialLoop, AServerWithNoDialerOnItsBudgetIsDestroyed) {
  GNIO_Server * other = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &other), GNIO_OK);
  NEEDS_A_LOOP();
  Loop loop;
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  config.budget = gnio_server_budget(other);
  { Dialer dialer(loop, &config); }
  EXPECT_EQ(gnio_server_destroy(other, nullptr), GNIO_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
