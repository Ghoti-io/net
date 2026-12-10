/**
 * @file
 *
 * The server over real sockets on the loopback interface: the hand-off to
 * the least-loaded loop, the caps, the accept backoff, PROXY listeners,
 * adopted listeners, the staged close, stop and destroy.
 *
 * The loops are run by threads of the test's own, so that a test that fails
 * (a connection that never ends, say) still tears down: destroying a loop
 * cancels everything on it, and the server gets its caps and counts back.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifdef _WIN32
// Before anything that includes windows.h.
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <gtest/gtest.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/net.h>

#include "../../src/server/server_internal.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
// TODO(windows): the client side below is Winsock's spelling of the same
// calls; run under wine, not on a Windows machine.
typedef SOCKET ClientSocket;
#define CLIENT_INVALID INVALID_SOCKET
static void client_close(ClientSocket s) {
  closesocket(s);
}
static int client_poll(struct pollfd * p, int ms) {
  return WSAPoll(p, 1, ms);
}
static bool client_reset_error() {
  int e = WSAGetLastError();
  return e == WSAECONNRESET || e == WSAECONNABORTED;
}
static bool client_connect_reset_error() {
  int e = WSAGetLastError();
  return e == WSAECONNRESET || e == WSAECONNREFUSED || e == WSAECONNABORTED;
}
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int ClientSocket;
#define CLIENT_INVALID (-1)
static void client_close(ClientSocket s) {
  close(s);
}
static int client_poll(struct pollfd * p, int ms) {
  return poll(p, 1, ms);
}
static bool client_reset_error() {
  return errno == ECONNRESET || errno == ECONNABORTED || errno == EPIPE;
}
static bool client_connect_reset_error() {
  return errno == ECONNRESET || errno == ECONNREFUSED || errno == ECONNABORTED;
}
#endif

using namespace std::chrono_literals;

namespace {

/* ---- Waiting ---------------------------------------------------------------- */

// Wait for a condition that a loop thread will make true, without a
// notification to wait on (the server's counts).
bool eventually(const std::function<bool()> & pred,
    std::chrono::milliseconds limit = 5000ms) {
  auto until = std::chrono::steady_clock::now() + limit;
  while (!pred()) {
    if (std::chrono::steady_clock::now() > until) {
      return false;
    }
    std::this_thread::sleep_for(2ms);
  }
  return true;
}

GNIO_ServerStats stats_of(GNIO_Server * s) {
  GNIO_ServerStats st;
  EXPECT_EQ(gnio_server_stats(s, &st), GNIO_OK);
  return st;
}

GCU_Socket_Address addr(const char * text, uint16_t port = 0) {
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_parse(&a, text, port), GCU_SOCKET_OK) << text;
  return a;
}

GNIO_AddressPrefix prefix(const char * text, unsigned bits) {
  GNIO_AddressPrefix p;
  p.address = addr(text);
  p.bits = bits;
  return p;
}

/* ---- A client: blocking sockets with a timeout on each read ------------------ */

enum class Got { DATA, END, RESET, TIMEOUT };

struct Client {
  ClientSocket fd = CLIENT_INVALID;
  // The last connect failed because the server reset the connection (or
  // refused it): a server that resets at accept can do so before a blocking
  // connect has returned, and the client then sees the reset there.
  bool connect_reset = false;

  Client() = default;
  Client(const Client &) = delete;
  ~Client() {
    if (fd != CLIENT_INVALID) {
      client_close(fd);
    }
  }

  bool open(int family) {
    fd = socket(family, SOCK_STREAM, 0);
    return fd != CLIENT_INVALID;
  }

  bool connect_to(const GCU_Socket_Address & a) {
    if (fd == CLIENT_INVALID && !open(AF_INET)) {
      return false;
    }
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(a.port);
    std::memcpy(&sin.sin_addr, a.bytes, 4);
    connect_reset = false;
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin)
        == 0) {
      return true;
    }
    connect_reset = client_connect_reset_error();
    return false;
  }

  bool send_text(const std::string & text) {
    return send(fd, text.data(), static_cast<int>(text.size()), 0)
        == static_cast<int>(text.size());
  }

  void shut_write() {
#ifdef _WIN32
    shutdown(fd, SD_SEND);
#else
    shutdown(fd, SHUT_WR);
#endif
  }

  Got read(std::string & out, int ms = 5000) {
    struct pollfd p;
    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    if (client_poll(&p, ms) <= 0) {
      return Got::TIMEOUT;
    }
    char buf[4096];
    int n = static_cast<int>(recv(fd, buf, sizeof buf, 0));
    if (n > 0) {
      out.append(buf, static_cast<size_t>(n));
      return Got::DATA;
    }
    if (n == 0) {
      return Got::END;
    }
    return client_reset_error() ? Got::RESET : Got::TIMEOUT;
  }

  // Read until @p want bytes have come, or anything else happens.
  Got read_exactly(std::string & out, size_t want, int ms = 5000) {
    while (out.size() < want) {
      Got g = read(out, ms);
      if (g != Got::DATA) {
        return g;
      }
    }
    return Got::DATA;
  }

  // Read until the end of the stream, a reset or a timeout.
  Got read_to_end(std::string & out, int ms = 5000) {
    for (;;) {
      Got g = read(out, ms);
      if (g != Got::DATA) {
        return g;
      }
    }
  }
};

/* ---- A loop run by a thread of the test's -------------------------------------- */

struct TestLoop {
  GNIO_Server * server = nullptr;
  GCU_Loop * gcu = nullptr;
  GNIO_Loop * loop = nullptr;
  std::thread th;
  GCU_Loop_Op stop_op;
  std::mutex m;
  std::condition_variable cv;
  bool ready = false;
  bool release = false; // an idle loop: destroy it now
  bool running = true;
  bool gated = false;     // a running loop that waits for open_gate() first
  bool gate_open = false;

  void start(GNIO_Server * s, bool run) {
    server = s;
    running = run;
    th = std::thread([this] {
      GCU_Loop * g = nullptr;
      GNIO_Loop * l = nullptr;
      if (gcu_loop_create(&g, nullptr) == GCU_LOOP_OK) {
        gcu = g;
        if (gnio_server_attach_loop(server, g, &l) == GNIO_OK) {
          loop = l;
        }
      }
      {
        std::lock_guard<std::mutex> lk(m);
        ready = true;
      }
      cv.notify_all();
      if (!g) {
        return;
      }
      if (running) {
        if (gated) {
          std::unique_lock<std::mutex> lk(m);
          cv.wait(lk, [this] { return gate_open; });
        }
        (void)gcu_loop_run(g);
      } else {
        std::unique_lock<std::mutex> lk(m);
        cv.wait(lk, [this] { return release; });
      }
      (void)gcu_loop_destroy(g);
    });
    std::unique_lock<std::mutex> lk(m);
    cv.wait(lk, [this] { return ready; });
  }

  // Let a gated loop run what was posted to it meanwhile.
  void open_gate() {
    {
      std::lock_guard<std::mutex> lk(m);
      gate_open = true;
    }
    cv.notify_all();
  }

  // Stop (or, for an idle loop, release) the thread, destroy the loop on
  // it, and detach.
  void finish() {
    end();
    if (loop) {
      EXPECT_EQ(gnio_server_detach_loop(loop), GNIO_OK);
      loop = nullptr;
    }
  }

  // Stop (or release) the thread and destroy the loop, still attached.
  void end() {
    if (!th.joinable()) {
      return;
    }
    if (running) {
      open_gate();
      gcu_loop_op_init(&stop_op, [](GCU_Loop_Op *, void * ud) {
        (void)gcu_loop_stop(static_cast<TestLoop *>(ud)->gcu);
      }, this);
      EXPECT_EQ(gcu_loop_post(gcu, &stop_op), GCU_LOOP_OK);
    } else {
      {
        std::lock_guard<std::mutex> lk(m);
        release = true;
      }
      cv.notify_all();
    }
    th.join();
  }

  // Run @p fn on the loop's thread, and wait for it.
  void on_thread(std::function<void()> fn) {
    struct Rec {
      GCU_Loop_Op op;
      std::function<void()> fn;
      std::mutex m;
      std::condition_variable cv;
      bool done = false;
    } rec;
    rec.fn = std::move(fn);
    gcu_loop_op_init(&rec.op, [](GCU_Loop_Op *, void * ud) {
      Rec * r = static_cast<Rec *>(ud);
      r->fn();
      {
        std::lock_guard<std::mutex> lk(r->m);
        r->done = true;
      }
      r->cv.notify_all();
    }, &rec);
    ASSERT_EQ(gcu_loop_post(gcu, &rec.op), GCU_LOOP_OK);
    std::unique_lock<std::mutex> lk(rec.m);
    rec.cv.wait(lk, [&] { return rec.done; });
  }
};

/* ---- The protocol: echo, with what each test asks of it ----------------------- */

struct Fixture;

struct Peer {
  Fixture * f = nullptr;
  GNIO_Conn * conn = nullptr;
  GNIO_ConnInfo info;
  GNIO_EndReason end = GNIO_END_OPEN; // (Fixture::m)
  // Written on a loop's thread and read on the test's.
  std::atomic<bool> ended{false};
  std::atomic<bool> told_stop{false};
  bool info_from_conn = false; // gnio_conn_info() gave what on_accept was told
  // When the staged close was asked for and when the connection ended
  // (Fixture::m).
  std::chrono::steady_clock::time_point staged_at;
  std::chrono::steady_clock::time_point ended_at;
};

struct Fixture {
  GNIO_Server * s = nullptr;
  std::vector<std::unique_ptr<TestLoop>> loops;
  std::mutex m;
  std::condition_variable cv;
  std::vector<std::unique_ptr<Peer>> peers;
  std::vector<GNIO_ServerEvent> events;
  // When each event was reported, by index.
  std::vector<std::chrono::steady_clock::time_point> event_times;
  bool stopped = false;
  // What the protocol does.
  bool refuse = false;           // on_accept declines
  bool close_on_stop = false;    // on_stop closes the connection
  uint64_t deadline_ms = 0;      // on_open sets a deadline this far ahead
  std::string staged_reply;      // on_data answers this and closes in stages
  uint64_t staged_linger_ms = 5000; // ...with this time bound

  Fixture() = default;
  Fixture(const Fixture &) = delete;

  void make(GNIO_ServerConfig * cfg = nullptr) {
    GNIO_ServerConfig c;
    if (!cfg) {
      gnio_server_config_default(&c);
      cfg = &c;
    }
    cfg->ctx = this;
    cfg->on_event = [](void * ctx, const GNIO_ServerEvent * e) {
      Fixture * f = static_cast<Fixture *>(ctx);
      {
        std::lock_guard<std::mutex> lk(f->m);
        f->events.push_back(*e);
        f->event_times.push_back(std::chrono::steady_clock::now());
      }
      f->cv.notify_all();
    };
    cfg->on_stopped = [](void * ctx) {
      Fixture * f = static_cast<Fixture *>(ctx);
      {
        std::lock_guard<std::mutex> lk(f->m);
        f->stopped = true;
      }
      f->cv.notify_all();
    };
    ASSERT_EQ(gnio_server_create(cfg, &s), GNIO_OK);
  }

  TestLoop * add_loop(bool run = true, bool gated = false) {
    loops.push_back(std::make_unique<TestLoop>());
    loops.back()->gated = gated;
    loops.back()->start(s, run);
    EXPECT_NE(loops.back()->loop, nullptr);
    return loops.back().get();
  }

  GNIO_ListenerConfig listener_config() {
    GNIO_ListenerConfig c;
    std::memset(&c, 0, sizeof c);
    c.name = "test";
    c.on_accept = accept_cb;
    c.ctx = this;
    return c;
  }

  // Listen on 127.0.0.1, port chosen; returns the address.
  GCU_Socket_Address listen(GNIO_ListenerConfig * c = nullptr) {
    GNIO_ListenerConfig d = listener_config();
    if (!c) {
      c = &d;
    }
    GNIO_Listener * l = nullptr;
    GCU_Socket_Address a = addr("127.0.0.1");
    EXPECT_EQ(gnio_server_listen(s, &a, c, &l), GNIO_OK);
    GCU_Socket_Address bound;
    std::memset(&bound, 0, sizeof bound);
    if (l) {
      EXPECT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
    }
    return bound;
  }

  template <class P>
  bool wait(P pred, std::chrono::milliseconds limit = 5000ms) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, limit, pred);
  }

  size_t accepted() {
    std::lock_guard<std::mutex> lk(m);
    return peers.size();
  }

  Peer * peer(size_t i) {
    std::lock_guard<std::mutex> lk(m);
    return i < peers.size() ? peers[i].get() : nullptr;
  }

  bool wait_accepted(size_t n, std::chrono::milliseconds limit = 5000ms) {
    return wait([&] { return peers.size() >= n; }, limit);
  }

  bool wait_ended(size_t i, std::chrono::milliseconds limit = 5000ms) {
    return wait([&] { return i < peers.size() && peers[i]->ended; }, limit);
  }

  ~Fixture() {
    if (!s) {
      return;
    }
    EXPECT_EQ(gnio_server_stop(s, 0), GNIO_OK);
    for (auto & l : loops) {
      l->finish();
    }
    size_t outstanding = 0;
    EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_OK)
        << outstanding << " outstanding";
  }

  static GNIO_Result accept_cb(void * ctx, const GNIO_ConnInfo * info,
      GNIO_ConnHandler * h, void ** conn_ctx) {
    Fixture * f = static_cast<Fixture *>(ctx);
    if (f->refuse) {
      return GNIO_ERR_REFUSED;
    }
    auto p = std::make_unique<Peer>();
    p->f = f;
    p->info = *info;
    *conn_ctx = p.get();
    std::memset(h, 0, sizeof *h);
    h->on_open = [](GNIO_Conn * c, void * ctx) {
      Peer * p = static_cast<Peer *>(ctx);
      p->conn = c;
      const GNIO_ConnInfo * i = gnio_conn_info(c);
      p->info_from_conn = i && i->loop == p->info.loop
          && i->peer.port == p->info.peer.port;
      if (p->f->deadline_ms) {
        (void)gnio_conn_set_deadline(c,
            gnio_conn_now_ms(c) + p->f->deadline_ms);
      }
    };
    h->on_data = [](GNIO_Conn * c, void * ctx, const uint8_t * d, size_t n) {
      Peer * p = static_cast<Peer *>(ctx);
      if (!p->f->staged_reply.empty()) {
        const std::string & r = p->f->staged_reply;
        EXPECT_EQ(gnio_conn_write(c,
                      reinterpret_cast<const uint8_t *>(r.data()), r.size()),
            GNIO_OK);
        {
          std::lock_guard<std::mutex> lk(p->f->m);
          p->staged_at = std::chrono::steady_clock::now();
        }
        (void)gnio_conn_close_staged(c, p->f->staged_linger_ms, 1 << 20);
        return;
      }
      (void)gnio_conn_write(c, d, n);
    };
    h->on_read_eof = [](GNIO_Conn * c, void *) {
      (void)gnio_conn_shutdown_write(c);
    };
    h->on_end = [](GNIO_Conn *, void * ctx, GNIO_EndReason why) {
      Peer * p = static_cast<Peer *>(ctx);
      {
        std::lock_guard<std::mutex> lk(p->f->m);
        p->end = why;
        p->ended_at = std::chrono::steady_clock::now();
        p->ended = true;
      }
      p->f->cv.notify_all();
    };
    h->on_stop = [](GNIO_Conn * c, void * ctx) {
      Peer * p = static_cast<Peer *>(ctx);
      p->told_stop = true;
      if (p->f->close_on_stop) {
        (void)gnio_conn_close(c, GNIO_END_LOCAL);
      }
    };
    {
      std::lock_guard<std::mutex> lk(f->m);
      f->peers.push_back(std::move(p));
    }
    f->cv.notify_all();
    return GNIO_OK;
  }
};

// Connect to a server that is to refuse the connection, send @p text if the
// connect succeeds, and read what comes. RESET when the server reset it,
// whether the connect itself saw the reset or a read did; anything else is
// what was read instead.
Got refused(Client & c, const GCU_Socket_Address & a,
    const std::string & text = "") {
  if (!c.connect_to(a)) {
    return c.connect_reset ? Got::RESET : Got::TIMEOUT;
  }
  if (!text.empty()) {
    (void)c.send_text(text); // may already be refused
  }
  std::string got;
  Got g = c.read_to_end(got);
  return got.empty() ? g : Got::DATA;
}

void expect_echo(Client & c, const std::string & text) {
  ASSERT_TRUE(c.send_text(text));
  std::string got;
  EXPECT_EQ(c.read_exactly(got, text.size()), Got::DATA);
  EXPECT_EQ(got, text);
}

} // namespace

/* ---- Serving ----------------------------------------------------------------- */

TEST(Server, EchoesAndEndsCleanly) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  ASSERT_NE(a.port, 0);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "hello");
  c.shut_write();
  std::string rest;
  EXPECT_EQ(c.read_to_end(rest), Got::END);
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_CLOSED);
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 0; }));
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.accepted, 1u);
  EXPECT_EQ(st.handoffs, 0u);
}

TEST(Server, ReportsWhoTheConnectionIsWith) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "x");
  Peer * p = f.peer(0);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(p->info.peer.family, GCU_SOCKET_IPV4);
  EXPECT_EQ(std::memcmp(p->info.peer.bytes, a.bytes, 4), 0);
  EXPECT_EQ(p->info.local.port, a.port);
  EXPECT_FALSE(p->info.proxied);
  EXPECT_STREQ(p->info.listener_name, "test");
  EXPECT_EQ(p->info.loop, f.loops[0]->loop);
  EXPECT_TRUE(p->info_from_conn);
}

TEST(Server, AProtocolThatDeclinesClosesTheConnection) {
  Fixture f;
  f.make();
  f.add_loop();
  f.refuse = true;
  GCU_Socket_Address a = f.listen();
  Client c;
  EXPECT_EQ(refused(c, a), Got::RESET);
  EXPECT_TRUE(eventually([&] {
    GNIO_ServerStats st = stats_of(f.s);
    return st.refused_by_protocol == 1 && st.connections == 0;
  }));
}

/* ---- The hand-off -------------------------------------------------------------- */

// The second connection goes to the second loop, which is the first to use
// its socket: one the accepting loop had used could not be read there.
TEST(ServerHandOff, TheLeastLoadedLoopTakesTheNextConnection) {
  Fixture f;
  f.make();
  f.add_loop();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  Client c2;
  ASSERT_TRUE(c2.connect_to(a));
  expect_echo(c2, "two");
  ASSERT_EQ(f.accepted(), 2u);
  EXPECT_EQ(f.peer(0)->info.loop, f.loops[0]->loop);
  EXPECT_EQ(f.peer(1)->info.loop, f.loops[1]->loop);
  // With both loaded alike, the next goes to the first again.
  Client c3;
  ASSERT_TRUE(c3.connect_to(a));
  expect_echo(c3, "three");
  EXPECT_EQ(f.peer(2)->info.loop, f.loops[0]->loop);
}

// A hand-off queued to a loop that is destroyed before it runs is cancelled:
// its socket is closed and what it was counted against is returned.
TEST(ServerHandOff, ACancelledHandOffClosesItsSocketAndReturnsItsCap) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 2;
  Fixture f;
  f.make(&cfg);
  f.add_loop();                        // accepts, and takes the first
  TestLoop * idle = f.add_loop(false); // never run
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  Client c2;
  ASSERT_TRUE(c2.connect_to(a));
  ASSERT_TRUE(eventually([&] { return stats_of(f.s).handoffs == 1; }));
  EXPECT_EQ(stats_of(f.s).connections, 2u);
  idle->finish(); // destroys the loop with the hand-off still queued
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.handoffs, 0u);
  EXPECT_EQ(st.connections, 1u);
  std::string got;
  EXPECT_EQ(c2.read_to_end(got), Got::RESET);
  // The cap came back: a second connection from this address is taken.
  Client c3;
  ASSERT_TRUE(c3.connect_to(a));
  expect_echo(c3, "three");
}

// A hand-off that reaches its loop after the server was told to stop is
// refused there: the socket reset, counted, and its cap given back.
TEST(ServerHandOff, AHandOffArrivingAfterTheStopIsRefused) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 2;
  Fixture f;
  f.make(&cfg);
  f.add_loop();                                    // accepts, takes the first
  TestLoop * gated = f.add_loop(true, true);       // runs once let
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  Client c2;
  ASSERT_TRUE(c2.connect_to(a));
  ASSERT_TRUE(eventually([&] { return stats_of(f.s).handoffs == 1; }));
  ASSERT_EQ(gnio_server_stop(f.s, 2000), GNIO_OK);
  gated->open_gate(); // the hand-off arrives, then the loop's stop
  std::string got;
  EXPECT_EQ(c2.read_to_end(got), Got::RESET);
  EXPECT_EQ(got, "");
  // Its cap comes back as its link closes, after the reset.
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }))
      << "the refused hand-off kept its cap";
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.handoffs, 0u);
  EXPECT_EQ(st.refused_stopping, 1u);
  EXPECT_EQ(f.accepted(), 1u) << "the protocol was given the connection";
  c1.shut_write(); // the first ends at its end of stream
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 5000ms));
  EXPECT_EQ(stats_of(f.s).connections, 0u);
}

/* ---- Caps ---------------------------------------------------------------------- */

TEST(ServerCaps, TheTotalCapRefusesAndTheListenerGoesOn) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections = 1;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  Client c2;
  EXPECT_EQ(refused(c2, a), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_total, 1u);
  EXPECT_EQ(f.accepted(), 1u);
  // The first ends; the listener is still accepting.
  std::string got;
  c1.shut_write();
  EXPECT_EQ(c1.read_to_end(got), Got::END);
  ASSERT_TRUE(eventually([&] { return stats_of(f.s).connections == 0; }));
  Client c3;
  ASSERT_TRUE(c3.connect_to(a));
  expect_echo(c3, "three");
}

TEST(ServerCaps, ALoweredCapAppliesToNewConnectionsOnly) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 2;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c1;
  Client c2;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  ASSERT_TRUE(c2.connect_to(a));
  expect_echo(c2, "two");
  GNIO_Limits lower = cfg.limits;
  lower.max_connections_per_address = 1;
  ASSERT_EQ(gnio_server_set_limits(f.s, &lower), GNIO_OK);
  // Both stay open and keep working.
  expect_echo(c1, "still one");
  expect_echo(c2, "still two");
  Client c3;
  EXPECT_EQ(refused(c3, a), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_address, 1u);
  EXPECT_FALSE(f.peer(0)->ended);
  EXPECT_FALSE(f.peer(1)->ended);
}

// An IPv4 client is one client whether it reaches an IPv4 listener or a
// dual-stack IPv6 one, which sees it as ::ffff:a.b.c.d.
TEST(ServerCaps, AMappedClientCountsAsItsIPv4Address) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 1;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GCU_Socket_Address v4 = f.listen();
  GNIO_ListenerConfig lc = f.listener_config();
  lc.dual_stack = true;
  GCU_Socket_Address any6 = addr("::");
  GNIO_Listener * l6 = nullptr;
  if (gnio_server_listen(f.s, &any6, &lc, &l6) != GNIO_OK) {
    GTEST_SKIP() << "no IPv6 here";
  }
  GCU_Socket_Address bound6;
  ASSERT_EQ(gnio_listener_address(l6, &bound6), GNIO_OK);
  Client c1;
  ASSERT_TRUE(c1.connect_to(v4));
  expect_echo(c1, "one");
  GCU_Socket_Address mapped = addr("127.0.0.1", bound6.port);
  Client c2;
  EXPECT_EQ(refused(c2, mapped), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_address, 1u);
}

// A forwarding proxy's connections count against the proxy cap, under the
// proxy's address, not against the per-address cap.
TEST(ServerCaps, AForwardingProxyHasItsOwnCap) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 1;
  cfg.limits.max_connections_per_proxy = 2;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GNIO_AddressPrefix fwd = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = f.listener_config();
  lc.forwarding_proxies = &fwd;
  lc.forwarding_proxy_count = 1;
  GCU_Socket_Address a = f.listen(&lc);
  Client c1;
  Client c2;
  Client c3;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  ASSERT_TRUE(c2.connect_to(a));
  expect_echo(c2, "two");
  EXPECT_EQ(refused(c3, a), Got::RESET);
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.refused_proxy, 1u);
  EXPECT_EQ(st.refused_address, 0u);
}

TEST(ServerCaps, TheHandshakeCountIsCappedPerLoop) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_handshakes_per_loop = 2;
  Fixture f;
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  EXPECT_EQ(gnio_loop_handshake_begin(t->loop), GNIO_OK);
  EXPECT_EQ(gnio_loop_handshake_begin(t->loop), GNIO_OK);
  EXPECT_EQ(gnio_loop_handshake_begin(t->loop), GNIO_ERR_LIMIT);
  EXPECT_EQ(stats_of(f.s).handshakes, 2u);
  gnio_loop_handshake_end(t->loop);
  EXPECT_EQ(gnio_loop_handshake_begin(t->loop), GNIO_OK);
  gnio_loop_handshake_end(t->loop);
  gnio_loop_handshake_end(t->loop);
  EXPECT_EQ(stats_of(f.s).handshakes, 0u);
}

/* ---- Accept errors ---------------------------------------------------------------- */

// With no descriptor left, accept fails; the listener pauses, 10 ms and then
// doubling up to a second, and does not retry before each pause has passed
// (which would spin); once a connection is taken the next pause starts at
// 10 ms again.
TEST(ServerBackoff, AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets) {
#ifdef _WIN32
  GTEST_SKIP() << "TODO(windows): no way here to run Winsock out of sockets";
#else
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  // A connection served first: the listener has started its next accept,
  // whose attempt holds a descriptor for a moment, before the descriptors
  // are used up (a descriptor it held while they were would be free after).
  Client w;
  ASSERT_TRUE(w.connect_to(a));
  expect_echo(w, "warm");
  Client c;
  Client d;
  ASSERT_TRUE(c.open(AF_INET)); // their descriptors, before there are none
  ASSERT_TRUE(d.open(AF_INET));
  struct rlimit old;
  ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &old), 0);
  int probe = dup(0);
  ASSERT_GE(probe, 0);
  close(probe);
  struct rlimit low = old;
  low.rlim_cur = static_cast<rlim_t>(probe) + 8;
  std::vector<int> fill;
  auto exhaust = [&] {
    (void)setrlimit(RLIMIT_NOFILE, &low);
    for (;;) {
      int x = dup(0);
      if (x < 0) {
        break;
      }
      fill.push_back(x);
    }
  };
  auto release = [&] {
    for (int x : fill) {
      close(x);
    }
    fill.clear();
    (void)setrlimit(RLIMIT_NOFILE, &old);
  };
  auto backoffs = [&] {
    std::lock_guard<std::mutex> lk(f.m);
    size_t k = 0;
    for (auto & ev : f.events) {
      k += ev.kind == GNIO_SERVER_EVENT_ACCEPT_BACKOFF;
    }
    return k;
  };

  // Out of descriptors for about 2.5 s: 10, 20, ... 640, then 1000 and
  // 1000 again.
  exhaust();
  bool connected = c.connect_to(a);
  bool nine = f.wait([&] {
    size_t k = 0;
    for (auto & ev : f.events) {
      k += ev.kind == GNIO_SERVER_EVENT_ACCEPT_BACKOFF;
    }
    return k >= 9;
  }, 8000ms);
  GNIO_ServerStats st = stats_of(f.s);
  size_t taken = f.accepted();
  release();
  ASSERT_TRUE(connected);
  ASSERT_EQ(taken, 1u) << "a connection was taken while there were no "
                          "descriptors: the test did not use them all up";
  ASSERT_TRUE(nine) << "backoffs: " << backoffs()
                    << ", accept errors: " << st.accept_errors;
  expect_echo(c, "taken");
  const uint64_t want[9] = {10, 20, 40, 80, 160, 320, 640, 1000, 1000};
  {
    std::lock_guard<std::mutex> lk(f.m);
    for (size_t i = 0; i < 9; i++) {
      EXPECT_EQ(f.events[i].kind, GNIO_SERVER_EVENT_ACCEPT_BACKOFF);
      EXPECT_EQ(f.events[i].os_error, EMFILE) << i;
      EXPECT_EQ(f.events[i].delay_ms, want[i]) << i;
      EXPECT_STREQ(f.events[i].listener, "test");
    }
    // Each failed accept came at least the reported pause after the one
    // before: the listener waited it out.
    for (size_t i = 0; i + 1 < 9; i++) {
      auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(
          f.event_times[i + 1] - f.event_times[i]);
      EXPECT_GE(gap.count() + 1, static_cast<long long>(want[i]))
          << "retried " << gap.count() << " ms after a pause of " << want[i];
    }
  }
  // Every failed accept was followed by a pause, not another accept.
  EXPECT_LE(st.accept_errors, st.backoffs + 1);

  // A connection was taken: the next pause starts at 10 ms again.
  size_t before = backoffs();
  exhaust();
  connected = d.connect_to(a);
  bool two = f.wait([&] {
    size_t k = 0;
    for (auto & ev : f.events) {
      k += ev.kind == GNIO_SERVER_EVENT_ACCEPT_BACKOFF;
    }
    return k >= before + 2;
  }, 8000ms);
  release();
  ASSERT_TRUE(connected);
  ASSERT_TRUE(two);
  {
    std::lock_guard<std::mutex> lk(f.m);
    EXPECT_EQ(f.events[before].delay_ms, 10u) << "the pause did not reset";
    EXPECT_EQ(f.events[before + 1].delay_ms, 20u);
  }
  expect_echo(d, "taken too");
#endif
}

namespace {

// The accept start, failing while g_accept_fail is above zero with
// g_accept_errno.
std::atomic<int> g_accept_fail{0};
int g_accept_errno = 0;

GCU_Loop_Result failing_accept(GCU_Loop * loop, GCU_Loop_Op * op,
    GCU_Socket * listener) {
  if (g_accept_fail.load() > 0) {
    g_accept_fail--;
#ifdef _WIN32
    SetLastError(static_cast<DWORD>(g_accept_errno));
    WSASetLastError(g_accept_errno);
#else
    errno = g_accept_errno;
#endif
    return GCU_LOOP_ERR_OS;
  }
  return gcu_loop_accept(loop, op, listener);
}

} // namespace

// An accept that cannot start (the system refusing to watch the socket) is
// a failed accept: counted, classified, and paused on, never retried at
// once.
TEST(ServerBackoff, AnAcceptThatCannotStartIsCountedAndPausedOn) {
  Fixture f;
  f.make();
  f.add_loop();
  f.s->accept_start = failing_accept;
#ifdef _WIN32
  g_accept_errno = 10055; // WSAENOBUFS
#else
  g_accept_errno = ENOMEM;
#endif
  g_accept_fail = 2;
  GCU_Socket_Address a = f.listen();
  ASSERT_TRUE(f.wait([&] { return f.events.size() >= 2; }, 3000ms));
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.accept_errors, 2u);
  EXPECT_EQ(st.backoffs, 2u);
  {
    std::lock_guard<std::mutex> lk(f.m);
    EXPECT_EQ(f.events[0].kind, GNIO_SERVER_EVENT_ACCEPT_BACKOFF);
    EXPECT_EQ(f.events[0].os_error, g_accept_errno);
    EXPECT_EQ(f.events[0].delay_ms, 10u);
    EXPECT_EQ(f.events[1].delay_ms, 20u);
  }
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "after");
}

TEST(ServerBackoff, AnAcceptThatCannotStartOnABadSocketFailsTheListener) {
  Fixture f;
  f.make();
  f.add_loop();
  f.s->accept_start = failing_accept;
#ifdef _WIN32
  g_accept_errno = 10038; // WSAENOTSOCK
#else
  g_accept_errno = EBADF;
#endif
  g_accept_fail = 1;
  GCU_Socket_Address a = f.listen();
  ASSERT_TRUE(f.wait([&] { return !f.events.empty(); }, 3000ms));
  {
    std::lock_guard<std::mutex> lk(f.m);
    EXPECT_EQ(f.events[0].kind, GNIO_SERVER_EVENT_LISTENER_FAILED);
    EXPECT_EQ(f.events[0].os_error, g_accept_errno);
  }
  EXPECT_EQ(stats_of(f.s).accept_errors, 1u);
  Client c;
  EXPECT_FALSE(c.connect_to(a)) << "the failed listener still accepts";
  EXPECT_TRUE(c.connect_reset);
}

// Every error the classification lists, and the default, on both tables.
TEST(ServerAcceptErrors, EachErrorIsClassifiedAsListed) {
  struct Row {
    int e;
    GNIO_AcceptError want;
  };
#ifndef _WIN32
  const Row posix[] = {
      {EMFILE, GNIO_ACCEPT_BACKOFF}, {ENFILE, GNIO_ACCEPT_BACKOFF},
      {ENOBUFS, GNIO_ACCEPT_BACKOFF}, {ENOMEM, GNIO_ACCEPT_BACKOFF},
      {ECONNABORTED, GNIO_ACCEPT_RETRY}, {EINTR, GNIO_ACCEPT_RETRY},
      {EPROTO, GNIO_ACCEPT_RETRY}, {EPERM, GNIO_ACCEPT_RETRY},
#ifdef ENETDOWN
      {ENETDOWN, GNIO_ACCEPT_RETRY},
#endif
#ifdef ENOPROTOOPT
      {ENOPROTOOPT, GNIO_ACCEPT_RETRY},
#endif
#ifdef EHOSTDOWN
      {EHOSTDOWN, GNIO_ACCEPT_RETRY},
#endif
#ifdef ENONET
      {ENONET, GNIO_ACCEPT_RETRY},
#endif
#ifdef EHOSTUNREACH
      {EHOSTUNREACH, GNIO_ACCEPT_RETRY},
#endif
#ifdef EOPNOTSUPP
      {EOPNOTSUPP, GNIO_ACCEPT_RETRY},
#endif
#ifdef ENETUNREACH
      {ENETUNREACH, GNIO_ACCEPT_RETRY},
#endif
#ifdef ETIMEDOUT
      {ETIMEDOUT, GNIO_ACCEPT_RETRY},
#endif
      {EBADF, GNIO_ACCEPT_FATAL}, {ENOTSOCK, GNIO_ACCEPT_FATAL},
      {EINVAL, GNIO_ACCEPT_FATAL}, {EFAULT, GNIO_ACCEPT_FATAL},
      {EAGAIN, GNIO_ACCEPT_BACKOFF}, {EIO, GNIO_ACCEPT_BACKOFF},
      {0, GNIO_ACCEPT_BACKOFF}, {99999, GNIO_ACCEPT_BACKOFF},
  };
  for (const Row & r : posix) {
    EXPECT_EQ(gnio_accept_classify_posix(r.e), r.want) << "errno " << r.e;
  }
#endif
  const Row winsock[] = {
      {10024, GNIO_ACCEPT_BACKOFF}, {10055, GNIO_ACCEPT_BACKOFF},
      {8, GNIO_ACCEPT_BACKOFF}, {14, GNIO_ACCEPT_BACKOFF},
      {10054, GNIO_ACCEPT_RETRY}, {10053, GNIO_ACCEPT_RETRY},
      {64, GNIO_ACCEPT_RETRY}, {1236, GNIO_ACCEPT_RETRY},
      {10038, GNIO_ACCEPT_FATAL}, {10022, GNIO_ACCEPT_FATAL},
      {10009, GNIO_ACCEPT_FATAL}, {6, GNIO_ACCEPT_FATAL},
      {10035, GNIO_ACCEPT_BACKOFF}, {0, GNIO_ACCEPT_BACKOFF},
      {99999, GNIO_ACCEPT_BACKOFF},
  };
  for (const Row & r : winsock) {
    EXPECT_EQ(gnio_accept_classify_winsock(r.e), r.want) << "code " << r.e;
  }
}


/* ---- PROXY listeners ------------------------------------------------------------- */

namespace {

GNIO_ListenerConfig proxy_config(Fixture & f, const GNIO_AddressPrefix * src) {
  GNIO_ListenerConfig lc = f.listener_config();
  lc.proxy_protocol = true;
  lc.proxy_sources = src;
  lc.proxy_source_count = 1;
  return lc;
}

} // namespace

TEST(ServerProxy, TheHeaderNamesTheClient) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\nhi"));
  std::string got;
  EXPECT_EQ(c.read_exactly(got, 2), Got::DATA);
  EXPECT_EQ(got, "hi"); // what followed the header is the protocol's
  Peer * p = f.peer(0);
  ASSERT_NE(p, nullptr);
  EXPECT_TRUE(p->info.proxied);
  GCU_Socket_Address want_peer = addr("192.0.2.1", 5000);
  GCU_Socket_Address want_local = addr("198.51.100.2", 80);
  EXPECT_EQ(p->info.peer.family, GCU_SOCKET_IPV4);
  EXPECT_EQ(std::memcmp(p->info.peer.bytes, want_peer.bytes, 4), 0);
  EXPECT_EQ(p->info.peer.port, 5000);
  EXPECT_EQ(std::memcmp(p->info.local.bytes, want_local.bytes, 4), 0);
  EXPECT_EQ(p->info.local.port, 80);
  EXPECT_EQ(std::memcmp(p->info.socket_peer.bytes, a.bytes, 4), 0);
}

TEST(ServerProxy, TheClientTheHeaderNamesIsWhatIsCounted) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 1;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c1;
  Client c2;
  Client c3;
  ASSERT_TRUE(c1.connect_to(a));
  ASSERT_TRUE(c1.send_text("PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\n1"));
  std::string got;
  EXPECT_EQ(c1.read_exactly(got, 1), Got::DATA);
  // Another client through the same proxy is taken...
  ASSERT_TRUE(c2.connect_to(a));
  ASSERT_TRUE(c2.send_text("PROXY TCP4 192.0.2.2 198.51.100.2 5001 80\r\n2"));
  got.clear();
  EXPECT_EQ(c2.read_exactly(got, 1), Got::DATA);
  // ...and the first client again is not.
  ASSERT_TRUE(c3.connect_to(a));
  ASSERT_TRUE(c3.send_text("PROXY TCP4 192.0.2.1 198.51.100.2 5002 80\r\n3"));
  got.clear();
  EXPECT_EQ(c3.read_to_end(got), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_address, 1u);
}

TEST(ServerProxy, ALocalHeaderKeepsTheConnectionsOwnAddresses) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  // Version 2, LOCAL, family UNSPEC, no address block.
  static const unsigned char local[16] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
      0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x20, 0x00, 0x00, 0x00};
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text(std::string(reinterpret_cast<const char *>(local),
                              sizeof local)
      + "ok"));
  std::string got;
  EXPECT_EQ(c.read_exactly(got, 2), Got::DATA);
  Peer * p = f.peer(0);
  ASSERT_NE(p, nullptr);
  EXPECT_FALSE(p->info.proxied);
  EXPECT_EQ(std::memcmp(p->info.peer.bytes, a.bytes, 4), 0);
  EXPECT_EQ(p->info.peer.port, p->info.socket_peer.port);
}

namespace {

// A version 2 header whose family is Unix sockets (stream): 216 bytes of
// addresses, which this library does not carry, so the header names no
// client.
std::string unix_header() {
  static const unsigned char fixed[16] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
      0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x31, 0x00, 216};
  return std::string(reinterpret_cast<const char *>(fixed), sizeof fixed)
      + std::string(216, '\0');
}

} // namespace

// A header that names no client (UNKNOWN, a Unix-socket address, LOCAL)
// leaves the connection with the proxy's own address. The proxy carries
// many clients on it, so it is counted under max_connections_per_proxy, not
// the per-address cap: 300 such connections from one proxy are all taken
// though the per-address cap is 256.
TEST(ServerProxy, HeadersNamingNoClientAreCountedAgainstTheProxy) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  const size_t n = 300;
  std::vector<std::unique_ptr<Client>> cs;
  for (size_t i = 0; i < n; i++) {
    cs.push_back(std::make_unique<Client>());
    ASSERT_TRUE(cs.back()->connect_to(a)) << i;
    std::string header = i % 2 ? unix_header() : "PROXY UNKNOWN\r\n";
    ASSERT_TRUE(cs.back()->send_text(header + "x")) << i;
    std::string got;
    ASSERT_EQ(cs.back()->read_exactly(got, 1), Got::DATA) << i;
  }
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.refused_address, 0u);
  EXPECT_EQ(st.refused_proxy, 0u);
  EXPECT_EQ(st.connections, n);
}

TEST(ServerProxy, HeadersNamingNoClientStopAtTheProxyCap) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_proxy = 2;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c1;
  Client c2;
  Client c3;
  Client c4;
  std::string got;
  ASSERT_TRUE(c1.connect_to(a));
  ASSERT_TRUE(c1.send_text("PROXY UNKNOWN\r\n1"));
  EXPECT_EQ(c1.read_exactly(got, 1), Got::DATA);
  ASSERT_TRUE(c2.connect_to(a));
  ASSERT_TRUE(c2.send_text(unix_header() + "2"));
  got.clear();
  EXPECT_EQ(c2.read_exactly(got, 1), Got::DATA);
  // The proxy's third connection naming no client is over its cap...
  ASSERT_TRUE(c3.connect_to(a));
  ASSERT_TRUE(c3.send_text("PROXY UNKNOWN\r\n3"));
  got.clear();
  EXPECT_EQ(c3.read_to_end(got), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_proxy, 1u);
  EXPECT_EQ(stats_of(f.s).refused_address, 0u);
  // ...and a header naming a client is counted for that client, not it.
  ASSERT_TRUE(c4.connect_to(a));
  ASSERT_TRUE(c4.send_text("PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\n4"));
  got.clear();
  EXPECT_EQ(c4.read_exactly(got, 1), Got::DATA);
}

TEST(ServerProxy, AnUnlistedSourceIsRefused) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("10.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c;
  EXPECT_EQ(refused(c, a, "PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\nhi"),
      Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_source, 1u);
  EXPECT_EQ(f.accepted(), 0u);
}

// The list is compared to the prefix's last bit: 127.0.0.1 shares
// 127.128.0.0/9's first byte, and not its ninth bit.
TEST(ServerProxy, ASourceOneBitOutsideItsPrefixIsRefused) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.128.0.0", 9);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c;
  EXPECT_EQ(refused(c, a, "PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\nhi"),
      Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_source, 1u);
  EXPECT_EQ(f.accepted(), 0u);
  // And 127.0.0.0/9, which holds it, takes it.
  Fixture g;
  g.make();
  g.add_loop();
  GNIO_AddressPrefix near = prefix("127.0.0.0", 9);
  GNIO_ListenerConfig lc2 = proxy_config(g, &near);
  GCU_Socket_Address b = g.listen(&lc2);
  Client d;
  ASSERT_TRUE(d.connect_to(b));
  ASSERT_TRUE(d.send_text("PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\nhi"));
  std::string got;
  EXPECT_EQ(d.read_exactly(got, 2), Got::DATA);
}

// From a listed source, bytes that are not a header close the connection:
// they are never taken for a client that sent none.
TEST(ServerProxy, ANoHeaderConnectionIsRefusedNotGuessed) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
  std::string got;
  EXPECT_EQ(c.read_to_end(got), Got::RESET);
  EXPECT_EQ(got, "");
  EXPECT_EQ(stats_of(f.s).refused_header, 1u);
  EXPECT_EQ(f.accepted(), 0u);
}

TEST(ServerProxy, AHeaderNotCompleteInTimeIsRefused) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.timeouts.proxy_header_ms = 100;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("PROXY TCP4 192.0.2.1")); // and nothing more
  auto t0 = std::chrono::steady_clock::now();
  std::string got;
  EXPECT_EQ(c.read_to_end(got, 5000), Got::RESET);
  EXPECT_LT(std::chrono::steady_clock::now() - t0, 3000ms);
  EXPECT_EQ(stats_of(f.s).refused_header, 1u);
  EXPECT_EQ(f.accepted(), 0u);
}

TEST(ServerProxy, AListenerWithoutSourcesIsRefused) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig lc = f.listener_config();
  lc.proxy_protocol = true;
  GCU_Socket_Address a = addr("127.0.0.1");
  EXPECT_EQ(gnio_server_listen(f.s, &a, &lc, nullptr), GNIO_ERR_INVALID);
  GNIO_AddressPrefix wide = prefix("127.0.0.0", 33);
  lc.proxy_sources = &wide;
  lc.proxy_source_count = 1;
  EXPECT_EQ(gnio_server_listen(f.s, &a, &lc, nullptr), GNIO_ERR_INVALID);
}

/* ---- Timers, the staged close ----------------------------------------------------- */

// A connection with a deadline an hour away that ends is freed at once: its
// timer does not keep it.
TEST(ServerTimers, AnEndedConnectionLeavesNoTimer) {
  Fixture f;
  f.make();
  f.add_loop();
  f.deadline_ms = 3600 * 1000;
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "x");
  c.shut_write();
  std::string got;
  EXPECT_EQ(c.read_to_end(got), Got::END);
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 0; },
      3000ms));
}

TEST(ServerTimers, TheDeadlineEndsAnIdleConnection) {
  Fixture f;
  f.make();
  f.add_loop();
  f.deadline_ms = 50;
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_DEADLINE);
  std::string got;
  EXPECT_EQ(c.read_to_end(got), Got::RESET);
}

TEST(ServerStaged, TheAnswerAndTheEndArriveInOrder) {
  Fixture f;
  f.make();
  f.add_loop();
  f.staged_reply = "bye";
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("request one"));
  std::string got;
  EXPECT_EQ(c.read_exactly(got, 3), Got::DATA);
  EXPECT_EQ(got, "bye");
  // More from the client is read and discarded; the stream ends cleanly.
  ASSERT_TRUE(c.send_text("request two"));
  got.clear();
  EXPECT_EQ(c.read_to_end(got), Got::END);
  EXPECT_EQ(got, "");
  c.shut_write();
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_CLOSED);
}

// The FIN follows every byte of an answer far larger than the socket's
// buffers, the last part of it still being written by the loop (the socket
// took only some of it) when the connection has nothing more queued.
TEST(ServerStagedClose, TheFinFollowsALargeWriteStillInFlight) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_output_bytes = 64u << 20;
  // The socket transport hands the loop at most this much at a time: larger
  // than any socket buffer, every write is left partly to the loop.
  cfg.limits.hold_bytes = 8u << 20;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  const size_t size = 32u << 20; // past any default socket buffers
  f.staged_reply.assign(size, 'a');
  for (size_t i = 0; i < size; i += 4096) {
    f.staged_reply[i] = static_cast<char>('a' + (i / 4096) % 26);
  }
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("go"));
  std::this_thread::sleep_for(300ms); // the buffers fill, the loop waits
  std::string got;
  EXPECT_EQ(c.read_exactly(got, size, 20000), Got::DATA);
  EXPECT_EQ(got.size(), size);
  EXPECT_TRUE(got == f.staged_reply) << "the answer arrived changed";
  std::string rest;
  EXPECT_EQ(c.read_to_end(rest), Got::END);
  EXPECT_EQ(rest, "");
  c.shut_write();
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_CLOSED);
}

// On Linux the socket transport tells what the peer has acknowledged, and
// a staged close's time bound runs from the acknowledgment: a client that
// reads its answer only after a second (its small receive window holding
// the rest unacknowledged) still has the whole time bound after that.
TEST(ServerStagedClose, TheTimeBoundWaitsForThePeersAcknowledgment) {
#ifndef __linux__
  // TODO(windows): the socket transport reports nothing acknowledged on
  // this platform (as on every one but Linux), and the time bound runs from
  // the FIN, which the scripted tests cover.
  GTEST_SKIP() << "the socket transport tells what is acknowledged on Linux "
                  "only";
#else
  Fixture f;
  f.make();
  f.add_loop();
  f.staged_reply.assign(8192, 'z'); // fits the server's send buffer at once
  f.staged_linger_ms = 1500;
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.open(AF_INET));
  int small = 2048;
  ASSERT_EQ(setsockopt(c.fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small), 0);
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("go"));
  std::this_thread::sleep_for(1000ms); // unread: the rest stays unacknowledged
  std::string got;
  EXPECT_EQ(c.read_exactly(got, 8192), Got::DATA);
  std::string rest;
  EXPECT_EQ(c.read_to_end(rest), Got::END);
  ASSERT_TRUE(f.wait_ended(0, 6000ms));
  Peer * p = f.peer(0);
  std::chrono::milliseconds lasted;
  {
    std::lock_guard<std::mutex> lk(f.m);
    lasted = std::chrono::duration_cast<std::chrono::milliseconds>(
        p->ended_at - p->staged_at);
  }
  EXPECT_EQ(p->end, GNIO_END_LINGER_TIMEOUT);
  // From the FIN it would end at 1500 ms; from the acknowledgment, near
  // 2500 ms; never past twice the bound after the FIN.
  EXPECT_GE(lasted.count(), 2000) << "the time bound ran from the FIN";
  EXPECT_LE(lasted.count(), 4500);
#endif
}

/* ---- Stop and destroy ------------------------------------------------------------ */

TEST(ServerStop, TheDrainTimeEndsEveryConnection) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "x");
  ASSERT_EQ(gnio_server_stop(f.s, 100), GNIO_OK);
  ASSERT_TRUE(f.wait_ended(0, 3000ms));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_STOPPED);
  EXPECT_TRUE(f.peer(0)->told_stop);
  std::string got;
  EXPECT_EQ(c.read_to_end(got), Got::RESET);
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 3000ms));
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.stopped_at_deadline, 1u);
  EXPECT_EQ(st.connections, 0u);
  // The listener is closed: a connect is refused by the system, not
  // accepted and then refused by the server.
  Client late;
  EXPECT_FALSE(late.connect_to(a));
  EXPECT_TRUE(late.connect_reset) << "the connect did not see a refusal";
  st = stats_of(f.s);
  EXPECT_EQ(st.refused_stopping, 0u);
  EXPECT_EQ(st.accepted, 1u);
}

// A drain of a second: a connection open at the stop is still served
// through it, and is ended at its end, not before.
TEST(ServerStop, ADrainStillServesAndEndsAtItsTime) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "before");
  auto called = std::chrono::steady_clock::now();
  ASSERT_EQ(gnio_server_stop(f.s, 1000), GNIO_OK);
  std::this_thread::sleep_for(200ms);
  expect_echo(c, "during the drain");
  ASSERT_TRUE(f.wait_ended(0, 5000ms));
  auto ended = std::chrono::steady_clock::now();
  EXPECT_EQ(f.peer(0)->end, GNIO_END_STOPPED);
  auto lasted =
      std::chrono::duration_cast<std::chrono::milliseconds>(ended - called);
  // The timer's own rounding may take a millisecond or two off.
  EXPECT_GE(lasted.count(), 990) << "ended before the drain time";
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 3000ms));
  EXPECT_EQ(stats_of(f.s).stopped_at_deadline, 1u);
}

TEST(ServerStop, AProtocolToldOfTheStopFinishesFirst) {
  Fixture f;
  f.make();
  f.add_loop();
  f.close_on_stop = true;
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "x");
  auto t0 = std::chrono::steady_clock::now();
  ASSERT_EQ(gnio_server_stop(f.s, 60 * 1000), GNIO_OK);
  ASSERT_TRUE(f.wait_ended(0, 3000ms));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_LOCAL);
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 3000ms));
  EXPECT_LT(std::chrono::steady_clock::now() - t0, 3000ms);
  EXPECT_EQ(stats_of(f.s).stopped_at_deadline, 0u);
  EXPECT_EQ(gnio_server_stop(f.s, 0), GNIO_OK); // a second stop does nothing
}

TEST(ServerStop, AttachingOrListeningAfterAStopIsRefused) {
  Fixture f;
  f.make();
  f.add_loop();
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  GNIO_ListenerConfig lc = f.listener_config();
  GCU_Socket_Address a = addr("127.0.0.1");
  EXPECT_EQ(gnio_server_listen(f.s, &a, &lc, nullptr), GNIO_ERR_INVALID);
  GCU_Loop * g = nullptr;
  ASSERT_EQ(gcu_loop_create(&g, nullptr), GCU_LOOP_OK);
  GNIO_Loop * late = nullptr;
  EXPECT_EQ(gnio_server_attach_loop(f.s, g, &late), GNIO_ERR_INVALID);
  EXPECT_EQ(late, nullptr);
  ASSERT_EQ(gcu_loop_destroy(g), GCU_LOOP_OK); // lets go of what attach began
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 3000ms));
}

/* ---- Loops: destroyed, detached, attached from the wrong thread ------------------ */

// A loop destroyed while still attached is never handed a connection again:
// the server learns of the destroy from its own timer there, which the
// destroy cancels before it frees the loop.
TEST(ServerLoops, ALoopDestroyedWhileAttachedIsNeverChosen) {
  Fixture f;
  f.make();
  f.add_loop();
  TestLoop * gone = f.add_loop();
  GCU_Socket_Address a = f.listen();
  gone->end(); // destroyed, not detached
  // Kept open, so that the destroyed loop, holding nothing, is the least
  // loaded every time.
  Client cs[4];
  for (Client & c : cs) {
    ASSERT_TRUE(c.connect_to(a));
    expect_echo(c, "still served");
  }
  ASSERT_EQ(f.accepted(), 4u);
  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(f.peer(i)->info.loop, f.loops[0]->loop);
  }
  // Detaching it after its destroy frees it at once.
  EXPECT_EQ(gnio_server_detach_loop(gone->loop), GNIO_OK);
  gone->loop = nullptr;
}

// The same for a loop detached on its own thread while it goes on running.
TEST(ServerLoops, ALoopDetachedOnItsThreadIsNeverChosen) {
  Fixture f;
  f.make();
  f.add_loop();
  TestLoop * other = f.add_loop();
  GCU_Socket_Address a = f.listen();
  GNIO_Result r = GNIO_ERR_INTERNAL;
  other->on_thread([&] { r = gnio_server_detach_loop(other->loop); });
  ASSERT_EQ(r, GNIO_OK);
  other->loop = nullptr;
  Client cs[4]; // kept open, as above
  for (Client & c : cs) {
    ASSERT_TRUE(c.connect_to(a));
    expect_echo(c, "served");
  }
  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(f.peer(i)->info.loop, f.loops[0]->loop);
  }
}

// Detached before its loop has let go of the server's timer, a loop is
// still counted by destroy; the loop's destroy lets it go.
TEST(ServerLoops, ADetachedLoopIsHeldUntilItsLoopLetsGo) {
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &s), GNIO_OK);
  GCU_Loop * g = nullptr;
  ASSERT_EQ(gcu_loop_create(&g, nullptr), GCU_LOOP_OK);
  GNIO_Loop * l = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(s, g, &l), GNIO_OK);
  ASSERT_EQ(gnio_server_detach_loop(l), GNIO_OK);
  size_t outstanding = 0;
  EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_ERR_REFUSED);
  EXPECT_EQ(outstanding, 1u);
  ASSERT_EQ(gcu_loop_destroy(g), GCU_LOOP_OK);
  EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_OK);
}

TEST(ServerLoops, AttachingFromAnotherThreadIsRefused) {
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &s), GNIO_OK);
  GCU_Loop * g = nullptr;
  ASSERT_EQ(gcu_loop_create(&g, nullptr), GCU_LOOP_OK);
  GNIO_Result r = GNIO_OK;
  GNIO_Loop * l = nullptr;
  std::thread([&] { r = gnio_server_attach_loop(s, g, &l); }).join();
  EXPECT_EQ(r, GNIO_ERR_INVALID);
  EXPECT_EQ(l, nullptr);
  ASSERT_EQ(gcu_loop_destroy(g), GCU_LOOP_OK);
  EXPECT_EQ(gnio_server_destroy(s, nullptr), GNIO_OK);
}

// Two calls at once each get their threads; none is lost or overwritten.
TEST(ServerLoops, ConcurrentRunThreadsCallsAreTakenInTurn) {
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &s), GNIO_OK);
  GNIO_Result r1 = GNIO_ERR_INTERNAL;
  GNIO_Result r2 = GNIO_ERR_INTERNAL;
  std::thread t1([&] { r1 = gnio_server_run_threads(s, 3); });
  std::thread t2([&] { r2 = gnio_server_run_threads(s, 3); });
  t1.join();
  t2.join();
  EXPECT_EQ(r1, GNIO_OK);
  EXPECT_EQ(r2, GNIO_OK);
  size_t outstanding = 0;
  EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_ERR_REFUSED);
  EXPECT_EQ(outstanding, 12u); // six loops, six threads
  ASSERT_EQ(gnio_server_stop(s, 0), GNIO_OK);
  ASSERT_EQ(gnio_server_join(s), GNIO_OK);
  EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_OK);
}

/* ---- Stop when its timer cannot start ------------------------------------------- */

namespace {

GCU_Loop_Result failing_timer(GCU_Loop *, GCU_Loop_Op *, uint64_t) {
  return GCU_LOOP_ERR_OOM;
}

} // namespace

// A drain timer that cannot start would leave nothing to end the open
// connections: they are ended at once instead, and the stop finishes.
TEST(ServerStop, StopFinishesWhenItsDrainTimerCannotStart) {
  Fixture f;
  f.make();
  f.s->timer_start = failing_timer; // before any loop thread reads it
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "x");
  ASSERT_EQ(gnio_server_stop(f.s, 3600 * 1000), GNIO_OK);
  ASSERT_TRUE(f.wait_ended(0, 3000ms));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_STOPPED);
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 3000ms));
  EXPECT_EQ(stats_of(f.s).stopped_at_deadline, 1u);
}

TEST(ServerDestroy, IsRefusedWhileTheServerHoldsAnything) {
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &s), GNIO_OK);
  ASSERT_EQ(gnio_server_run_threads(s, 2), GNIO_OK);
  GNIO_ListenerConfig lc;
  std::memset(&lc, 0, sizeof lc);
  lc.on_accept = Fixture::accept_cb;
  Fixture f; // only its protocol
  lc.ctx = &f;
  GCU_Socket_Address a = addr("127.0.0.1");
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_listen(s, &a, &lc, &l), GNIO_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  {
    Client c;
    ASSERT_TRUE(c.connect_to(bound));
    expect_echo(c, "threads");
    size_t outstanding = 0;
    EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_ERR_REFUSED);
    // A connection, a listener, two loops and two threads.
    EXPECT_EQ(outstanding, 6u);
  }
  // Returning here, should the connection never be freed, leaves the
  // threads running rather than waiting on them for ever.
  ASSERT_TRUE(eventually([&] { return stats_of(s).connections == 0; }));
  ASSERT_EQ(gnio_server_stop(s, 1000), GNIO_OK);
  ASSERT_EQ(gnio_server_join(s), GNIO_OK);
  size_t outstanding = 1;
  EXPECT_EQ(gnio_server_destroy(s, &outstanding), GNIO_OK);
  EXPECT_EQ(outstanding, 0u);
}

TEST(ServerDestroy, NullAndAnEmptyServer) {
  EXPECT_EQ(gnio_server_destroy(nullptr, nullptr), GNIO_OK);
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &s), GNIO_OK);
  EXPECT_NE(gnio_server_budget(s), nullptr);
  EXPECT_EQ(gnio_server_destroy(s, nullptr), GNIO_OK);
  EXPECT_EQ(gnio_server_create(nullptr, nullptr), GNIO_ERR_INVALID);
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.hold_bytes = 0;
  EXPECT_EQ(gnio_server_create(&cfg, &s), GNIO_ERR_INVALID);
}

/* ---- Adopted listeners ----------------------------------------------------------- */

namespace {

// A socket made outside cutil, as a parent process would make one. On
// Windows socket() makes an overlapped socket, which the loop can drive.
ClientSocket native_listener(int family, bool listening) {
  ClientSocket fd = socket(family, SOCK_STREAM, 0);
  if (fd == CLIENT_INVALID) {
    return CLIENT_INVALID;
  }
  int rc;
  if (family == AF_INET) {
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rc = bind(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin);
  } else {
    struct sockaddr_in6 sin6;
    std::memset(&sin6, 0, sizeof sin6);
    sin6.sin6_family = AF_INET6;
    sin6.sin6_addr = in6addr_loopback;
    rc = bind(fd, reinterpret_cast<struct sockaddr *>(&sin6), sizeof sin6);
  }
  if (rc != 0 || (listening && ::listen(fd, 16) != 0)) {
    client_close(fd);
    return CLIENT_INVALID;
  }
  return fd;
}

// The handle is still an open socket: the caller's, not closed by a refusal.
bool still_open(ClientSocket fd) {
  int type = 0;
#ifdef _WIN32
  int len = static_cast<int>(sizeof type);
  return getsockopt(fd, SOL_SOCKET, SO_TYPE, reinterpret_cast<char *>(&type),
             &len)
      == 0;
#else
  socklen_t len = sizeof type;
  return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
#endif
}

} // namespace

TEST(ServerAdopt, AnInheritedListenerServes) {
  Fixture f;
  f.make();
  f.add_loop();
  ClientSocket fd = native_listener(AF_INET, true);
  ASSERT_NE(fd, CLIENT_INVALID);
  GNIO_ListenerConfig lc = f.listener_config();
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_adopt_listener(f.s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV4, &lc, &l),
      GNIO_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(gnio_listener_address(l, &a), GNIO_OK);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "adopted");
}

// A listening socket shut down under the server fails its accepts with an
// error that says the socket is unusable: the listener reports it and
// closes.
TEST(ServerAcceptErrors, AListenerShutDownUnderTheServerFailsAndCloses) {
#ifndef __linux__
  GTEST_SKIP() << "a listening socket's shutdown fails accept on Linux; "
                  "elsewhere it is not defined to";
#else
  Fixture f;
  f.make();
  f.add_loop();
  ClientSocket fd = native_listener(AF_INET, true);
  ASSERT_NE(fd, CLIENT_INVALID);
  int mine = dup(fd); // the same socket, kept after the server takes it
  ASSERT_GE(mine, 0);
  GNIO_ListenerConfig lc = f.listener_config();
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_adopt_listener(f.s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV4, &lc, &l),
      GNIO_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(gnio_listener_address(l, &a), GNIO_OK);
  ASSERT_EQ(shutdown(mine, SHUT_RDWR), 0);
  close(mine);
  ASSERT_TRUE(f.wait([&] { return !f.events.empty(); }, 3000ms));
  {
    std::lock_guard<std::mutex> lk(f.m);
    EXPECT_EQ(f.events[0].kind, GNIO_SERVER_EVENT_LISTENER_FAILED);
    EXPECT_EQ(f.events[0].os_error, EINVAL);
  }
  EXPECT_EQ(stats_of(f.s).accept_errors, 1u);
  Client c;
  EXPECT_FALSE(c.connect_to(a)) << "the failed listener still accepts";
#endif
}

TEST(ServerAdopt, AWrongFamilyOrANonListenerIsRefusedAndLeftOpen) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig lc = f.listener_config();
  ClientSocket v6 = native_listener(AF_INET6, true);
  if (v6 != CLIENT_INVALID) {
    EXPECT_EQ(gnio_server_adopt_listener(f.s,
                  static_cast<GCU_Socket_Native>(v6), GCU_SOCKET_IPV4, &lc,
                  nullptr),
        GNIO_ERR_INVALID);
    EXPECT_TRUE(still_open(v6));
    client_close(v6);
  }
  ClientSocket idle = native_listener(AF_INET, false);
  ASSERT_NE(idle, CLIENT_INVALID);
  EXPECT_EQ(gnio_server_adopt_listener(f.s,
                static_cast<GCU_Socket_Native>(idle), GCU_SOCKET_IPV4, &lc,
                nullptr),
      GNIO_ERR_INVALID);
  EXPECT_TRUE(still_open(idle));
  client_close(idle);
  ClientSocket fd = native_listener(AF_INET, true);
  ASSERT_NE(fd, CLIENT_INVALID);
  lc.on_accept = nullptr; // a configuration refused before the socket is
  EXPECT_EQ(gnio_server_adopt_listener(f.s, static_cast<GCU_Socket_Native>(fd),
                static_cast<GCU_Socket_Family>(0), &lc, nullptr),
      GNIO_ERR_INVALID);
  EXPECT_TRUE(still_open(fd));
  client_close(fd);
}

// Before any loop is attached there is nothing to accept on: refused, and
// the socket is still the caller's, open and listening, to adopt later.
TEST(ServerAdopt, ARefusalLeavesTheSocketOpenAndTheCallers) {
  Fixture f;
  f.make();
  GNIO_ListenerConfig lc = f.listener_config();
  ClientSocket fd = native_listener(AF_INET, true);
  ASSERT_NE(fd, CLIENT_INVALID);
  EXPECT_EQ(gnio_server_adopt_listener(f.s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV4, &lc, nullptr),
      GNIO_ERR_INVALID);
  ASSERT_TRUE(still_open(fd));
  f.add_loop();
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_adopt_listener(f.s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV4, &lc, &l),
      GNIO_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(gnio_listener_address(l, &a), GNIO_OK);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "adopted on the second try");
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
