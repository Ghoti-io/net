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

#include "../../src/memory/budget_internal.h"
#include "../../src/server/server_internal.h"
#include "tls_fixture.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <future>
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
#ifdef __linux__
#include <linux/socket.h>
#endif
#include <poll.h>
#include <sys/ioctl.h>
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

// Before a test's own socket() call. Winsock refuses every call until
// WSAStartup has run (WSANOTINITIALISED), and the library runs it only when it
// first makes a socket or an address, which a test that starts with a socket
// of its own has not asked it to.
void raw_sockets_ready() {
#ifdef _WIN32
  static const bool up = [] {
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }();
  EXPECT_TRUE(up);
#endif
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
    bool v6 = a.family == GCU_SOCKET_IPV6;
    if (fd == CLIENT_INVALID && !open(v6 ? AF_INET6 : AF_INET)) {
      return false;
    }
    struct sockaddr_storage ss;
    std::memset(&ss, 0, sizeof ss);
    socklen_t len;
    if (v6) {
      struct sockaddr_in6 * sin6 = reinterpret_cast<struct sockaddr_in6 *>(&ss);
      sin6->sin6_family = AF_INET6;
      sin6->sin6_port = htons(a.port);
      std::memcpy(&sin6->sin6_addr, a.bytes, 16);
      len = sizeof *sin6;
    } else {
      struct sockaddr_in * sin = reinterpret_cast<struct sockaddr_in *>(&ss);
      sin->sin_family = AF_INET;
      sin->sin_port = htons(a.port);
      std::memcpy(&sin->sin_addr, a.bytes, 4);
      len = sizeof *sin;
    }
    connect_reset = false;
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&ss), len) == 0) {
      return true;
    }
    connect_reset = client_connect_reset_error();
    return false;
  }

  // Sending after a reset is a failure told here, not a signal that ends the
  // test program.
  bool send_text(const std::string & text) {
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    return send(fd, text.data(), static_cast<int>(text.size()), flags)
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
  // The cutil loop's allocator, which an accepted socket's memory comes
  // from; NULL for the default.
  const GNIO_Allocator * alloc = nullptr;

  void start(GNIO_Server * s, bool run) {
    server = s;
    running = run;
    th = std::thread([this] {
      GCU_Loop * g = nullptr;
      GNIO_Loop * l = nullptr;
      if (gcu_loop_create(&g, alloc) == GCU_LOOP_OK) {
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
      // Told under the lock: the waiter destroys both once it has it.
      std::lock_guard<std::mutex> lk(r->m);
      r->done = true;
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
  // Set by on_open on its loop's thread, after what else it records there.
  std::atomic<GNIO_Conn *> conn{nullptr};
  GNIO_ConnInfo info;
  GNIO_EndReason end = GNIO_END_OPEN; // (Fixture::m)
  // Written on a loop's thread and read on the test's.
  std::atomic<bool> ended{false};
  std::atomic<bool> told_stop{false};
  bool info_from_conn = false; // gnio_conn_info() gave what on_accept was told
  size_t room_at_open = 0;     // gnio_conn_output_room() in on_open
  // gnio_conn_info() in on_open names no settings: they were on_accept's.
  std::atomic<bool> settings_gone{false};
  // gnio_loop_cutil() of the connection's loop, and the thread on_open ran
  // on.
  GCU_Loop * cutil_at_open = nullptr;
  GCU_Loop * loop_at_open = nullptr; // gnio_conn_loop() in on_open
  std::thread::id open_thread;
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
  std::string destroy_on;        // on_data destroys the connection on this
  std::string pause_on;          // on_data pauses reading on this
  std::atomic<int> paused{0};    // ...and has
  size_t write_on_pause = 0;     // ...writing this much
  std::atomic<int> stopped_calls{0}; // on_stopped calls
  std::chrono::steady_clock::time_point stopped_at; // the last (m)
  uint64_t staged_linger_ms = 5000; // ...with this time bound
  // Called on the loop's thread with each event, before it is recorded.
  std::function<void(const GNIO_ServerEvent &)> on_event_hook;
  std::atomic<int> closed_calls{0}; // on_closed calls
  // Called by each connection's on_end, before it is recorded.
  std::function<void()> on_end_hook;
  // Called by on_stopped, after it is recorded.
  std::function<void()> on_stopped_hook;
  // Called by each on_closed.
  std::function<void(GNIO_Listener *)> on_closed_hook;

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
      if (f->on_event_hook) {
        f->on_event_hook(*e);
      }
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
        f->stopped_calls++;
        f->stopped_at = std::chrono::steady_clock::now();
      }
      f->cv.notify_all();
      if (f->on_stopped_hook) {
        f->on_stopped_hook();
      }
    };
    ASSERT_EQ(gnio_server_create(cfg, &s), GNIO_OK);
  }

  // The system's error in the first event, or 0.
  int first_event_error() {
    std::lock_guard<std::mutex> lk(m);
    return events.empty() ? 0 : events[0].os_error;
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
    c.on_closed = [](void * ctx, GNIO_Listener * l) {
      Fixture * f = static_cast<Fixture *>(ctx);
      if (f->on_closed_hook) {
        f->on_closed_hook(l);
      }
      f->closed_calls++;
    };
    return c;
  }

  // Listen on 127.0.0.1 (or @p host), port chosen; returns the address.
  GCU_Socket_Address listen(GNIO_ListenerConfig * c = nullptr,
      const char * host = "127.0.0.1", GNIO_Listener ** out = nullptr) {
    GNIO_ListenerConfig d = listener_config();
    if (!c) {
      c = &d;
    }
    GNIO_Listener * l = nullptr;
    GCU_Socket_Address a = addr(host);
    EXPECT_EQ(gnio_server_listen(s, &a, c, &l), GNIO_OK);
    if (out) {
      *out = l;
    }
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
      const GNIO_ConnInfo * i = gnio_conn_info(c);
      p->info_from_conn = i && i->loop == p->info.loop
          && i->peer.port == p->info.peer.port;
      p->room_at_open = gnio_conn_output_room(c);
      p->settings_gone = i && i->settings == nullptr;
      p->cutil_at_open = i ? gnio_loop_cutil(i->loop) : nullptr;
      p->loop_at_open = gnio_conn_loop(c);
      p->open_thread = std::this_thread::get_id();
      if (p->f->deadline_ms) {
        (void)gnio_conn_set_deadline(c,
            gnio_conn_now_ms(c) + p->f->deadline_ms);
      }
      p->conn = c;
    };
    h->on_data = [](GNIO_Conn * c, void * ctx, const uint8_t * d, size_t n) {
      Peer * p = static_cast<Peer *>(ctx);
      if (!p->f->destroy_on.empty()
          && std::string(reinterpret_cast<const char *>(d), n)
              == p->f->destroy_on) {
        gnio_conn_destroy(c);
        gnio_conn_destroy(c); // a second call, as the first, ends nothing
        return;
      }
      if (!p->f->pause_on.empty()
          && std::string(reinterpret_cast<const char *>(d), n)
              == p->f->pause_on) {
        (void)gnio_conn_pause_read(c);
        if (p->f->write_on_pause) {
          std::vector<uint8_t> much(p->f->write_on_pause, 'w');
          EXPECT_EQ(gnio_conn_write(c, much.data(), much.size()), GNIO_OK);
        }
        p->f->paused++;
        return; // nothing read from now on
      }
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
      if (p->f->on_end_hook) {
        p->f->on_end_hook();
      }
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
// What a connected client is answered with, once it sends @p text.
Got answer(Client & c, const std::string & text) {
  // The text may meet the refusal. When the reset has already arrived, the
  // send is what reports it, and a read after that sees only an end of
  // stream: the reset is the send's to report.
  if (!text.empty() && !c.send_text(text) && client_reset_error()) {
    return Got::RESET;
  }
  std::string got;
  Got g = c.read_to_end(got);
  return got.empty() ? g : Got::DATA;
}

Got refused(Client & c, const GCU_Socket_Address & a,
    const std::string & text = "") {
  if (!c.connect_to(a)) {
    return c.connect_reset ? Got::RESET : Got::TIMEOUT;
  }
  return answer(c, text);
}

// Not fatal at the send: a connection reset by then has to reach the read,
// which is what a test names.
void expect_echo(Client & c, const std::string & text) {
  EXPECT_TRUE(c.send_text(text));
  std::string got;
  EXPECT_EQ(c.read_exactly(got, text.size()), Got::DATA);
  EXPECT_EQ(got, text);
}

} // namespace

/* ---- Serving ----------------------------------------------------------------- */

TEST(Server, TheEndHookAndTheCountsSeeEachConnection) {
  struct Seen {
    std::mutex m;
    std::vector<GNIO_EndReport> reports;
    std::vector<std::string> names;
  } seen;
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.end_hook.user = &seen;
  cfg.end_hook.fn = [](void * user, const GNIO_EndReport * r) {
    Seen * s = static_cast<Seen *>(user);
    std::lock_guard<std::mutex> lk(s->m);
    s->reports.push_back(*r);
    s->names.push_back(r->listener ? r->listener : "");
  };
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "hello");
  c.shut_write();
  std::string rest;
  EXPECT_EQ(c.read_to_end(rest), Got::END);
  ASSERT_TRUE(eventually([&] {
    std::lock_guard<std::mutex> lk(seen.m);
    return seen.reports.size() == 1;
  }));
  std::lock_guard<std::mutex> lk(seen.m);
  EXPECT_EQ(seen.reports[0].reason, GNIO_END_CLOSED);
  EXPECT_EQ(seen.reports[0].bytes_in, 5u);
  EXPECT_EQ(seen.reports[0].bytes_out, 5u);
  EXPECT_EQ(seen.reports[0].peer.port, f.peer(0)->info.peer.port);
  EXPECT_EQ(seen.reports[0].local.port, a.port);
  EXPECT_FALSE(seen.reports[0].dialed);
  EXPECT_EQ(seen.names[0], "test");
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.ends[GNIO_END_CLOSED], 1u);
  EXPECT_EQ(st.bytes_in, 5u);
  EXPECT_EQ(st.bytes_out, 5u);
  EXPECT_EQ(st.handshakes_started, 0u);
}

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
  // Not proxied: the socket's own local address is the local address.
  EXPECT_EQ(p->info.socket_local.family, GCU_SOCKET_IPV4);
  EXPECT_EQ(p->info.socket_local.port, a.port);
  EXPECT_EQ(std::memcmp(p->info.socket_local.bytes, a.bytes, 4), 0);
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

/* ---- What the system holds unsent ---------------------------------------------- */

#ifdef __linux__
namespace {

const size_t MUCH = 8 * 1024 * 1024;
// The most one segment as Linux builds them holds, which is what the bound may
// be passed by.
const uint64_t SEGMENT = 64 * 1024;

// The most a socket's send buffer grows to on this host.
uint64_t send_buffer_most() {
  std::ifstream f("/proc/sys/net/ipv4/tcp_wmem");
  uint64_t least = 0;
  uint64_t first = 0;
  uint64_t most = 0;
  f >> least >> first >> most;
  return most;
}

// A client that asks for MUCH and reads none of it: what has left the server's
// connection and has not reached the client, once that stands still.
struct Stopped {
  Client c;
  uint64_t unsent = 0;

  void ask(Fixture & f, const GCU_Socket_Address & a) {
    ASSERT_TRUE(c.open(AF_INET));
    int small = 32 * 1024; // and no growing with the reader's speed
    ASSERT_EQ(setsockopt(c.fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small), 0);
    const uint64_t before = stats_of(f.s).bytes_out;
    ASSERT_TRUE(c.connect_to(a));
    ASSERT_TRUE(c.send_text("much"));
    uint64_t last = 0;
    int still = 0;
    ASSERT_TRUE(eventually([&] {
      std::this_thread::sleep_for(10ms);
      const uint64_t now = stats_of(f.s).bytes_out - before;
      still = now != 0 && now == last ? still + 1 : 0;
      last = now;
      return still >= 20;
    }));
    int arrived = 0;
    ASSERT_EQ(ioctl(c.fd, FIONREAD, &arrived), 0);
    unsent = last - static_cast<uint64_t>(arrived);
  }

  void read_it_all() {
    std::string got;
    got.reserve(MUCH);
    EXPECT_EQ(c.read_exactly(got, MUCH), Got::DATA);
    EXPECT_EQ(got.size(), MUCH);
    EXPECT_EQ(got.find_first_not_of('w'), std::string::npos);
  }
};

void write_much(Fixture & f, uint64_t max_unsent, GNIO_ServerConfig * cfg) {
  gnio_server_config_default(cfg);
  cfg->limits.max_output_bytes = MUCH;
  cfg->limits.max_unsent_bytes = max_unsent;
  f.pause_on = "much";
  f.write_on_pause = MUCH;
}

} // namespace

// The connection keeps what the system has not room for, and the client that
// reads after all gets every octet.
TEST(ServerUnsent, WhatTheSystemHoldsForAStoppedReaderIsBounded) {
  GNIO_Limits defaults;
  gnio_limits_default(&defaults);
  for (uint64_t asked : {uint64_t{16 * 1024}, uint64_t{0}}) {
    SCOPED_TRACE(asked);
    const uint64_t bound = asked ? asked : defaults.max_unsent_bytes;
    Fixture f;
    GNIO_ServerConfig cfg;
    write_much(f, asked, &cfg);
    f.make(&cfg);
    f.add_loop();
    Stopped one;
    ASSERT_NO_FATAL_FAILURE(one.ask(f, f.listen()));
    EXPECT_LE(one.unsent, bound + SEGMENT);
    one.read_it_all();
  }
}

TEST(ServerUnsent, AChangedBoundIsANewConnections) {
  Fixture f;
  GNIO_ServerConfig cfg;
  write_much(f, uint64_t{1} << 31, &cfg);
  f.make(&cfg);
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  cfg.limits.max_unsent_bytes = 16 * 1024;
  ASSERT_EQ(gnio_server_set_limits(f.s, &cfg.limits), GNIO_OK);
  Stopped one;
  ASSERT_NO_FATAL_FAILURE(one.ask(f, a));
  EXPECT_LE(one.unsent, 16 * 1024 + SEGMENT);
  one.read_it_all();
}

// A value past INT32_MAX leaves the system's own limits: what is held grows
// with what is written, which also shows that the client of these tests can
// tell the two apart.
TEST(ServerUnsent, ABoundPastTheOptionsLeavesTheSystemsOwn) {
  if (send_buffer_most() < 2 * 1024 * 1024) {
    GTEST_SKIP() << "tcp_wmem lets a send buffer grow to "
                 << send_buffer_most() << " here";
  }
  Fixture f;
  GNIO_ServerConfig cfg;
  write_much(f, uint64_t{1} << 31, &cfg);
  f.make(&cfg);
  f.add_loop();
  Stopped one;
  ASSERT_NO_FATAL_FAILURE(one.ask(f, f.listen()));
  EXPECT_GT(one.unsent, 512 * 1024u);
  one.read_it_all();
}
#else
TEST(ServerUnsent, WhatTheSystemHoldsForAStoppedReaderIsBounded) {
  GTEST_SKIP() << "TCP_NOTSENT_LOWAT and what is unsent are Linux's";
}
TEST(ServerUnsent, AChangedBoundIsANewConnections) {
  GTEST_SKIP() << "TCP_NOTSENT_LOWAT and what is unsent are Linux's";
}
TEST(ServerUnsent, ABoundPastTheOptionsLeavesTheSystemsOwn) {
  GTEST_SKIP() << "TCP_NOTSENT_LOWAT and what is unsent are Linux's";
}
#endif // __linux__

namespace {
[[maybe_unused]] bool under_valgrind() {
  const char * preload = std::getenv("LD_PRELOAD");
  return preload != nullptr && std::strstr(preload, "vgpreload") != nullptr;
}
} // namespace

/* ---- What the system holds unread ---------------------------------------------- */

#ifdef __linux__
namespace {
ClientSocket native_listener(int family, bool listening); // below
} // namespace

namespace {

const uint64_t MiB = 1024 * 1024;

// The sizes a socket's receive buffer starts with and grows to on this host.
struct ReceiveSizes {
  uint64_t least = 0;
  uint64_t first = 0;
  uint64_t most = 0;
  ReceiveSizes() {
    std::ifstream f("/proc/sys/net/ipv4/tcp_rmem");
    f >> least >> first >> most;
  }
};

// A client that uploads in bursts, which the system takes for a long path and
// gives a larger and larger receive buffer. The server reads all of it, and
// drops what it cannot echo: the client reads nothing.
struct Upload {
  Client c;
  TestLoop * loop = nullptr;
  int end = -1; // the server's socket
  uint64_t sent = 0;

  void connect(Fixture & f, TestLoop * t, const GCU_Socket_Address & a) {
    loop = t;
    const size_t before = f.accepted();
    ASSERT_TRUE(c.connect_to(a));
    ASSERT_TRUE(f.wait_accepted(before + 1));
    ASSERT_EQ(fcntl(c.fd, F_SETFL, fcntl(c.fd, F_GETFL) | O_NONBLOCK), 0);
    sockaddr_in mine{};
    socklen_t len = sizeof mine;
    ASSERT_EQ(getsockname(c.fd, reinterpret_cast<sockaddr *>(&mine), &len), 0);
    for (int fd = 0; fd < 4096 && end < 0; fd++) {
      sockaddr_in far_end{};
      len = sizeof far_end;
      if (getpeername(fd, reinterpret_cast<sockaddr *>(&far_end), &len) == 0
          && far_end.sin_family == AF_INET
          && far_end.sin_port == mine.sin_port) {
        end = fd;
      }
    }
    ASSERT_GE(end, 0);
  }

  // As much as the system takes now.
  void burst() {
    static const std::vector<char> piece(256 * 1024, 'u');
    ssize_t n = 0;
    while ((n = send(c.fd, piece.data(), piece.size(), MSG_NOSIGNAL)) > 0) {
      sent += static_cast<uint64_t>(n);
    }
    EXPECT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK) << errno;
  }

  // The receive buffer's size, between two of the loop's callbacks.
  uint64_t size() {
    int n = 0;
    loop->on_thread([&] {
      socklen_t len = sizeof n;
      EXPECT_EQ(getsockopt(end, SOL_SOCKET, SO_RCVBUF, &n, &len), 0);
    });
    return static_cast<uint64_t>(n);
  }

  // Whether the system has been told to keep the size (SO_BUF_LOCK, Linux
  // 5.14), as SO_RCVBUF tells it too.
  bool settled() {
    int which = 0;
    loop->on_thread([&] {
      socklen_t len = sizeof which;
      EXPECT_EQ(getsockopt(end, SOL_SOCKET, SO_BUF_LOCK, &which, &len), 0);
    });
    return (which & SOCK_RCVBUF_LOCK) != 0;
  }

  // Uploads until @p enough, or for @p limit; the largest size seen. The pause
  // is the round trip that the system measures.
  uint64_t upload(
      const std::function<bool()> & enough, std::chrono::milliseconds limit) {
    const auto over = std::chrono::steady_clock::now() + limit;
    uint64_t largest = size();
    while (!enough() && std::chrono::steady_clock::now() < over) {
      burst();
      std::this_thread::sleep_for(2ms);
      largest = std::max(largest, size());
    }
    return largest;
  }
};

// Whether this system tells that it keeps a buffer's size (Linux 5.14), and
// whether it can be told to: an emulator may pass on only the first.
bool size_lock(bool set) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  int which = SOCK_RCVBUF_LOCK;
  socklen_t len = sizeof which;
  const bool good =
      (!set || setsockopt(fd, SOL_SOCKET, SO_BUF_LOCK, &which, len) == 0)
      && getsockopt(fd, SOL_SOCKET, SO_BUF_LOCK, &which, &len) == 0;
  close(fd);
  return good;
}
#define NEEDS_SIZE_LOCK(set) \
  if (!size_lock(set)) \
  GTEST_SKIP() << "this system has no SO_BUF_LOCK"

void read_all(GNIO_ServerConfig * cfg, uint64_t max_unread) {
  gnio_server_config_default(cfg);
  cfg->limits.max_unread_bytes = max_unread;
}

} // namespace

// The system sizes the buffer until it is near the bound, which it never
// passes. A connection that then stops reading has no more than that waiting,
// and gets every octet when it goes on. A zeroed bound is the default.
TEST(ServerUnread, WhatTheSystemHoldsForAPausedUploadIsBounded) {
  NEEDS_SIZE_LOCK(false);
  GNIO_Limits defaults;
  gnio_limits_default(&defaults);
  const ReceiveSizes system;
  for (uint64_t asked : {uint64_t{512 * 1024}, uint64_t{0}}) {
    SCOPED_TRACE(asked);
    const uint64_t bound = asked ? asked : defaults.max_unread_bytes;
    if (system.most <= bound) {
      GTEST_SKIP() << "tcp_rmem lets a receive buffer grow to " << system.most
                   << " here";
    }
    Fixture f;
    GNIO_ServerConfig cfg;
    read_all(&cfg, asked);
    f.make(&cfg);
    TestLoop * t = f.add_loop();
    Upload one;
    ASSERT_NO_FATAL_FAILURE(one.connect(f, t, f.listen()));
    EXPECT_LE(one.size(), std::max(system.first * 2, bound));
    EXPECT_FALSE(one.settled()) << "the system does not size it";
    EXPECT_LE(one.upload([&] { return one.settled(); }, 30000ms), bound);
    // Up to half the bound the size is the system's, and how soon it is past
    // that is a matter of how fast this host reads.
    EXPECT_TRUE(one.settled() || one.size() <= bound / 2)
        << "at " << one.size();
    if (one.settled()) {
      const uint64_t kept = one.size();
      EXPECT_GT(kept, system.first);
      EXPECT_EQ(one.upload([] { return false; }, 500ms), kept);
    }

    GNIO_Conn * conn = f.peer(0)->conn;
    t->on_thread([&] { EXPECT_EQ(gnio_conn_pause_read(conn), GNIO_OK); });
    for (int i = 0; i < 20; i++) {
      one.burst();
      std::this_thread::sleep_for(10ms);
    }
    int waiting = 0;
    ASSERT_EQ(ioctl(one.end, FIONREAD, &waiting), 0);
    EXPECT_GT(waiting, 0);
    EXPECT_LE(static_cast<uint64_t>(waiting), bound);
    EXPECT_LE(one.size(), bound);
    t->on_thread([&] { EXPECT_EQ(gnio_conn_resume_read(conn), GNIO_OK); });
    EXPECT_TRUE(eventually(
        [&] { return stats_of(f.s).bytes_in == one.sent; }, 20000ms))
        << stats_of(f.s).bytes_in << " of " << one.sent;
  }
}

// A bound under the size a buffer starts with holds from there.
TEST(ServerUnread, ASmallBoundHoldsFromTheStart) {
  Fixture f;
  GNIO_ServerConfig cfg;
  read_all(&cfg, 48 * 1024);
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  Upload one;
  ASSERT_NO_FATAL_FAILURE(one.connect(f, t, f.listen()));
  EXPECT_EQ(one.size(), 48 * 1024u);
  EXPECT_EQ(one.upload([] { return false; }, 300ms), 48 * 1024u);
}

// A size that is within the bound and past half of it is kept as it is. Set, it
// would be the bound, or what net.core.rmem_max leaves of it.
TEST(ServerUnread, ASizeNearTheBoundIsKept) {
  NEEDS_SIZE_LOCK(true);
  Fixture f;
  GNIO_ServerConfig cfg;
  read_all(&cfg, uint64_t{1} << 31);
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  GCU_Socket_Address a = f.listen();
  Upload first;
  ASSERT_NO_FATAL_FAILURE(first.connect(f, t, a));
  const uint64_t starts = first.size();
  EXPECT_FALSE(first.settled());
  cfg.limits.max_unread_bytes = starts + starts / 2;
  ASSERT_EQ(gnio_server_set_limits(f.s, &cfg.limits), GNIO_OK);
  Upload one;
  ASSERT_NO_FATAL_FAILURE(one.connect(f, t, a));
  EXPECT_TRUE(one.settled());
  EXPECT_EQ(one.size(), starts);
  EXPECT_EQ(one.upload([] { return false; }, 300ms), starts);
}

// The system enlarges the buffer of a connection that nobody reads as well, for
// a peer that sends an octet at a time. The size is kept from when the holding
// read is full until the connection reads again.
TEST(ServerUnread, TheSizeIsKeptWhileNothingReads) {
  NEEDS_SIZE_LOCK(true);
  Fixture f;
  f.make();
  TestLoop * t = f.add_loop();
  Upload one;
  ASSERT_NO_FATAL_FAILURE(one.connect(f, t, f.listen()));
  GNIO_Conn * conn = f.peer(0)->conn;
  for (int i = 0; i < 2; i++) {
    SCOPED_TRACE(i);
    EXPECT_FALSE(one.settled());
    t->on_thread([&] { EXPECT_EQ(gnio_conn_pause_read(conn), GNIO_OK); });
    one.burst();
    EXPECT_TRUE(eventually([&] { return one.settled(); }));
    t->on_thread([&] { EXPECT_EQ(gnio_conn_resume_read(conn), GNIO_OK); });
    EXPECT_FALSE(one.settled()) << "the system sizes it again";
  }
}

namespace {

// A listener made elsewhere with buffer sizes of its own, 0 for none, and a
// connection of it, paused and resumed.
void paused_on_own_sizes(int receive, int send, int want_locks) {
  Fixture f;
  f.make();
  TestLoop * t = f.add_loop();
  ClientSocket fd = native_listener(AF_INET, false);
  ASSERT_NE(fd, CLIENT_INVALID);
  if (receive) {
    ASSERT_EQ(
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive, sizeof receive), 0);
  }
  if (send) {
    ASSERT_EQ(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &send, sizeof send), 0);
  }
  ASSERT_EQ(::listen(fd, 16), 0);
  GNIO_ListenerConfig lc = f.listener_config();
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_adopt_listener(f.s, static_cast<GCU_Socket_Native>(fd),
                GCU_SOCKET_IPV4, &lc, &l),
      GNIO_OK);
  GCU_Socket_Address a;
  ASSERT_EQ(gnio_listener_address(l, &a), GNIO_OK);
  Upload one;
  ASSERT_NO_FATAL_FAILURE(one.connect(f, t, a));
  const auto option = [&](int which) {
    int n = 0;
    t->on_thread([&] {
      socklen_t len = sizeof n;
      EXPECT_EQ(getsockopt(one.end, SOL_SOCKET, which, &n, &len), 0);
    });
    return n;
  };
  ASSERT_EQ(option(SO_BUF_LOCK), want_locks);
  const int receives = option(SO_RCVBUF);
  const int sends = option(SO_SNDBUF);
  GNIO_Conn * conn = f.peer(0)->conn;
  t->on_thread([&] { EXPECT_EQ(gnio_conn_pause_read(conn), GNIO_OK); });
  one.burst();
  EXPECT_TRUE(eventually([&] { return one.settled(); }));
  t->on_thread([&] { EXPECT_EQ(gnio_conn_resume_read(conn), GNIO_OK); });
  EXPECT_EQ(option(SO_BUF_LOCK), want_locks);
  (void)one.upload([] { return false; }, 300ms);
  if (receive) {
    EXPECT_EQ(option(SO_RCVBUF), receives);
  }
  if (send) {
    EXPECT_EQ(option(SO_SNDBUF), sends);
  }
}

} // namespace

// Sizes that were set on a listener before it was adopted are its owner's.
TEST(ServerUnread, AnAdoptedListenersOwnSizesAreKept) {
  NEEDS_SIZE_LOCK(true);
  paused_on_own_sizes(
      64 * 1024, 64 * 1024, SOCK_RCVBUF_LOCK | SOCK_SNDBUF_LOCK);
}

TEST(ServerUnread, TheSendBuffersOwnSizeIsNotLetGo) {
  NEEDS_SIZE_LOCK(true);
  paused_on_own_sizes(0, 64 * 1024, SOCK_SNDBUF_LOCK);
}

TEST(ServerUnread, AChangedBoundIsANewConnections) {
  Fixture f;
  GNIO_ServerConfig cfg;
  read_all(&cfg, 0);
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  GCU_Socket_Address a = f.listen();
  cfg.limits.max_unread_bytes = 48 * 1024;
  ASSERT_EQ(gnio_server_set_limits(f.s, &cfg.limits), GNIO_OK);
  Upload one;
  ASSERT_NO_FATAL_FAILURE(one.connect(f, t, a));
  EXPECT_EQ(one.size(), 48 * 1024u);
}

// A value past INT32_MAX leaves the system's own limits, which also shows that
// the client of these tests makes a buffer grow past a bound.
TEST(ServerUnread, ABoundPastTheOptionsLeavesTheSystemsOwn) {
  NEEDS_SIZE_LOCK(false);
  const ReceiveSizes system;
  if (system.most < 4 * MiB) {
    GTEST_SKIP() << "tcp_rmem lets a receive buffer grow to " << system.most
                 << " here";
  }
  Fixture f;
  GNIO_ServerConfig cfg;
  read_all(&cfg, uint64_t{1} << 31);
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  Upload one;
  ASSERT_NO_FATAL_FAILURE(one.connect(f, t, f.listen()));
  // The system gives more only to a reader that keeps up, which one under
  // Valgrind, ThreadSanitizer or an emulator (GNIO_TEST_SLOW) may not: there,
  // only that it was not told to keep the size.
#ifdef __SANITIZE_THREAD__
  const bool slow = true;
#else
  const bool slow =
      under_valgrind() || std::getenv("GNIO_TEST_SLOW") != nullptr;
#endif
  const uint64_t largest = one.upload(
      [&] { return one.size() > 2 * MiB; }, slow ? 2000ms : 30000ms);
  EXPECT_TRUE(slow || largest > 2 * MiB) << largest;
  EXPECT_FALSE(one.settled());
}
#else
TEST(ServerUnread, WhatTheSystemHoldsForAPausedUploadIsBounded) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, ASmallBoundHoldsFromTheStart) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, TheSizeIsKeptWhileNothingReads) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, ASizeNearTheBoundIsKept) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, AnAdoptedListenersOwnSizesAreKept) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, TheSendBuffersOwnSizeIsNotLetGo) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, AChangedBoundIsANewConnections) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
TEST(ServerUnread, ABoundPastTheOptionsLeavesTheSystemsOwn) {
  GTEST_SKIP() << "a receive buffer's size is told and kept on Linux alone";
}
#endif // __linux__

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
  // Not fatal: a connect can see the reset of a server that lost the socket.
  EXPECT_TRUE(c2.connect_to(a));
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
  // Not fatal: a refusal resets the socket, and the connect can see that. The
  // count is read before anything is sent, since whether the send or the read
  // saw the reset first would be a matter of timing too.
  EXPECT_TRUE(c3.connect_to(a));
  ASSERT_TRUE(eventually([&] { return stats_of(f.s).connections == 2; }));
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
  // A drain longer than the read below waits: the reset is the refusal's.
  ASSERT_EQ(gnio_server_stop(f.s, 20000), GNIO_OK);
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

// Whom a list trusts does not depend on which listener a client came to: one
// of every IPv6 source has no IPv4 client on it.
TEST(ServerProxy, AListOfIPv6SourcesTrustsNoIPv4Client) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix all6 = {};
  all6.address = addr("::");
  GNIO_ListenerConfig lc = f.listener_config();
  lc.dual_stack = true;
  lc.proxy_protocol = true;
  lc.proxy_sources = &all6;
  lc.proxy_source_count = 1;
  GCU_Socket_Address any6 = addr("::");
  GNIO_Listener * l6 = nullptr;
  if (gnio_server_listen(f.s, &any6, &lc, &l6) != GNIO_OK) {
    GTEST_SKIP() << "no IPv6 here";
  }
  GCU_Socket_Address bound6;
  ASSERT_EQ(gnio_listener_address(l6, &bound6), GNIO_OK);
  Client c;
  EXPECT_EQ(refused(c, addr("127.0.0.1", bound6.port)), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_source, 1u);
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
  EXPECT_EQ(stats_of(f.s).refused_handshakes, 1u);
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
  // Valgrind keeps the limit on descriptors itself, so the kernel accepts.
  if (under_valgrind()) {
    GTEST_SKIP() << "Valgrind does not run the kernel out of descriptors";
  }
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
  // A client connecting while the failure is reported is refused: the
  // listening socket is closed before the event.
  std::promise<GCU_Socket_Address> where;
  std::shared_future<GCU_Socket_Address> bound = where.get_future().share();
  std::atomic<int> during{-1}; // 1 connected, 0 refused
  f.on_event_hook = [&](const GNIO_ServerEvent & e) {
    if (e.kind != GNIO_SERVER_EVENT_LISTENER_FAILED
        || bound.wait_for(3000ms) != std::future_status::ready) {
      return;
    }
    Client c;
    during = c.connect_to(bound.get()) ? 1 : 0;
  };
  GCU_Socket_Address a = f.listen();
  where.set_value(a);
  ASSERT_TRUE(f.wait([&] { return !f.events.empty(); }, 3000ms));
  {
    std::lock_guard<std::mutex> lk(f.m);
    EXPECT_EQ(f.events[0].kind, GNIO_SERVER_EVENT_LISTENER_FAILED);
    EXPECT_EQ(f.events[0].os_error, g_accept_errno);
  }
  EXPECT_EQ(during.load(), 0) << "reported failed while still listening";
  EXPECT_EQ(stats_of(f.s).accept_errors, 1u);
  Client c;
  EXPECT_FALSE(c.connect_to(a)) << "the failed listener still accepts";
  EXPECT_TRUE(c.connect_reset);
}

// Every error the classification lists, and the default, on both tables.
namespace starve {
std::atomic<bool> refuse{false};
void * m(void *, size_t n) { return refuse ? nullptr : std::malloc(n ? n : 1); }
void * c(void *, size_t n, size_t z) {
  return refuse ? nullptr : std::calloc(n ? n : 1, z ? z : 1);
}
void * r(void *, void * p, size_t n) {
  return refuse ? nullptr : std::realloc(p, n ? n : 1);
}
void f(void *, void * p) { std::free(p); }
std::atomic<int> listener_failed{0};
std::atomic<int> last_error{0};
// The pause's timer cannot be started while this is set.
std::atomic<bool> no_timer{false};
std::atomic<int> timers_refused{0};
GCU_Loop_Result timer_start(GCU_Loop * loop, GCU_Loop_Op * op, uint64_t ms) {
  if (no_timer) {
    timers_refused++;
    return GCU_LOOP_ERR_OOM;
  }
  return gcu_loop_timer_start(loop, op, ms);
}

// Set to run out of memory (and, with the second, of the pause's timer too)
// from the loop's first accept on. Set after listening returns, the loop's
// thread may or may not have taken the new socket's memory already.
std::atomic<bool> short_at_accept{false};
std::atomic<bool> untimed_at_accept{false};
GCU_Loop_Result accept_start(
    GCU_Loop * loop, GCU_Loop_Op * op, GCU_Socket * listener) {
  if (short_at_accept.exchange(false)) {
    no_timer = untimed_at_accept.load();
    refuse = true;
  }
  return gcu_loop_accept(loop, op, listener);
}

// A server whose allocator can be made to refuse everything, listening on
// one loop of its own.
struct Server {
  GNIO_Allocator a{nullptr, m, c, r, f};
  GNIO_Server * s = nullptr;
  GCU_Socket_Address bound{};

  void make(bool seam_timer, bool short_from_the_first = false,
      bool untimed_too = false) {
    short_at_accept = short_from_the_first;
    untimed_at_accept = untimed_too;
    refuse = false;
    no_timer = false;
    listener_failed = 0;
    timers_refused = 0;
    GNIO_ServerConfig sc;
    gnio_server_config_default(&sc);
    sc.allocator = &a;
    sc.on_event = [](void *, const GNIO_ServerEvent * e) {
      if (e->kind == GNIO_SERVER_EVENT_LISTENER_FAILED) {
        listener_failed++;
        last_error = e->os_error;
      }
    };
    ASSERT_EQ(gnio_server_create(&sc, &s), GNIO_OK);
    if (seam_timer) {
      s->timer_start = timer_start;
    }
    s->accept_start = accept_start;
    ASSERT_EQ(gnio_server_run_threads(s, 1), GNIO_OK);
    GCU_Socket_Address addr;
    gcu_socket_address_loopback(&addr, GCU_SOCKET_IPV4, 0);
    GNIO_ListenerConfig lc;
    std::memset(&lc, 0, sizeof lc);
    lc.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                       void ** ctx) {
      std::memset(h, 0, sizeof *h);
      *ctx = nullptr;
      return GNIO_OK;
    };
    GNIO_Listener * l = nullptr;
    ASSERT_EQ(gnio_server_listen(s, &addr, &lc, &l), GNIO_OK);
    ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  }

  ~Server() {
    refuse = false;
    no_timer = false;
    if (!s) {
      return;
    }
    EXPECT_EQ(gnio_server_stop(s, 0), GNIO_OK);
    EXPECT_EQ(gnio_server_join(s), GNIO_OK);
    size_t left = 0;
    EXPECT_EQ(gnio_server_destroy(s, &left), GNIO_OK) << left;
  }

  std::string counts() {
    GNIO_ServerStats st = stats_of(s);
    std::string out = "accepted " + std::to_string(st.accepted)
        + ", accept_errors " + std::to_string(st.accept_errors)
        + ", backoffs " + std::to_string(st.backoffs) + ", refused_memory "
        + std::to_string(st.refused_memory) + ", listener failed "
        + std::to_string(listener_failed.load()) + " (error "
        + std::to_string(last_error.load()) + ")";
    return out;
  }

  // A client connects while memory is short: what it gets, within 3 s (the
  // first accept fails at once, and a later one is never more than the
  // backoff's ceiling, 1 s, away).
  // It sends nothing: a send that meets the reset takes its error, and the
  // read after it sees only the end, which would hide whether the server
  // reset or closed.
  Got starved_client() {
    Client cl;
    if (!cl.connect_to(bound)) {
      return cl.connect_reset ? Got::RESET : Got::TIMEOUT;
    }
    std::string got;
    return cl.read(got, 3000);
  }

  // Memory is back: clients connect until one is accepted. A client that
  // arrives while an accept refused just before is still being handled is
  // reset with the backlog, as any refused connection is, so a few tries
  // are allowed; each try that is not accepted must have been told. The
  // connection accepted has no handler and ends at once, which the connect
  // itself can see as a reset: the server's count, taken first, tells the two
  // apart.
  bool recovers() {
    for (int i = 0; i < 5; i++) {
      Client cl;
      if (!cl.connect_to(bound)) {
        if (!cl.connect_reset) {
          return false;
        }
        if (stats_of(s).accepted >= 1) {
          return true;
        }
        continue;
      }
      if (eventually([&] { return stats_of(s).accepted >= 1; }, 2000ms)) {
        return true;
      }
      std::string got;
      Got g = cl.read(got, 100);
      if (g != Got::RESET && g != Got::END) {
        return false; // neither accepted nor told
      }
    }
    return false;
  }
};
} // namespace starve

// Memory short from the moment the server listens: the loop's accept takes
// the new socket's memory before the connection, so the connection would
// stay in the backlog, its client connected and answered by nothing for as
// long as memory stays short. Net takes it out by the listening socket's own
// handle and resets it, counted as refused for memory; once memory returns,
// the listener accepts again.
TEST(ServerBackoff, AConnectionWaitingOnMemoryIsResetNotLeftSilent) {
  starve::Server sv;
  ASSERT_NO_FATAL_FAILURE(sv.make(false, true));
  Got g = sv.starved_client();
  EXPECT_EQ(g, Got::RESET) << "the client was not reset (1 is an end, 3 a "
                              "wait): " << sv.counts();
  // Counted before the reset, so already visible.
  GNIO_ServerStats st = stats_of(sv.s);
  EXPECT_GE(st.refused_memory, 1u)
      << "the refusal is not visible to an operator";
  EXPECT_GE(st.accept_errors, 1u);
  EXPECT_EQ(st.accepted, 0u);
  starve::refuse = false;
  EXPECT_TRUE(sv.recovers()) << "the listener did not recover: "
                             << sv.counts();
}

// Memory short for the pause's timer as well (the loop's timer queue cannot
// grow): the loop is not going away, so the listener stays, accepting again
// at once instead of pausing, and still resets what waits; once the timer
// can start, it pauses as before, and once memory is back it accepts.
TEST(ServerBackoff, APauseWhoseTimerCannotStartKeepsTheListener) {
  starve::Server sv;
  ASSERT_NO_FATAL_FAILURE(sv.make(true, true, true));
  Got g = sv.starved_client();
  EXPECT_EQ(g, Got::RESET) << "the client was not reset (1 is an end, 3 a "
                              "wait): " << sv.counts();
  // The reset comes first (the backlog is shed before the pause is asked
  // for), so the client can see it before the loop has tried the timer.
  EXPECT_TRUE(eventually([] { return starve::timers_refused.load() >= 1; },
      2000ms)) << "the pause's timer was never tried: " << sv.counts();
  EXPECT_EQ(starve::listener_failed.load(), 0) << sv.counts();
  starve::no_timer = false;
  starve::refuse = false;
  EXPECT_TRUE(sv.recovers()) << "the listener did not recover: "
                             << sv.counts();
  EXPECT_EQ(starve::listener_failed.load(), 0);
}

#ifdef _WIN32
TEST(ServerBackoff, ADescriptorShortageWhosePauseCannotBeTimedFailsTheListener) {
  GTEST_SKIP() << "no limit on descriptors (RLIMIT_NOFILE) to run an accept out of them";
}
#else
// Descriptors short, and the pause's timer cannot start either: an accept
// again at once would fail the same way, since the connection that failed
// it is still in the backlog, and spin. The listener fails instead, and
// says so, once.
TEST(ServerBackoff, ADescriptorShortageWhosePauseCannotBeTimedFailsTheListener) {
  starve::Server sv;
  ASSERT_NO_FATAL_FAILURE(sv.make(true));
  Client c;
  ASSERT_TRUE(c.open(AF_INET));
  struct rlimit old;
  ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &old), 0);
  int probe = dup(0);
  ASSERT_GE(probe, 0);
  close(probe);
  struct rlimit low = old;
  low.rlim_cur = static_cast<rlim_t>(probe) + 8;
  std::vector<int> fill;
  starve::no_timer = true;
  (void)setrlimit(RLIMIT_NOFILE, &low);
  for (;;) {
    int x = dup(0);
    if (x < 0) {
      break;
    }
    fill.push_back(x);
  }
  bool connected = c.connect_to(sv.bound);
  bool failed = eventually([] { return starve::listener_failed.load() == 1; },
      3000ms);
  size_t errors = stats_of(sv.s).accept_errors;
  std::this_thread::sleep_for(300ms);
  size_t errors_later = stats_of(sv.s).accept_errors;
  for (int x : fill) {
    close(x);
  }
  (void)setrlimit(RLIMIT_NOFILE, &old);
  starve::no_timer = false;
  // The listener closes as it fails, which resets the connection waiting in
  // its backlog: a blocking connect can see that reset itself.
  EXPECT_TRUE(connected || c.connect_reset);
  EXPECT_TRUE(failed) << sv.counts();
  EXPECT_EQ(starve::last_error.load(), EMFILE);
  EXPECT_GE(starve::timers_refused.load(), 1);
  EXPECT_LE(errors, 2u) << "accepted again at once: " << sv.counts();
  EXPECT_EQ(errors_later, errors) << "still accepting: " << sv.counts();
  EXPECT_EQ(starve::listener_failed.load(), 1);
}
#endif

// A wrapper of the shed's close: at each close, the connection must already
// be counted, and its descriptor closed on exec.
namespace shedseen {
std::atomic<size_t> closes{0};
std::atomic<size_t> counted_late{0};
std::atomic<size_t> inheritable{0};
void close_after_count(GNIO_Server * s, intptr_t h) {
  size_t k = ++closes;
  if (stats_of(s).refused_memory < k) {
    counted_late++;
  }
#ifndef _WIN32
  int fl = fcntl(static_cast<int>(h), F_GETFD);
  if (fl < 0 || !(fl & FD_CLOEXEC)) {
    inheritable++;
  }
#endif
  gnio_server_shed_close(s, h);
}
} // namespace shedseen

// More connections wait than one shed takes (64): the first takes 64, the
// pause after it the rest, so two pauses suffice for 100. Each is counted
// before it is reset, and each client is reset, not closed.
TEST(ServerBackoff, AShedTakesSixtyFourAtOnceAndResetsEachCounted) {
  starve::refuse = false;
  starve::no_timer = false;
  GNIO_Allocator a{nullptr, starve::m, starve::c, starve::r, starve::f};
  GNIO_ServerConfig sc;
  gnio_server_config_default(&sc);
  sc.allocator = &a;
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(&sc, &s), GNIO_OK);
  s->shed_close = shedseen::close_after_count;
  shedseen::closes = 0;
  shedseen::counted_late = 0;
  shedseen::inheritable = 0;
  TestLoop t;
  t.gated = true; // the listener starts only once the backlog is full
  t.alloc = &a;   // and its accepts take their sockets' memory from it
  t.start(s, true);
  ASSERT_NE(t.loop, nullptr);
  GCU_Socket_Address addr;
  gcu_socket_address_loopback(&addr, GCU_SOCKET_IPV4, 0);
  GNIO_ListenerConfig lc;
  std::memset(&lc, 0, sizeof lc);
  lc.backlog = 512;
  lc.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
                     void **) { return GNIO_ERR_REFUSED; };
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_listen(s, &addr, &lc, &l), GNIO_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  const size_t N = 100;
  std::vector<std::unique_ptr<Client>> clients;
  for (size_t i = 0; i < N; i++) {
    clients.emplace_back(new Client);
    ASSERT_TRUE(clients.back()->connect_to(bound)) << i;
  }
  starve::refuse = true;
  t.open_gate();
  // The second pause is counted just after the shed before it.
  bool all = eventually([&] {
    GNIO_ServerStats now = stats_of(s);
    return now.refused_memory >= N && now.backoffs >= 2;
  }, 3000ms);
  GNIO_ServerStats st = stats_of(s);
  EXPECT_TRUE(all) << st.refused_memory << " of " << N << " shed";
  EXPECT_EQ(st.refused_memory, N);
  EXPECT_EQ(st.backoffs, 2u) << "one shed per pause takes 64";
  EXPECT_EQ(shedseen::closes.load(), N);
  EXPECT_EQ(shedseen::counted_late.load(), 0u) << "reset before counted";
  EXPECT_EQ(shedseen::inheritable.load(), 0u) << "open to a child's exec";
  size_t reset = 0;
  for (auto & cl : clients) {
    std::string got;
    reset += cl->read(got, 1000) == Got::RESET;
  }
  EXPECT_EQ(reset, N) << "closed rather than reset";
  starve::refuse = false;
  EXPECT_EQ(gnio_server_stop(s, 0), GNIO_OK);
  t.finish();
  size_t left = 0;
  EXPECT_EQ(gnio_server_destroy(s, &left), GNIO_OK) << left;
}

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
      {10057, GNIO_ACCEPT_RETRY},
      {10038, GNIO_ACCEPT_FATAL}, {10022, GNIO_ACCEPT_FATAL},
      {10009, GNIO_ACCEPT_FATAL}, {6, GNIO_ACCEPT_FATAL},
      {87, GNIO_ACCEPT_FATAL},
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
  // The socket's own local address is the listener's, not the header's.
  EXPECT_EQ(p->info.socket_local.port, a.port);
  EXPECT_EQ(std::memcmp(p->info.socket_local.bytes, a.bytes, 4), 0);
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
  GNIO_AddressPrefix nine = prefix("127.0.0.0", 9);
  GNIO_ListenerConfig lc2 = proxy_config(g, &nine);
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

// The count that holds the server while a loop is detached is given back once
// the loop's memory has been: another thread may destroy the server as soon as
// nothing is counted. Seen from the free itself, both when the loop is freed at
// once and when its watch frees it.
TEST(ServerLoops, ADetachedLoopIsCountedUntilItIsFreed) {
  struct Watched {
    GNIO_Allocator a;
    GNIO_Server * s = nullptr;
    bool watching = false;
    std::vector<size_t> releasing; // at each free
  } w;
  w.a = *gnio_allocator_default();
  w.a.ctx = &w;
  w.a.malloc_fn = [](void *, size_t n) -> void * {
    return gnio_allocator_default()->malloc_fn(
        gnio_allocator_default()->ctx, n);
  };
  w.a.calloc_fn = [](void *, size_t n, size_t size) -> void * {
    return gnio_allocator_default()->calloc_fn(
        gnio_allocator_default()->ctx, n, size);
  };
  w.a.realloc_fn = [](void *, void * p, size_t n) -> void * {
    return gnio_allocator_default()->realloc_fn(
        gnio_allocator_default()->ctx, p, n);
  };
  w.a.free_fn = [](void * ctx, void * p) {
    Watched * self = static_cast<Watched *>(ctx);
    if (self->watching) {
      self->releasing.push_back(self->s->loops_releasing);
    }
    gnio_allocator_default()->free_fn(gnio_allocator_default()->ctx, p);
  };
  GNIO_ServerConfig config;
  gnio_server_config_default(&config);
  config.allocator = &w.a;
  ASSERT_EQ(gnio_server_create(&config, &w.s), GNIO_OK);
  for (bool destroyed_first : {true, false}) {
    SCOPED_TRACE(destroyed_first);
    GCU_Loop * gcu = nullptr;
    GNIO_Loop * loop = nullptr;
    ASSERT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
    ASSERT_EQ(gnio_server_attach_loop(w.s, gcu, &loop), GNIO_OK);
    if (destroyed_first) {
      ASSERT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
    }
    w.releasing.clear();
    w.watching = true;
    EXPECT_EQ(gnio_server_detach_loop(loop), GNIO_OK);
    if (!destroyed_first) {
      ASSERT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
    }
    w.watching = false;
    const std::vector<size_t> while_counted = {1};
    EXPECT_EQ(w.releasing, while_counted);
    EXPECT_EQ(gnio_server_outstanding(w.s), 0u);
  }
  EXPECT_EQ(gnio_server_destroy(w.s, nullptr), GNIO_OK);
}

// An operation posted to the server goes to the first loop that will run it,
// on that loop's thread; with none it is refused, and never completed.
TEST(ServerLoops, APostGoesToALoopThatTakesIt) {
  struct Posted {
    GCU_Loop_Op op;
    std::atomic<int> calls{0};
    std::thread::id thread;
    GCU_Loop_Result status = GCU_LOOP_OK;
  } p;
  auto again = [&p] {
    gcu_loop_op_init(&p.op, [](GCU_Loop_Op * op, void * ud) {
      Posted * self = static_cast<Posted *>(ud);
      self->thread = std::this_thread::get_id();
      self->status = op->result.status;
      self->calls++;
    }, &p);
  };
  Fixture f;
  f.make();
  again();
  EXPECT_EQ(gnio_server_post(nullptr, &p.op), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_post(f.s, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_post(f.s, &p.op), GNIO_ERR_REFUSED);

  TestLoop * a = f.add_loop();
  TestLoop * b = f.add_loop();
  std::thread::id on_a;
  std::thread::id on_b;
  a->on_thread([&] { on_a = std::this_thread::get_id(); });
  b->on_thread([&] { on_b = std::this_thread::get_id(); });
  EXPECT_EQ(gnio_server_post(f.s, &p.op), GNIO_OK);
  ASSERT_TRUE(eventually([&] { return p.calls == 1; }));
  EXPECT_EQ(p.thread, on_a);
  EXPECT_EQ(p.status, GCU_LOOP_OK);

  a->end(); // destroyed, and still attached
  again();
  EXPECT_EQ(gnio_server_post(f.s, &p.op), GNIO_OK);
  ASSERT_TRUE(eventually([&] { return p.calls == 2; }));
  EXPECT_EQ(p.thread, on_b);

  b->end();
  again();
  EXPECT_EQ(gnio_server_post(f.s, &p.op), GNIO_ERR_REFUSED);
  EXPECT_EQ(p.calls, 2);
}

// One posted to a loop that is then destroyed is completed all the same.
TEST(ServerLoops, APostToALoopThatIsDestroyedIsCancelled) {
  GCU_Loop * gcu = nullptr;
  GNIO_Loop * loop = nullptr;
  Fixture f;
  f.make();
  ASSERT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
  ASSERT_EQ(gnio_server_attach_loop(f.s, gcu, &loop), GNIO_OK);
  GCU_Loop_Op op;
  GCU_Loop_Result status = GCU_LOOP_OK;
  gcu_loop_op_init(&op, [](GCU_Loop_Op * o, void * ud) {
    *static_cast<GCU_Loop_Result *>(ud) = o->result.status;
  }, &status);
  ASSERT_EQ(gnio_server_post(f.s, &op), GNIO_OK);
  EXPECT_EQ(status, GCU_LOOP_OK) << "not inside the call";
  ASSERT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
  EXPECT_EQ(status, GCU_LOOP_CANCELLED);
  EXPECT_EQ(gnio_server_detach_loop(loop), GNIO_OK);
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

// The cutil loop of an attached loop is the one attached.
TEST(ServerLoops, TheCutilLoopOfAnAttachedLoopIsTheOneAttached) {
  EXPECT_EQ(gnio_loop_cutil(nullptr), nullptr);
  Fixture f;
  f.make();
  TestLoop * t1 = f.add_loop();
  TestLoop * t2 = f.add_loop();
  EXPECT_EQ(gnio_loop_cutil(t1->loop), t1->gcu);
  EXPECT_EQ(gnio_loop_cutil(t2->loop), t2->gcu);
}

namespace {

struct Posted {
  std::mutex m;
  std::condition_variable cv;
  bool ran = false;
  std::thread::id thread;
};

void posted_cb(GCU_Loop_Op *, void * ud) {
  Posted * p = static_cast<Posted *>(ud);
  // Told under the lock: the waiter destroys both once it has it.
  std::lock_guard<std::mutex> lk(p->m);
  p->ran = true;
  p->thread = std::this_thread::get_id();
  p->cv.notify_all();
}

} // namespace

// The loops run_threads makes are reached through a connection's loop: work
// posted to each one's cutil loop runs on the thread its connection's
// on_open ran on, and two loops are two cutil loops.
TEST(ServerLoops, TheCutilLoopOfARunThreadsLoopRunsWorkOnItsThread) {
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(nullptr, &s), GNIO_OK);
  ASSERT_EQ(gnio_server_run_threads(s, 2), GNIO_OK);
  Fixture f; // only its protocol
  GNIO_ListenerConfig lc = f.listener_config();
  GCU_Socket_Address a = addr("127.0.0.1");
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_listen(s, &a, &lc, &l), GNIO_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);
  {
    Client c1;
    Client c2;
    ASSERT_TRUE(c1.connect_to(bound));
    expect_echo(c1, "one");
    ASSERT_TRUE(c2.connect_to(bound));
    expect_echo(c2, "two");
    ASSERT_EQ(f.accepted(), 2u);
    Peer * p[2] = {f.peer(0), f.peer(1)};
    ASSERT_NE(p[0]->info.loop, p[1]->info.loop) << "both on one loop";
    ASSERT_NE(p[0]->cutil_at_open, nullptr);
    ASSERT_NE(p[1]->cutil_at_open, nullptr);
    EXPECT_NE(p[0]->cutil_at_open, p[1]->cutil_at_open);
    EXPECT_EQ(p[0]->loop_at_open, p[0]->cutil_at_open);
    EXPECT_EQ(p[1]->loop_at_open, p[1]->cutil_at_open);
    for (Peer * peer : p) {
      Posted posted;
      GCU_Loop_Op op;
      gcu_loop_op_init(&op, posted_cb, &posted);
      ASSERT_EQ(gcu_loop_post(gnio_loop_cutil(peer->info.loop), &op),
          GCU_LOOP_OK);
      std::unique_lock<std::mutex> lk(posted.m);
      ASSERT_TRUE(posted.cv.wait_for(lk, 5000ms, [&] { return posted.ran; }));
      EXPECT_EQ(posted.thread, peer->open_thread);
    }
  }
  ASSERT_TRUE(eventually([&] { return stats_of(s).connections == 0; }));
  ASSERT_EQ(gnio_server_stop(s, 1000), GNIO_OK);
  ASSERT_EQ(gnio_server_join(s), GNIO_OK);
  EXPECT_EQ(gnio_server_destroy(s, nullptr), GNIO_OK);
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

// The outstanding count is what destroy refuses with, at every stage: loops,
// a listener, a connection served, and a hand-off its loop has not taken.
TEST(ServerDestroy, OutstandingIsTheCountDestroyRefusesWith) {
  EXPECT_EQ(gnio_server_outstanding(nullptr), 0u);
  Fixture f;
  f.make();
  auto same = [&](size_t want) {
    size_t refused_with = 0;
    size_t now = gnio_server_outstanding(f.s);
    if (now == 0) {
      ADD_FAILURE() << "nothing outstanding; destroy would free the server";
      return;
    }
    EXPECT_EQ(gnio_server_destroy(f.s, &refused_with), GNIO_ERR_REFUSED);
    EXPECT_EQ(now, refused_with);
    EXPECT_EQ(now, want);
  };
  EXPECT_EQ(gnio_server_outstanding(f.s), 0u);
  f.add_loop();                              // accepts, takes the first
  same(1);
  TestLoop * gated = f.add_loop(true, true); // runs once let
  same(2);
  GCU_Socket_Address a = f.listen();
  same(3);
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  same(4);
  Client c2;
  ASSERT_TRUE(c2.connect_to(a));
  ASSERT_TRUE(eventually([&] { return stats_of(f.s).handoffs == 1; }));
  same(5);
  gated->open_gate();
  expect_echo(c2, "two");
  same(5);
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
  raw_sockets_ready();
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

namespace {

// Accepts that complete with an error of the connection's own, on the loop as
// a real one does: the next `left` of them, each with the next of the list.
struct AbortedAccepts {
  static std::atomic<int> left;
  static GCU_Loop_Op post;
  static GCU_Loop_Op * accept;
  static int error(int i) {
#ifdef _WIN32
    const int list[] = {WSAECONNRESET, WSAECONNABORTED, 64, 1236};
#else
    const int list[] = {ECONNABORTED, EPROTO, EPERM, ETIMEDOUT};
#endif
    return list[i % 4];
  }
  static GCU_Loop_Result start(
      GCU_Loop * loop, GCU_Loop_Op * op, GCU_Socket * listener) {
    if (left.load() == 0) {
      return gcu_loop_accept(loop, op, listener);
    }
    accept = op;
    gcu_loop_op_init(&post, [](GCU_Loop_Op *, void *) {
      GCU_Loop_Op * a = accept;
      a->result.status = GCU_LOOP_ERR_OS;
      a->result.os_error = error(--left);
      a->result.accepted = nullptr;
      a->callback(a, a->user_data);
    }, nullptr);
    return gcu_loop_post(loop, &post);
  }
};
std::atomic<int> AbortedAccepts::left{0};
GCU_Loop_Op AbortedAccepts::post;
GCU_Loop_Op * AbortedAccepts::accept = nullptr;

} // namespace

// A client that aborted its connection before it was accepted costs one failed
// accept: the next connection is taken at once, with no pause, no event and
// the listener as it was.
TEST(ServerAcceptErrors, AConnectionAbortedBeforeItsAcceptDelaysNobody) {
  Fixture f;
  f.make();
  f.add_loop();
  AbortedAccepts::left = 1000;
  f.s->accept_start = AbortedAccepts::start;
  GCU_Socket_Address a = f.listen();
  Client c;
  EXPECT_TRUE(c.connect_to(a));
  expect_echo(c, "next");
  GNIO_ServerStats st = stats_of(f.s);
  EXPECT_EQ(st.accept_errors, 1000u);
  EXPECT_EQ(st.backoffs, 0u);
  EXPECT_EQ(st.accepted, 1u);
  std::lock_guard<std::mutex> lk(f.m);
  EXPECT_TRUE(f.events.empty());
}

// The same with real connections: they are reset while the only loop is held,
// so that they are in the backlog, or its accept, when it comes to them. Linux
// hands such a connection over, and its first read reports the reset; on Windows
// the accept fails.
TEST(ServerAcceptErrors, ConnectionsResetInTheBacklogLeaveTheListenerServing) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  std::promise<void> held;
  std::promise<void> go;
  struct Hold {
    std::promise<void> * held;
    std::shared_future<void> go;
  } hold{&held, go.get_future().share()};
  GCU_Loop_Op op;
  gcu_loop_op_init(&op, [](GCU_Loop_Op *, void * ud) {
    Hold * h = static_cast<Hold *>(ud);
    h->held->set_value();
    h->go.wait();
  }, &hold);
  ASSERT_EQ(gnio_server_post(f.s, &op), GNIO_OK);
  held.get_future().wait();
  for (int i = 0; i < 20; i++) {
    Client gone;
    EXPECT_TRUE(gone.connect_to(a)) << i;
    struct linger lg = {1, 0};
    EXPECT_EQ(setsockopt(gone.fd, SOL_SOCKET, SO_LINGER,
                  reinterpret_cast<const char *>(&lg), sizeof lg),
        0);
  }
  Client c;
  EXPECT_TRUE(c.connect_to(a));
  go.set_value();
  expect_echo(c, "served");
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }))
      << "a connection that was reset is still held";
  EXPECT_EQ(stats_of(f.s).backoffs, 0u)
      << "the first for error " << f.first_event_error();
  Client later;
  ASSERT_TRUE(later.connect_to(a));
  expect_echo(later, "still listening");
  std::lock_guard<std::mutex> lk(f.m);
  EXPECT_TRUE(f.events.empty());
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

TEST(ServerAdopt, AWrongFamilyIsRefusedAndLeftOpen) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig lc = f.listener_config();
  ClientSocket v6 = native_listener(AF_INET6, true);
  if (v6 == CLIENT_INVALID) {
    GTEST_SKIP() << "this host cannot listen on IPv6 loopback";
  }
  EXPECT_EQ(gnio_server_adopt_listener(f.s,
                static_cast<GCU_Socket_Native>(v6), GCU_SOCKET_IPV4, &lc,
                nullptr),
      GNIO_ERR_INVALID);
  EXPECT_TRUE(still_open(v6));
  client_close(v6);
}

TEST(ServerAdopt, ANonListenerOrABadConfigurationIsRefusedAndLeftOpen) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig lc = f.listener_config();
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

/* ---- IPv6 ---------------------------------------------------------------------- */

namespace {

bool loopback_ipv6() {
  ClientSocket fd = native_listener(AF_INET6, true);
  if (fd == CLIENT_INVALID) {
    return false;
  }
  client_close(fd);
  return true;
}

std::string unhex(const char * h) {
  std::string out;
  for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
    out.push_back(static_cast<char>(std::stoi(std::string(h + i, 2), nullptr, 16)));
  }
  return out;
}

} // namespace

TEST(ServerIPv6, ServesAClientAndReportsItsAddresses) {
  if (!loopback_ipv6()) {
    GTEST_SKIP() << "this host cannot listen on IPv6 loopback";
  }
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen(nullptr, "::1");
  ASSERT_EQ(a.family, GCU_SOCKET_IPV6);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "six");
  Peer * p = f.peer(0);
  ASSERT_NE(p, nullptr);
  GCU_Socket_Address one = addr("::1");
  EXPECT_EQ(p->info.peer.family, GCU_SOCKET_IPV6);
  EXPECT_EQ(std::memcmp(p->info.peer.bytes, one.bytes, 16), 0);
  EXPECT_EQ(p->info.socket_local.family, GCU_SOCKET_IPV6);
  EXPECT_EQ(p->info.socket_local.port, a.port);
  EXPECT_EQ(std::memcmp(p->info.socket_local.bytes, one.bytes, 16), 0);
}

// IPv6 clients are counted per /64: two addresses in one /64 share the
// per-address cap, an address in the next /64 has its own. Shown through
// version 1 PROXY TCP6 headers, since a loopback has one IPv6 address.
TEST(ServerIPv6, ClientsInOneSlash64ShareTheirCap) {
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
  ASSERT_TRUE(c1.connect_to(a));
  ASSERT_TRUE(c1.send_text("PROXY TCP6 2001:db8::1:0:0:1 2001:db8::ff 5000 80\r\n"));
  expect_echo(c1, "one");
  Peer * p = f.peer(0);
  ASSERT_NE(p, nullptr);
  GCU_Socket_Address whole = addr("2001:db8::1:0:0:1");
  EXPECT_EQ(p->info.peer.family, GCU_SOCKET_IPV6);
  EXPECT_EQ(std::memcmp(p->info.peer.bytes, whole.bytes, 16), 0)
      << "the connection is told the whole address, not its /64";
  Client c2; // the same /64, another address in it
  EXPECT_EQ(refused(c2, a, "PROXY TCP6 2001:db8::ffff:2 2001:db8::ff 5001 80\r\n"),
      Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_address, 1u);
  Client c3; // the next /64
  ASSERT_TRUE(c3.connect_to(a));
  ASSERT_TRUE(c3.send_text("PROXY TCP6 2001:db8:0:1::1 2001:db8::ff 5002 80\r\n"));
  expect_echo(c3, "three");
  EXPECT_EQ(stats_of(f.s).refused_address, 1u);
}

/* ---- PROXY headers as a proxy writes them --------------------------------------- */

// Headers HAProxy 3.0.11 wrote (`send-proxy`, `send-proxy-v2` with and
// without `proxy-v2-options crc32c,unique-id`), each followed by the bytes
// the client sent, "hello\n": taken whole, the connection told who the
// header names, and what followed the header passed on.
TEST(ServerProxy, HeadersAProxyWroteAreTaken) {
  struct Capture {
    const char * hex;
    GCU_Socket_Family family;
    uint16_t peer_port;
    uint16_t local_port;
  };
  const Capture caps[] = {
      // version 2, TCP over IPv4, with a checksum
      {"0d0a0d0a000d0a515549540a211100137f0000017f0000019c411f410300045fa9d775"
       "68656c6c6f0a", GCU_SOCKET_IPV4, 40001, 8001},
      // version 2, TCP over IPv6, with a checksum
      {"0d0a0d0a000d0a515549540a2121002b0000000000000000000000000000000100000000"
       "0000000000000000000000019c421f420300049334a44e68656c6c6f0a",
       GCU_SOCKET_IPV6, 40002, 8002},
      // version 1, TCP4
      {"50524f58592054435034203132372e302e302e31203132372e302e302e312034303030"
       "3320383030330d0a68656c6c6f0a", GCU_SOCKET_IPV4, 40003, 8003},
      // version 1, TCP6
      {"50524f58592054435036203a3a31203a3a3120343030303420383030340d0a68656c6c"
       "6f0a", GCU_SOCKET_IPV6, 40004, 8004},
      // version 2, TCP over IPv4, no fields
      {"0d0a0d0a000d0a515549540a2111000c7f0000017f0000019c451f4568656c6c6f0a",
       GCU_SOCKET_IPV4, 40005, 8005},
      // version 2 with a checksum and a unique ID
      {"0d0a0d0a000d0a515549540a211100447f0000017f0000019c461f46030004b00d696b"
       "05002e37463030303030313a394334365f37463030303030313a314634365f36423141"
       "414234325f303030353a3030304368656c6c6f0a", GCU_SOCKET_IPV4, 40006, 8006},
  };
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  size_t i = 0;
  for (const Capture & cap : caps) {
    SCOPED_TRACE(cap.peer_port);
    Client c;
    ASSERT_TRUE(c.connect_to(a));
    ASSERT_TRUE(c.send_text(unhex(cap.hex)));
    std::string got;
    EXPECT_EQ(c.read_exactly(got, 6), Got::DATA);
    EXPECT_EQ(got, "hello\n");
    ASSERT_TRUE(f.wait_accepted(i + 1));
    Peer * p = f.peer(i++);
    EXPECT_TRUE(p->info.proxied);
    EXPECT_EQ(p->info.peer.family, cap.family);
    EXPECT_EQ(p->info.peer.port, cap.peer_port);
    EXPECT_EQ(p->info.local.port, cap.local_port);
  }
  EXPECT_EQ(stats_of(f.s).refused_header, 0u);
}

// A version 2 header longer than the connection's buffer (16 bytes; a
// PROXY listener reads into at least 128): the buffer grows to the length
// the header states, and the header is taken whole.
TEST(ServerProxy, AVersion2HeaderLongerThanTheBufferIsTaken) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.hold_bytes = 16;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  // PROXY, TCP over IPv4, 192.0.2.1:5000 to 198.51.100.2:80, then a 280-byte
  // NOOP field: 311 bytes.
  std::string h = unhex("0d0a0d0a000d0a515549540a21110127"
                        "c0000201c633640213880050");
  h.push_back(0x04);
  h.push_back(0x01);
  h.push_back(0x18);
  h.append(280, 'x');
  ASSERT_EQ(h.size(), 311u);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text(h + "hi"));
  std::string got;
  EXPECT_EQ(c.read_exactly(got, 2), Got::DATA);
  EXPECT_EQ(got, "hi");
  ASSERT_TRUE(f.wait_accepted(1));
  Peer * p = f.peer(0);
  EXPECT_EQ(p->info.peer.port, 5000);
  EXPECT_EQ(p->info.local.port, 80);
  EXPECT_EQ(stats_of(f.s).refused_header, 0u);
}

/* ---- Memory and limits ---------------------------------------------------------- */

// The helpers' own control: a reset that reaches the client before its text
// is sent is still a reset. The send reports it, and a read after that sees
// only an end of stream, so a loaded machine, where the reset often wins,
// once read a refusal as an orderly end. Here the reset is made to win.
TEST(ServerLimits, AResetBeforeTheClientSendsIsAReset) {
  raw_sockets_ready();
  ClientSocket l = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_NE(l, CLIENT_INVALID);
  struct sockaddr_in sin;
  std::memset(&sin, 0, sizeof sin);
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof sin;
  ASSERT_EQ(bind(l, reinterpret_cast<struct sockaddr *>(&sin), sizeof sin), 0);
  ASSERT_EQ(listen(l, 1), 0);
  ASSERT_EQ(getsockname(l, reinterpret_cast<struct sockaddr *>(&sin), &len), 0);
  GCU_Socket_Address a = addr("127.0.0.1", ntohs(sin.sin_port));
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ClientSocket taken = accept(l, nullptr, nullptr);
  ASSERT_NE(taken, CLIENT_INVALID);
  struct linger lg = {1, 0};
  ASSERT_EQ(setsockopt(taken, SOL_SOCKET, SO_LINGER,
      reinterpret_cast<const char *>(&lg), sizeof lg), 0);
  client_close(taken);
  client_close(l);
  struct pollfd p;
  p.fd = c.fd;
  p.events = POLLIN;
  p.revents = 0;
  ASSERT_EQ(client_poll(&p, 5000), 1) << "the reset did not arrive";
  EXPECT_EQ(answer(c, "x"), Got::RESET);
}

// A budget lowered below what the server holds refuses the next connection
// for memory, at once; raised again, the next is served.
TEST(ServerLimits, ABudgetLoweredAtOnceRefusesAndRaisedServes) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  // Room for less than a connection, and pressed only when full, so that
  // the refusal is the allocation's and not the pressure's.
  GNIO_Limits low;
  gnio_limits_default(&low);
  size_t held = gnio_budget_in_use(gnio_server_budget(f.s));
  low.budget_bytes = held + 64;
  low.budget_pressure_permille = 1000;
  ASSERT_EQ(gnio_server_set_limits(f.s, &low), GNIO_OK);
  EXPECT_EQ(gnio_budget_limit(gnio_server_budget(f.s)), held + 64);
  EXPECT_FALSE(gnio_budget_pressed(gnio_server_budget(f.s)));
  Client c1;
  EXPECT_EQ(refused(c1, a, "x"), Got::RESET);
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).refused_memory == 1; }));
  EXPECT_EQ(f.accepted(), 0u);
  EXPECT_EQ(stats_of(f.s).refused_pressure, 0u);
  GNIO_Limits back;
  gnio_limits_default(&back);
  ASSERT_EQ(gnio_server_set_limits(f.s, &back), GNIO_OK);
  Client c2;
  ASSERT_TRUE(c2.connect_to(a));
  expect_echo(c2, "served");
  EXPECT_EQ(stats_of(f.s).refused_memory, 1u);
}

// While the budget is pressed a new connection is reset and counted as a
// pressure refusal, not a memory one (the budget still has room for it), and
// a connection already open goes on being served; once the bytes held fall
// below the share, new connections are served again.
TEST(ServerLimits, APressedBudgetRefusesNewConnectionsAndServesOpenOnes) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "before");
  GNIO_Budget * b = gnio_server_budget(f.s);
  const GNIO_Allocator * al = gnio_budget_allocator(b);
  // Half of a budget with a MiB to spare, so that a pressed budget is not
  // a full one: a connection would fit.
  GNIO_Limits lim;
  gnio_limits_default(&lim);
  lim.budget_bytes = gnio_budget_in_use(b) + 1024u * 1024u;
  lim.budget_pressure_permille = 500;
  ASSERT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_OK);
  EXPECT_FALSE(gnio_budget_pressed(b));
  void * ballast = al->malloc_fn(al->ctx, 600u * 1024u);
  ASSERT_NE(ballast, nullptr);
  ASSERT_TRUE(gnio_budget_pressed(b));
  Client c2;
  EXPECT_EQ(refused(c2, a, "x"), Got::RESET);
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).refused_pressure == 1; }));
  EXPECT_EQ(stats_of(f.s).refused_memory, 0u);
  EXPECT_EQ(f.accepted(), 1u);
  expect_echo(c1, "while pressed");
  al->free_fn(al->ctx, ballast);
  EXPECT_FALSE(gnio_budget_pressed(b));
  Client c3;
  ASSERT_TRUE(c3.connect_to(a));
  expect_echo(c3, "after");
  EXPECT_EQ(stats_of(f.s).refused_pressure, 1u);
}

// The share is the budget's from creation, and changes with the limits.
TEST(ServerLimits, ThePressureShareIsTheBudgets) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  EXPECT_EQ(cfg.limits.budget_pressure_permille, 875u);
  cfg.limits.budget_pressure_permille = 640;
  Fixture f;
  f.make(&cfg);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(f.s)), 640u);
  GNIO_Limits lim = cfg.limits;
  lim.budget_pressure_permille = 320;
  ASSERT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_OK);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(f.s)), 320u);
}

TEST(ServerLimits, APressureShareOverAThousandIsRefused) {
  for (uint64_t bad : {uint64_t{1001}, UINT64_MAX}) {
    GNIO_ServerConfig cfg;
    gnio_server_config_default(&cfg);
    cfg.limits.budget_pressure_permille = bad;
    GNIO_Server * s = nullptr;
    EXPECT_EQ(gnio_server_create(&cfg, &s), GNIO_ERR_INVALID) << bad;
    EXPECT_EQ(s, nullptr);
  }
  Fixture f;
  f.make();
  GNIO_Limits lim;
  gnio_limits_default(&lim);
  lim.budget_pressure_permille = 1001;
  EXPECT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(f.s)), 875u);
  lim.budget_pressure_permille = 1000;
  EXPECT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_OK);
  lim.budget_pressure_permille = 1;
  EXPECT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_OK);
}

// New buffer sizes apply to connections accepted after the change, and not
// to one already open.
TEST(ServerLimits, NewBufferSizesApplyToNewConnections) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "before");
  GNIO_Limits lim;
  gnio_limits_default(&lim);
  size_t before = f.peer(0)->room_at_open;
  EXPECT_EQ(before, lim.max_output_bytes);
  lim.max_output_bytes = 64;
  lim.hold_bytes = 16;
  ASSERT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_OK);
  Client c2;
  ASSERT_TRUE(c2.connect_to(a));
  expect_echo(c2, "after");
  EXPECT_EQ(f.peer(1)->room_at_open, 64u);
  // Reads come in pieces of at most the new holding size, and still echo.
  std::string longer(100, 'z');
  expect_echo(c2, longer);
  expect_echo(c1, longer);
  lim.hold_bytes = 0;
  EXPECT_EQ(gnio_server_set_limits(f.s, &lim), GNIO_ERR_INVALID);
}

/* ---- Changing a running server ------------------------------------------------ */

namespace {

bool same(const GNIO_Limits & a, const GNIO_Limits & b) {
  return std::memcmp(&a, &b, sizeof a) == 0;
}
bool same(const GNIO_Timeouts & a, const GNIO_Timeouts & b) {
  return std::memcmp(&a, &b, sizeof a) == 0;
}

} // namespace

// Both structs are checked before either is applied, NULL leaves one alone,
// and the getters say what is in force.
TEST(ServerReconfigure, AppliesBothOrNeither) {
  Fixture f;
  f.make();
  GNIO_Limits was_l, is_l;
  GNIO_Timeouts was_t, is_t;
  ASSERT_EQ(gnio_server_limits(f.s, &was_l), GNIO_OK);
  ASSERT_EQ(gnio_server_timeouts(f.s, &was_t), GNIO_OK);
  GNIO_Limits l = was_l;
  l.max_connections = 7;
  l.budget_bytes = 1u << 22;
  l.budget_pressure_permille = 600;
  GNIO_Timeouts t = was_t;
  t.handshake_ms = 1234;
  t.proxy_header_ms = 4321;

  GNIO_Limits bad_l = l;
  bad_l.hold_bytes = 0;
  GNIO_Timeouts bad_t = t;
  bad_t.proxy_header_ms = 0;
  EXPECT_EQ(gnio_server_reconfigure(f.s, &bad_l, &t, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_reconfigure(f.s, &l, &bad_t, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_reconfigure(nullptr, &l, &t, nullptr), GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_server_limits(f.s, &is_l), GNIO_OK);
  ASSERT_EQ(gnio_server_timeouts(f.s, &is_t), GNIO_OK);
  EXPECT_TRUE(same(is_l, was_l)) << "a refused call changed the limits";
  EXPECT_TRUE(same(is_t, was_t)) << "a refused call changed the timeouts";
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(f.s)), 875u);

  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  ASSERT_EQ(gnio_server_limits(f.s, &is_l), GNIO_OK);
  ASSERT_EQ(gnio_server_timeouts(f.s, &is_t), GNIO_OK);
  EXPECT_TRUE(same(is_l, was_l));
  EXPECT_TRUE(same(is_t, t));
  ASSERT_EQ(gnio_server_reconfigure(f.s, &l, nullptr, nullptr), GNIO_OK);
  ASSERT_EQ(gnio_server_limits(f.s, &is_l), GNIO_OK);
  ASSERT_EQ(gnio_server_timeouts(f.s, &is_t), GNIO_OK);
  EXPECT_TRUE(same(is_l, l));
  EXPECT_TRUE(same(is_t, t));
  EXPECT_EQ(gnio_budget_limit(gnio_server_budget(f.s)), 1u << 22);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(f.s)), 600u);
  EXPECT_EQ(gnio_server_reconfigure(f.s, nullptr, nullptr, nullptr), GNIO_OK);

  EXPECT_EQ(gnio_server_limits(f.s, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_limits(nullptr, &is_l), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_timeouts(f.s, nullptr), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_timeouts(nullptr, &is_t), GNIO_ERR_INVALID);

  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.timeouts.proxy_header_ms = 0;
  GNIO_Server * s = nullptr;
  EXPECT_EQ(gnio_server_create(&cfg, &s), GNIO_ERR_INVALID);
  EXPECT_EQ(s, nullptr);
}

// A change reaches nothing while another thread is inside the server: every
// write is under the lock an accept reads under.
TEST(ServerReconfigure, IsAppliedUnderTheServersLock) {
  Fixture f;
  f.make();
  GNIO_Limits l;
  gnio_limits_default(&l);
  l.max_connections = 3;
  GNIO_Timeouts t;
  gnio_timeouts_default(&t);
  t.handshake_ms = 1234;
  GCU_MUTEX_LOCK(f.s->lock);
  std::atomic<bool> done{false};
  std::thread changer([&] {
    EXPECT_EQ(gnio_server_reconfigure(f.s, &l, &t, nullptr), GNIO_OK);
    done = true;
  });
  std::this_thread::sleep_for(100ms);
  EXPECT_FALSE(done.load());
  EXPECT_EQ(f.s->limits.max_connections, 10000u);
  EXPECT_EQ(f.s->timeouts.handshake_ms, 10000u);
  GCU_MUTEX_UNLOCK(f.s->lock);
  changer.join();
  EXPECT_EQ(f.s->limits.max_connections, 3u);
  EXPECT_EQ(f.s->timeouts.handshake_ms, 1234u);
}

// An open connection keeps the PROXY header time it was accepted with; a new
// one takes the new time.
TEST(ServerReconfigure, AnOpenConnectionKeepsItsProxyHeaderTime) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.timeouts.proxy_header_ms = 500;
  Fixture f;
  f.make(&cfg);
  f.add_loop();
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig lc = proxy_config(f, &src);
  GCU_Socket_Address a = f.listen(&lc);
  Client old_one;
  ASSERT_TRUE(old_one.connect_to(a));
  ASSERT_TRUE(old_one.send_text("PROXY TCP4 192.0.2.1")); // and nothing more
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).accepted == 1; }));
  GNIO_Timeouts t = cfg.timeouts;
  t.proxy_header_ms = 60000;
  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  std::string got;
  EXPECT_EQ(old_one.read_to_end(got, 5000), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_header, 1u);
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 0; }));

  Client kept;
  ASSERT_TRUE(kept.connect_to(a));
  ASSERT_TRUE(kept.send_text("PROXY TCP4 192.0.2.1"));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }));
  t.proxy_header_ms = 100;
  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  Client new_one;
  ASSERT_TRUE(new_one.connect_to(a));
  ASSERT_TRUE(new_one.send_text("PROXY TCP4 192.0.2.1"));
  EXPECT_EQ(new_one.read_to_end(got, 5000), Got::RESET);
  EXPECT_EQ(stats_of(f.s).refused_header, 2u);
  // The one accepted under the long time is still being waited for.
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }));
  ASSERT_TRUE(kept.send_text(" 198.51.100.1 1000 443\r\nhello"));
  EXPECT_TRUE(eventually([&] { return f.accepted() == 1; }));
}

// The same for the handshake time.
TEST(ServerReconfigure, AnOpenConnectionKeepsItsHandshakeTime) {
  tlsfx::Endpoint e;
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Timeouts t;
  ASSERT_EQ(gnio_server_timeouts(f.s, &t), GNIO_OK);
  t.handshake_ms = 500;
  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GCU_Socket_Address a = f.listen(&c);
  Client old_one;
  ASSERT_TRUE(old_one.connect_to(a)); // and says nothing
  // Accepted, not still open: on a busy machine its time can pass before this
  // reads the counts.
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).accepted == 1; }));
  t.handshake_ms = 60000;
  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  Client kept;
  ASSERT_TRUE(kept.connect_to(a));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).accepted == 2; }));
  std::string got;
  EXPECT_NE(old_one.read_to_end(got, 5000), Got::TIMEOUT);
  EXPECT_TRUE(
      eventually([&] { return stats_of(f.s).handshakes_timed_out == 1; }));
  // Its place is given back a little after its end is counted.
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }));
}

// The same for the handshake time of a connection whose TLS starts only when
// its PROXY header has arrived, after the change.
TEST(ServerReconfigure, AWaitingConnectionKeepsItsHandshakeTime) {
  tlsfx::Endpoint e;
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Timeouts t;
  ASSERT_EQ(gnio_server_timeouts(f.s, &t), GNIO_OK);
  t.handshake_ms = 500;
  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
  GNIO_ListenerConfig c = proxy_config(f, &src);
  c.tls = e.ep;
  GCU_Socket_Address a = f.listen(&c);
  Client old_one;
  ASSERT_TRUE(old_one.connect_to(a));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }));
  t.handshake_ms = 60000;
  ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, &t, nullptr), GNIO_OK);
  ASSERT_TRUE(old_one.send_text("PROXY TCP4 192.0.2.1 198.51.100.1 1000 443\r\n"));
  std::string got;
  EXPECT_NE(old_one.read_to_end(got, 5000), Got::TIMEOUT);
  EXPECT_TRUE(
      eventually([&] { return stats_of(f.s).handshakes_timed_out == 1; }));
}

namespace {

// An application's settings, and how often they were released.
struct Held {
  std::atomic<int> released{0};
  GNIO_SettingsData data() {
    GNIO_SettingsData d;
    d.data = this;
    d.release = [](void * p) { static_cast<Held *>(p)->released++; };
    return d;
  }
};

} // namespace

// A connection is told the application's settings that were in force when it
// was accepted, however late its protocol is asked, and they are released
// once, after that.
TEST(ServerReconfigure, AConnectionIsToldTheSettingsItWasAcceptedUnder) {
  Held first, second, third;
  {
    Fixture f;
    f.make();
    f.add_loop();
    GNIO_AddressPrefix src = prefix("127.0.0.0", 8);
    GNIO_ListenerConfig lc = proxy_config(f, &src);
    GCU_Socket_Address a = f.listen(&lc);
    const std::string head = "PROXY TCP4 192.0.2.1 198.51.100.1 1000 443\r\nx";
    // The first byte a connection is answered with: it is open by then.
    const auto answered = [](Client & c) {
      std::string got;
      return c.read_exactly(got, 1) == Got::DATA;
    };

    Client none;
    ASSERT_TRUE(none.connect_to(a));
    ASSERT_TRUE(eventually([&] { return stats_of(f.s).accepted == 1; }));
    GNIO_SettingsData d = first.data();
    ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, nullptr, &d), GNIO_OK);
    Client old_one, gone;
    ASSERT_TRUE(old_one.connect_to(a));
    ASSERT_TRUE(eventually([&] { return stats_of(f.s).accepted == 2; }));
    ASSERT_TRUE(gone.connect_to(a));
    ASSERT_TRUE(eventually([&] { return stats_of(f.s).accepted == 3; }));
    d = second.data();
    ASSERT_EQ(gnio_server_reconfigure(f.s, nullptr, nullptr, &d), GNIO_OK);
    EXPECT_EQ(first.released, 0) << "two connections are still to be told";

    ASSERT_TRUE(none.send_text(head));
    EXPECT_TRUE(answered(none));
    ASSERT_TRUE(f.wait_accepted(1));
    EXPECT_EQ(f.peer(0)->info.settings, nullptr);
    ASSERT_TRUE(old_one.send_text(head));
    EXPECT_TRUE(answered(old_one));
    ASSERT_TRUE(f.wait_accepted(2));
    EXPECT_EQ(f.peer(1)->info.settings, &first);
    EXPECT_TRUE(f.peer(1)->settings_gone) << "still named after on_accept";
    EXPECT_EQ(first.released, 0) << "one connection is still to be told";
    ASSERT_TRUE(gone.send_text("not a header\r\n")); // never asked
    EXPECT_TRUE(eventually([&] { return first.released == 1; }));

    Client new_one;
    ASSERT_TRUE(new_one.connect_to(a));
    ASSERT_TRUE(new_one.send_text(head));
    EXPECT_TRUE(answered(new_one));
    ASSERT_TRUE(f.wait_accepted(3));
    EXPECT_EQ(f.peer(2)->info.settings, &second);

    // A change that names none leaves them; a refused one takes none.
    GNIO_Limits l;
    ASSERT_EQ(gnio_server_limits(f.s, &l), GNIO_OK);
    ASSERT_EQ(gnio_server_set_limits(f.s, &l), GNIO_OK);
    EXPECT_EQ(second.released, 0);
    d = third.data();
    l.hold_bytes = 0;
    EXPECT_EQ(gnio_server_reconfigure(f.s, &l, nullptr, &d), GNIO_ERR_INVALID);
    d.data = nullptr;
    EXPECT_EQ(
        gnio_server_reconfigure(f.s, nullptr, nullptr, &d), GNIO_ERR_INVALID);
    EXPECT_EQ(second.released, 0);
  }
  EXPECT_EQ(first.released, 1);
  EXPECT_EQ(second.released, 1) << "the server's destruction releases them";
  EXPECT_EQ(third.released, 0) << "never taken";
}

// Settings that cannot be held for want of memory change nothing.
TEST(ServerReconfigure, SettingsThatCannotBeHeldChangeNothing) {
  static std::atomic<bool> dry;
  dry = false;
  GNIO_Allocator a = *gnio_allocator_default();
  a.malloc_fn = [](void * ctx, size_t n) -> void * {
    return dry ? nullptr
               : gnio_allocator_default()->malloc_fn(
                     ctx, n);
  };
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.allocator = &a;
  Fixture f;
  f.make(&cfg);
  Held held;
  GNIO_SettingsData d = held.data();
  GNIO_Limits l = cfg.limits;
  l.max_connections = 7;
  GNIO_Timeouts t = cfg.timeouts;
  t.handshake_ms = 1234;
  dry = true;
  EXPECT_EQ(gnio_server_reconfigure(f.s, &l, &t, &d), GNIO_ERR_OOM);
  dry = false;
  EXPECT_EQ(f.s->limits.max_connections, cfg.limits.max_connections);
  EXPECT_EQ(f.s->timeouts.handshake_ms, cfg.timeouts.handshake_ms);
  EXPECT_EQ(f.s->settings, nullptr);
  EXPECT_EQ(held.released, 0);
}

// Whoever holds the lock an accept holds sees one change's limits, timeouts
// and settings, never some of two.
TEST(ServerReconfigure, NoAcceptSeesPartOfAChange) {
  Fixture f;
  f.make();
  GNIO_Limits l[2];
  GNIO_Timeouts t[2];
  Held h[2];
  for (int i = 0; i < 2; i++) {
    gnio_limits_default(&l[i]);
    gnio_timeouts_default(&t[i]);
    l[i].max_connections = 100u + i;
    l[i].budget_bytes = (1u << 22) + i;
    t[i].handshake_ms = 100u + i;
  }
  GNIO_SettingsData d = h[0].data();
  ASSERT_EQ(gnio_server_reconfigure(f.s, &l[0], &t[0], &d), GNIO_OK);
  std::atomic<bool> stop{false};
  std::thread changer([&] {
    for (unsigned n = 1; !stop.load(); n++) {
      GNIO_SettingsData give = h[n % 2].data();
      EXPECT_EQ(gnio_server_reconfigure(f.s, &l[n % 2], &t[n % 2], &give),
          GNIO_OK);
    }
  });
  size_t mixed = 0;
  size_t budget_mixed = 0;
  size_t changes = 0;
  uint64_t last = 100;
  const auto until = std::chrono::steady_clock::now() + 10s;
  // Not only until the first is seen: a change can show one of them alone.
  while (changes < 20000 && (mixed == 0 || budget_mixed == 0)
      && std::chrono::steady_clock::now() < until) {
    GCU_MUTEX_LOCK(f.s->lock);
    const uint64_t a = f.s->limits.max_connections;
    const uint64_t b = f.s->timeouts.handshake_ms;
    const void * s = f.s->settings->given.data;
    const uint64_t budget = gnio_budget_limit(f.s->budget);
    GCU_MUTEX_UNLOCK(f.s->lock);
    mixed += a != b || s != &h[a - 100];
    budget_mixed += budget != l[a - 100].budget_bytes;
    changes += a != last;
    last = a;
  }
  stop = true;
  changer.join();
  EXPECT_EQ(mixed, 0u) << "part of a change was seen";
  EXPECT_EQ(budget_mixed, 0u) << "the budget's part of a change was not seen";
  EXPECT_GT(changes, 100u) << "too few changes were seen to say anything";
}

// What is in force is read whole. A change is held half written here, under
// the lock it is made under, while another thread asks: it is told nothing
// until the other half is written.
TEST(ServerReconfigure, WhatIsInForceIsReadWhole) {
  Fixture f;
  f.make();
  GNIO_Limits a;
  GNIO_Timeouts b;
  std::atomic<int> asking{0};
  std::atomic<int> told{0};
  GCU_MUTEX_LOCK(f.s->lock);
  f.s->limits.budget_bytes = 1u << 22;
  f.s->timeouts.handshake_ms = 1234;
  std::thread limits([&] {
    asking++;
    EXPECT_EQ(gnio_server_limits(f.s, &a), GNIO_OK);
    told++;
  });
  std::thread timeouts([&] {
    asking++;
    EXPECT_EQ(gnio_server_timeouts(f.s, &b), GNIO_OK);
    told++;
  });
  EXPECT_TRUE(eventually([&] { return asking == 2; }));
  // Time for an answer that does not wait for the lock.
  (void)eventually([&] { return told > 0; }, 200ms);
  f.s->limits.max_connections = 1u << 22;
  f.s->timeouts.connection_attempt_delay_ms = 1234;
  GCU_MUTEX_UNLOCK(f.s->lock);
  limits.join();
  timeouts.join();
  const size_t torn_limits = a.budget_bytes != a.max_connections;
  const size_t torn_timeouts = b.handshake_ms != b.connection_attempt_delay_ms;
  EXPECT_EQ(torn_limits, 0u);
  EXPECT_EQ(torn_timeouts, 0u);
}

TEST(ServerReconfigure, SettingNoLimitsIsRefused) {
  Fixture f;
  f.make();
  EXPECT_EQ(gnio_server_set_limits(f.s, nullptr), GNIO_ERR_INVALID);
}

// Each connection has one change's settings from its accept: the
// application's, and the limits it is held to beside them.
TEST(ServerReconfigure, AConnectionTakesOneChangeWhole) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  GNIO_Limits l[2];
  Held h[2];
  for (int i = 0; i < 2; i++) {
    gnio_limits_default(&l[i]);
    l[i].max_output_bytes = 1000u + i;
  }
  GNIO_SettingsData d = h[0].data();
  ASSERT_EQ(gnio_server_reconfigure(f.s, &l[0], nullptr, &d), GNIO_OK);
  std::atomic<bool> stop{false};
  std::vector<std::thread> changers;
  for (int i = 0; i < 2; i++) {
    changers.emplace_back([&, i] {
      while (!stop.load()) {
        GNIO_SettingsData give = h[i].data();
        EXPECT_EQ(gnio_server_reconfigure(f.s, &l[i], nullptr, &give), GNIO_OK);
        std::this_thread::yield();
      }
    });
  }
  size_t of[2] = {0, 0};
  size_t mixed = 0;
  const auto until = std::chrono::steady_clock::now() + 20s;
  for (size_t n = 0; (n < 400 || of[0] == 0 || of[1] == 0)
      && std::chrono::steady_clock::now() < until; n++) {
    Client c;
    if (!c.connect_to(a)) {
      ADD_FAILURE() << "connection " << n;
      break;
    }
    expect_echo(c, "x");
    const size_t i = f.peer(n)->room_at_open - 1000u;
    if (i > 1) {
      ADD_FAILURE() << "neither change's: " << i;
      break;
    }
    of[i]++;
    mixed += f.peer(n)->info.settings != &h[i];
  }
  stop = true;
  for (std::thread & th : changers) {
    th.join();
  }
  EXPECT_EQ(mixed, 0u);
  EXPECT_GT(of[0], 0u);
  EXPECT_GT(of[1], 0u);
}

// Two threads changing everything while connections are accepted: each
// connection takes one caller's buffer size whole, and what is in force is
// always one caller's structs, never a mix.
TEST(ServerReconfigure, ConcurrentChangesAreNeverMixed) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  GNIO_Limits l[2];
  GNIO_Timeouts t[2];
  for (int i = 0; i < 2; i++) {
    gnio_limits_default(&l[i]);
    gnio_timeouts_default(&t[i]);
    l[i].max_output_bytes = 1000u + i;
    l[i].hold_bytes = 2000u + i;
    l[i].max_connections = 100u + i;
    t[i].handshake_ms = 30000u + i;
    t[i].proxy_header_ms = 40000u + i;
  }
  ASSERT_EQ(gnio_server_reconfigure(f.s, &l[0], &t[0], nullptr), GNIO_OK);
  std::atomic<bool> stop{false};
  std::vector<std::thread> changers;
  for (int i = 0; i < 2; i++) {
    changers.emplace_back([&, i] {
      while (!stop.load()) {
        EXPECT_EQ(gnio_server_reconfigure(f.s, &l[i], &t[i], nullptr), GNIO_OK);
        std::this_thread::yield();
      }
    });
  }
  const size_t kConnections = 50;
  for (size_t n = 0; n < kConnections; n++) {
    Client c;
    ASSERT_TRUE(c.connect_to(a));
    expect_echo(c, "x");
    GNIO_Limits now_l;
    GNIO_Timeouts now_t;
    ASSERT_EQ(gnio_server_limits(f.s, &now_l), GNIO_OK);
    ASSERT_EQ(gnio_server_timeouts(f.s, &now_t), GNIO_OK);
    EXPECT_TRUE(same(now_l, l[0]) || same(now_l, l[1]));
    EXPECT_TRUE(same(now_t, t[0]) || same(now_t, t[1]));
    size_t room = f.peer(n)->room_at_open;
    EXPECT_TRUE(room == 1000u || room == 1001u) << room;
  }
  stop = true;
  for (std::thread & th : changers) {
    th.join();
  }
}

/* ---- A protocol's own calls on a connection the server made ------------------- */

// gnio_conn_destroy() on a connection the server made ends it, as a local
// close; the server frees it and returns its cap.
TEST(ServerConn, DestroyingAServerConnectionEndsItAsALocalClose) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_connections_per_address = 1;
  Fixture f;
  f.destroy_on = "bye";
  f.make(&cfg);
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "hi");
  ASSERT_TRUE(c.send_text("bye"));
  std::string got;
  Got g = c.read_to_end(got);
  EXPECT_TRUE(g == Got::END || g == Got::RESET);
  EXPECT_EQ(got, "");
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_LOCAL);
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 0; }));
  Client again; // the cap came back
  ASSERT_TRUE(again.connect_to(a));
  expect_echo(again, "again");
}

/* ---- Loops ---------------------------------------------------------------------- */

// A loop a connection runs on is not detached; once the connection has
// ended, it is.
TEST(ServerLoops, DetachingALoopWithAConnectionIsRefused) {
  Fixture f;
  f.make();
  f.add_loop();                 // accepts, and takes the first
  TestLoop * second = f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c1;
  ASSERT_TRUE(c1.connect_to(a));
  expect_echo(c1, "one");
  Client c2; // the least loaded: the second loop
  ASSERT_TRUE(c2.connect_to(a));
  expect_echo(c2, "two");
  ASSERT_TRUE(f.wait_accepted(2));
  ASSERT_EQ(f.peer(1)->info.loop, second->loop);
  GNIO_Result r = GNIO_OK;
  second->on_thread([&] { r = gnio_server_detach_loop(second->loop); });
  EXPECT_EQ(r, GNIO_ERR_REFUSED);
  c2.shut_write();
  ASSERT_TRUE(f.wait_ended(1));
  EXPECT_TRUE(eventually([&] {
    second->on_thread([&] { r = gnio_server_detach_loop(second->loop); });
    return r == GNIO_OK;
  }));
  if (r == GNIO_OK) {
    second->loop = nullptr; // detached: finish() does not detach it again
  }
  expect_echo(c1, "still");
}

/* ---- Listening ------------------------------------------------------------------ */

TEST(ServerListen, SetsReuseAddressAndNeverReusePort) {
#ifdef _WIN32
  GTEST_SKIP() << "TODO(windows): neither option is set on Windows";
#else
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  ASSERT_NE(l, nullptr);
  int fd = static_cast<int>(gcu_socket_native(l->sock));
  int on = -1;
  socklen_t len = sizeof on;
  ASSERT_EQ(getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, &len), 0);
  EXPECT_NE(on, 0);
#ifdef SO_REUSEPORT
  on = -1;
  len = sizeof on;
  ASSERT_EQ(getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, &len), 0);
  EXPECT_EQ(on, 0);
#endif
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "x");
#endif
}

/* ---- Stop across loops ---------------------------------------------------------- */

// Every loop ends its own connections, and the server reports the stop
// once, after the last.
TEST(ServerStop, EveryLoopEndsItsConnectionsAndTheStopIsReportedOnce) {
  Fixture f;
  f.make();
  f.add_loop();
  f.add_loop();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c[3];
  for (Client & x : c) {
    ASSERT_TRUE(x.connect_to(a));
    expect_echo(x, "open");
  }
  ASSERT_TRUE(f.wait_accepted(3));
  EXPECT_NE(f.peer(0)->info.loop, f.peer(1)->info.loop);
  EXPECT_NE(f.peer(1)->info.loop, f.peer(2)->info.loop);
  EXPECT_NE(f.peer(0)->info.loop, f.peer(2)->info.loop);
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  for (size_t i = 0; i < 3; i++) {
    ASSERT_TRUE(f.wait_ended(i));
    EXPECT_EQ(f.peer(i)->end, GNIO_END_STOPPED);
  }
  EXPECT_TRUE(f.wait([&] { return f.stopped; }, 3000ms));
  std::this_thread::sleep_for(100ms);
  EXPECT_EQ(f.stopped_calls.load(), 1);
  {
    // Reported after the last connection ended, not by the first loop done.
    std::lock_guard<std::mutex> lk(f.m);
    for (size_t i = 0; i < 3; i++) {
      EXPECT_LE(f.peers[i]->ended_at, f.stopped_at) << i;
    }
  }
  EXPECT_EQ(stats_of(f.s).connections, 0u);
}

/* ---- TLS on a listener ------------------------------------------------- */

namespace {

// tls in the client role over a real socket.
struct TlsClient {
  Client sock;
  GTLS_ContextConfig cfg;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  std::string plain;
  const void * chain[1] = {nullptr};
  size_t chain_len[1] = {0};
  // @p with_cert presents the test client certificate when asked for one.
  explicit TlsClient(const char * host = "toy.test", bool with_cert = false) {
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_CLIENT;
    cfg.trust = tlsfx::pki().trust;
    if (with_cert) {
      chain[0] = tlsfx::pki().client.data();
      chain_len[0] = tlsfx::pki().client.size();
      cfg.chain = chain;
      cfg.chain_lens = chain_len;
      cfg.chain_count = 1;
      cfg.key = tlsfx::pki().client_key;
    }
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
    EXPECT_EQ(gtls_conn_new(ctx, host, std::strlen(host), &conn), GTLS_OK);
    EXPECT_EQ(gtls_conn_start(conn), GTLS_OK);
  }
  ~TlsClient() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
  int64_t now() const {
    return static_cast<int64_t>(time(nullptr));
  }
  void flush() {
    const unsigned char * out = nullptr;
    size_t len = 0;
    gtls_conn_stream_output(conn, &out, &len);
    if (len > 0) {
      EXPECT_TRUE(sock.send_text(std::string(
          reinterpret_cast<const char *>(out), len)));
      gtls_conn_stream_consume(conn, len);
    }
  }
  void read_plain() {
    char buf[4096];
    size_t n = 0;
    while (gtls_conn_read(conn, buf, sizeof buf, &n) == GTLS_OK && n > 0) {
      plain.append(buf, n);
    }
  }
  // One read from the socket, fed through.
  Got step(int ms = 5000) {
    flush();
    std::string got;
    Got g = sock.read(got, ms);
    size_t off = 0;
    while (off < got.size()) {
      size_t k = 0;
      if (gtls_conn_stream_feed(conn, got.data() + off, got.size() - off,
              now(), &k) != GTLS_OK) {
        return Got::END;
      }
      off += k;
      read_plain();
    }
    flush();
    return g;
  }
  bool handshake() {
    for (int i = 0; i < 20 && !gtls_conn_is_connected(conn); i++) {
      if (step() != Got::DATA) {
        return false;
      }
    }
    return gtls_conn_is_connected(conn) != 0;
  }
  bool echo(const std::string & text) {
    size_t w = 0;
    EXPECT_EQ(gtls_conn_write(conn, text.data(), text.size(), &w), GTLS_OK);
    size_t want = plain.size() + text.size();
    while (plain.size() < want) {
      if (step() != Got::DATA) {
        return false;
      }
    }
    return plain.substr(want - text.size()) == text;
  }
};

} // namespace

TEST(ServerTls, AListenerServesTlsFromTheStart) {
  tlsfx::Endpoint e;
  {
    Fixture f;
    f.make();
    f.add_loop();
    GNIO_ListenerConfig c = f.listener_config();
    c.tls = e.ep;
    GCU_Socket_Address a = f.listen(&c);
    size_t out = 0;
    GNIO_Result d = gnio_tls_endpoint_destroy(e.ep, &out);
    if (d == GNIO_OK) {
      e.ep = nullptr; // freed under the listener: nothing may reach it now
    }
    ASSERT_EQ(d, GNIO_ERR_REFUSED) << "destroyed while a listener serves it";
    EXPECT_EQ(out, 1u);
    TlsClient t;
    ASSERT_TRUE(t.sock.connect_to(a));
    ASSERT_TRUE(f.wait_accepted(1));
    EXPECT_EQ(f.peer(0)->conn.load(), nullptr) << "on_open before the handshake";
    ASSERT_TRUE(t.handshake());
    EXPECT_TRUE(t.echo("over tls"));
    EXPECT_NE(f.peer(0)->conn.load(), nullptr);
    EXPECT_TRUE(eventually([&] { return stats_of(f.s).handshakes == 0; }));
  }
}

TEST(ServerTls, TheHandshakeMustCompleteInTheServersTime) {
  tlsfx::Endpoint e;
  Fixture f;
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.timeouts.handshake_ms = 300;
  f.make(&cfg);
  f.add_loop();
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GCU_Socket_Address a = f.listen(&c);
  Client idle;
  // The server has no clock to inject, so the deadline is measured on the
  // real one: it runs from the accept, which comes after this.
  auto t0 = std::chrono::steady_clock::now();
  ASSERT_TRUE(idle.connect_to(a));
  ASSERT_TRUE(f.wait_accepted(1));
  ASSERT_TRUE(f.wait_ended(0));
  auto took = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  EXPECT_GE(took, 295) << "the deadline came early";
  EXPECT_LT(took, 3000) << "the deadline came late";
  EXPECT_EQ(f.peer(0)->end, GNIO_END_HANDSHAKE_DEADLINE);
  std::string got;
  EXPECT_EQ(idle.read_to_end(got), Got::END);
  EXPECT_EQ(got, "");
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).handshakes == 0; }));
}

TEST(ServerTls, HandshakesPastTheLoopCapAreRefused) {
  tlsfx::Endpoint e;
  Fixture f;
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.max_handshakes_per_loop = 1;
  f.make(&cfg);
  f.add_loop();
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GCU_Socket_Address a = f.listen(&c);
  Client first;
  ASSERT_TRUE(first.connect_to(a));
  ASSERT_TRUE(f.wait_accepted(1));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).handshakes == 1; }));
  // The refusal is a reset at accept, which can reach the client before its
  // connect has returned: the connect then fails with the reset.
  Client second;
  bool connected = second.connect_to(a);
  EXPECT_TRUE(connected || second.connect_reset);
  ASSERT_TRUE(f.wait_accepted(2));
  ASSERT_TRUE(f.wait_ended(1));
  EXPECT_EQ(f.peer(1)->end, GNIO_END_LIMIT);
  EXPECT_EQ(stats_of(f.s).refused_handshakes, 1u);
  EXPECT_FALSE(f.peer(0)->ended);
}

TEST(ServerTls, AStopEndsAHandshakeAtOnce) {
  tlsfx::Endpoint e;
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GCU_Socket_Address a = f.listen(&c);
  Client idle;
  ASSERT_TRUE(idle.connect_to(a));
  ASSERT_TRUE(f.wait_accepted(1));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).handshakes == 1; }));
  ASSERT_EQ(gnio_server_stop(f.s, 60000), GNIO_OK);
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_EQ(f.peer(0)->end, GNIO_END_STOPPED);
  EXPECT_FALSE(f.peer(0)->told_stop) << "a protocol not yet open was told";
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).handshakes == 0; }));
}

// A stop while a handshake is suspended on a revocation fetch ends it at
// once, cancels the fetch, and gives the handshake count back.
TEST(ServerTls, AStopEndsASuspendedHandshakeAtOnce) {
  GNIO_ScriptFetcher * fetcher = nullptr;
  ASSERT_EQ(gnio_script_fetcher_create(nullptr, nullptr,
      GNIO_SCRIPT_FETCH_NEVER, 0, &fetcher), GNIO_OK);
  GNIO_TlsRef * trust = nullptr;
  ASSERT_EQ(gnio_tls_ref_create(nullptr, tlsfx::pki().trust, nullptr, nullptr,
      &trust), GNIO_OK);
  {
    tlsfx::Endpoint e(true, 0, false);
    e.settings.trust = trust;
    e.settings.fetcher = gnio_script_fetcher_fetcher(fetcher);
    e.sc->cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
    e.sc->cfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    ASSERT_EQ(e.make(), GNIO_OK);
    Fixture f;
    f.make();
    TestLoop * loop = f.add_loop();
    GNIO_ListenerConfig c = f.listener_config();
    c.tls = e.ep;
    GCU_Socket_Address a = f.listen(&c);
    TlsClient t("toy.test", true);
    ASSERT_TRUE(t.sock.connect_to(a));
    ASSERT_TRUE(f.wait_accepted(1));
    // The client's flight, its certificate included, reaches the server,
    // which suspends to fetch evidence for it.
    for (int i = 0; i < 5 && !gtls_conn_is_connected(t.conn); i++) {
      t.step(1000);
    }
    t.flush();
    ASSERT_TRUE(eventually([&] {
      // The fetcher is of the loop's thread, and is asked there.
      size_t starts = 0;
      loop->on_thread([&] {
        starts = gnio_script_fetcher_counts(fetcher).starts;
      });
      return starts == 1;
    })) << "the handshake did not suspend";
    EXPECT_FALSE(f.peer(0)->ended);
    auto t0 = std::chrono::steady_clock::now();
    ASSERT_EQ(gnio_server_stop(f.s, 60000), GNIO_OK);
    ASSERT_TRUE(f.wait_ended(0));
    EXPECT_LT(std::chrono::steady_clock::now() - t0, 5s)
        << "the stop waited for the fetch";
    EXPECT_EQ(f.peer(0)->end, GNIO_END_STOPPED);
    EXPECT_FALSE(f.peer(0)->told_stop) << "a protocol not yet open was told";
    EXPECT_TRUE(eventually([&] { return stats_of(f.s).handshakes == 0; }));
    EXPECT_EQ(gnio_script_fetcher_counts(fetcher).cancels, 1u);
  }
  EXPECT_EQ(gnio_script_fetcher_counts(fetcher).pending, 0u);
  EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
  gnio_script_fetcher_destroy(fetcher);
}

// An endpoint allocated from the server's budget must be destroyed before the
// server, whose destroy refuses while the budget has anything live: so once
// the server has stopped, nothing of it may still hold the endpoint.
// A base allocator that overwrites each block as it is freed, so that a
// block used after its free reads as garbage rather than as what it held.
namespace poison {
std::atomic<size_t> live{0};
void * m(void *, size_t n) {
  size_t * h = static_cast<size_t *>(std::malloc(sizeof(max_align_t) + n));
  if (!h) {
    return nullptr;
  }
  *h = n;
  live++;
  return reinterpret_cast<char *>(h) + sizeof(max_align_t);
}
void f(void *, void * p) {
  if (!p) {
    return;
  }
  size_t * h = reinterpret_cast<size_t *>(
      static_cast<char *>(p) - sizeof(max_align_t));
  std::memset(h, 0xDD, sizeof(max_align_t) + *h);
  live--;
  std::free(h);
}
void * c(void * ctx, size_t n, size_t z) {
  void * p = m(ctx, n * z);
  if (p) {
    std::memset(p, 0, n * z);
  }
  return p;
}
void * r(void * ctx, void * p, size_t n) {
  if (!p) {
    return m(ctx, n);
  }
  size_t old = *reinterpret_cast<size_t *>(
      static_cast<char *>(p) - sizeof(max_align_t));
  void * q = m(ctx, n);
  if (q) {
    std::memcpy(q, p, old < n ? old : n);
    f(ctx, p);
  }
  return q;
}
} // namespace poison

// The server destroyed before an endpoint allocated from its budget: the
// destroy refuses before it frees anything, the server stays whole, and once
// the endpoint is gone a second destroy frees everything, once.
TEST(ServerTls, ADestroyRefusedForItsBudgetLeavesTheServerWhole) {
  poison::live = 0;
  GNIO_Allocator a{nullptr, poison::m, poison::c, poison::r, poison::f};
  GNIO_ServerConfig sc;
  gnio_server_config_default(&sc);
  sc.allocator = &a;
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(&sc, &s), GNIO_OK);
  ASSERT_EQ(gnio_server_run_threads(s, 1), GNIO_OK);
  GCU_Socket_Address addr;
  gcu_socket_address_loopback(&addr, GCU_SOCKET_IPV4, 0);
  GNIO_ListenerConfig lc;
  std::memset(&lc, 0, sizeof lc);
  lc.name = "kept";
  lc.on_accept = [](void *, const GNIO_ConnInfo *, GNIO_ConnHandler *,
                     void **) { return GNIO_ERR_REFUSED; };
  GNIO_Listener * l = nullptr;
  ASSERT_EQ(gnio_server_listen(s, &addr, &lc, &l), GNIO_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(l, &bound), GNIO_OK);

  tlsfx::Endpoint e(true, 0, false);
  ASSERT_EQ(e.make(gnio_budget_allocator(gnio_server_budget(s))), GNIO_OK);
  ASSERT_EQ(gnio_server_stop(s, 0), GNIO_OK);
  ASSERT_EQ(gnio_server_join(s), GNIO_OK);
  EXPECT_EQ(gnio_server_outstanding(s), 1u) << "the endpoint's memory";

  size_t out = 0;
  EXPECT_EQ(gnio_server_destroy(s, &out), GNIO_ERR_REFUSED);
  EXPECT_EQ(out, 1u);
  // Still whole: the listener's address and the count read as before.
  GCU_Socket_Address again;
  EXPECT_EQ(gnio_listener_address(l, &again), GNIO_OK);
  EXPECT_EQ(again.port, bound.port);
  EXPECT_EQ(gnio_server_outstanding(s), 1u);
  EXPECT_EQ(gnio_server_destroy(s, &out), GNIO_ERR_REFUSED) << "twice";

  ASSERT_EQ(gnio_tls_endpoint_destroy(e.ep, &out), GNIO_OK) << out;
  e.ep = nullptr;
  EXPECT_EQ(gnio_server_outstanding(s), 0u);
  EXPECT_EQ(gnio_server_destroy(s, &out), GNIO_OK) << out;
  EXPECT_EQ(poison::live.load(), 0u) << "every block freed, once";
}

// A zeroed pressure share selects the default, as a struct from before the
// field existed would carry.
TEST(ServerLimits, AZeroPressureShareSelectsTheDefault) {
  GNIO_ServerConfig sc;
  gnio_server_config_default(&sc);
  sc.limits.budget_pressure_permille = 0;
  GNIO_Server * s = nullptr;
  ASSERT_EQ(gnio_server_create(&sc, &s), GNIO_OK);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(s)), 875u);
  GNIO_Limits l = sc.limits;
  l.budget_pressure_permille = 500;
  ASSERT_EQ(gnio_server_set_limits(s, &l), GNIO_OK);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(s)), 500u);
  l.budget_pressure_permille = 0;
  ASSERT_EQ(gnio_server_set_limits(s, &l), GNIO_OK);
  EXPECT_EQ(gnio_budget_pressure(gnio_server_budget(s)), 875u);
  l.budget_pressure_permille = 1001;
  EXPECT_EQ(gnio_server_set_limits(s, &l), GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_server_destroy(s, nullptr), GNIO_OK);
}

TEST(ServerTls, AStoppedServersEndpointCanGoFirst) {
  tlsfx::Endpoint e(true, 0, false);
  Fixture f;
  f.make();
  f.add_loop();
  ASSERT_EQ(e.make(gnio_budget_allocator(gnio_server_budget(f.s))), GNIO_OK);
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GCU_Socket_Address a = f.listen(&c);
  EXPECT_EQ(gnio_tls_endpoint_holds(e.ep), 1u) << "the listener's";
  {
    TlsClient t;
    ASSERT_TRUE(t.sock.connect_to(a));
    ASSERT_TRUE(f.wait_accepted(1));
    ASSERT_TRUE(t.handshake());
    EXPECT_TRUE(t.echo("before the stop"));
    EXPECT_EQ(gnio_tls_endpoint_holds(e.ep), 2u) << "and the connection's";
  }
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 0; }));
  // The counts are read, not tested by a destroy that would free the
  // endpoint under a listener still holding it.
  EXPECT_EQ(gnio_tls_endpoint_holds(e.ep), 1u) << "the listener is open";
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  EXPECT_TRUE(eventually([&] { return gnio_server_outstanding(f.s) == 1; }))
      << "only the loop is left";
  ASSERT_EQ(gnio_tls_endpoint_holds(e.ep), 0u) << "held past the close";
  size_t out = 0;
  EXPECT_EQ(gnio_tls_endpoint_destroy(e.ep, &out), GNIO_OK) << out;
  e.ep = nullptr;
}

/* ---- After TLS has failed: the peer is told why ------------------------- */

namespace {

// Octets a client has sent that the server will not have read: more than it
// takes at a time.
const size_t IN_FLIGHT = 40000;

// Shrinks what the system keeps for @p fd's reader, so that what the reader has
// not read waits in the sender's system.
void small_receive_buffer(ClientSocket fd) {
  int size = 4096;
  EXPECT_EQ(setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
                reinterpret_cast<const char *>(&size), sizeof size),
      0);
}

// A record that no key opens, and @p after octets more.
std::string bad_record(size_t after) {
  return std::string("\x17\x03\x03\x00\x20", 5) + std::string(32 + after, 'z');
}

// Reads until @p conn fails or the stream ends some other way; the plaintext
// goes to @p plain.
Got read_until_failed(GTLS_Conn * conn, Client & sock, std::string * plain) {
  for (;;) {
    std::string got;
    const Got g = sock.read(got);
    if (g != Got::DATA) {
      return g;
    }
    for (size_t off = 0; off < got.size();) {
      size_t n = 0;
      const GTLS_Result r = gtls_conn_stream_feed(conn, got.data() + off,
          got.size() - off, static_cast<int64_t>(time(nullptr)), &n);
      off += n;
      char buf[4096];
      size_t k = 0;
      while (gtls_conn_read(conn, buf, sizeof buf, &k) == GTLS_OK && k > 0) {
        plain->append(buf, k);
      }
      if (r != GTLS_OK) {
        return Got::DATA;
      }
    }
  }
}

// A server for TLS, whose connections count how often they are told of an end.
struct TlsFailure {
  tlsfx::Endpoint e;
  Fixture f;
  GNIO_ServerConfig cfg;
  GCU_Socket_Address a;
  std::atomic<int> ends{0};

  TlsFailure() {
    gnio_server_config_default(&cfg);
    f.on_end_hook = [this] { ends++; };
  }
  void start() {
    f.make(&cfg);
    f.add_loop();
    GNIO_ListenerConfig c = f.listener_config();
    c.tls = e.ep;
    a = f.listen(&c);
  }
  // Connects the @p i-th connection and fails it, @p after octets behind.
  void fail(TlsClient & t, size_t i, size_t after = 0) {
    ASSERT_TRUE(t.sock.connect_to(a));
    ASSERT_TRUE(t.handshake());
    ASSERT_TRUE(t.sock.send_text(bad_record(after)));
    ASSERT_TRUE(f.wait_ended(i));
    EXPECT_EQ(f.peer(i)->end, GNIO_END_TLS_FAILED);
  }
  uint64_t open() {
    return stats_of(f.s).connections;
  }
  // How long after the @p i-th connection's end only @p n are open.
  std::chrono::milliseconds until_open(uint64_t n, size_t i) {
    EXPECT_TRUE(eventually([&] { return open() == n; }, 10000ms));
    std::lock_guard<std::mutex> lk(f.m);
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - f.peers[i]->ended_at);
  }
};

} // namespace

// The alert waits behind answers the client has not read, and octets of the
// client's are unread or on their way. Closing at once would reset the
// connection and take both back. With a small bound on what the system holds
// unsent, the alert has to wait for the write before it as well.
TEST(ServerTlsFailure, APeerWithOctetsInFlightReadsWhy) {
  for (uint64_t unsent : {uint64_t{0}, uint64_t{4096}}) {
    SCOPED_TRACE(unsent);
    TlsFailure s;
    s.cfg.limits.max_unsent_bytes = unsent;
    s.start();
    TlsClient t;
    ASSERT_TRUE(t.sock.open(AF_INET));
    small_receive_buffer(t.sock.fd);
    ASSERT_TRUE(t.sock.connect_to(s.a));
    ASSERT_TRUE(t.handshake());
    const std::string body(30000, 'q');
    size_t w = 0;
    ASSERT_EQ(gtls_conn_write(t.conn, body.data(), body.size(), &w), GTLS_OK);
    t.flush();
    // Until the answer moves no more, having filled what there is to fill.
    uint64_t was = 0;
    ASSERT_TRUE(eventually([&] {
      std::this_thread::sleep_for(50ms);
      const uint64_t now = stats_of(s.f.s).bytes_out;
      const bool still = now == was && now > 8192;
      was = now;
      return still;
    }));
    ASSERT_TRUE(t.sock.send_text(bad_record(IN_FLIGHT)));
    ASSERT_TRUE(s.f.wait_ended(0));
    EXPECT_EQ(s.f.peer(0)->end, GNIO_END_TLS_FAILED);
    const Got g = read_until_failed(t.conn, t.sock, &t.plain);
    EXPECT_EQ(g, Got::DATA) << "the stream ended with no alert";
    EXPECT_EQ(gtls_conn_failure(t.conn), GTLS_ERR_ALERT);
    EXPECT_EQ(s.ends.load(), 1);
  }
}

// A client that neither closes nor reads is waited for so long and no longer,
// and the protocol was told before that.
TEST(ServerTlsFailure, TellingIsBoundedInTime) {
  TlsFailure s;
  s.start();
  TlsClient t;
  ASSERT_NO_FATAL_FAILURE(s.fail(t, 0));
  EXPECT_EQ(s.open(), 1u) << "closed at once";
  const auto took = s.until_open(0, 0);
  EXPECT_GE(took, 1500ms);
  EXPECT_LE(took, 5000ms);
  EXPECT_EQ(s.ends.load(), 1);
}

// One that goes on sending is read up to the bound on unread input.
TEST(ServerTlsFailure, TellingIsBoundedInOctets) {
  TlsFailure s;
  s.cfg.limits.max_unread_bytes = 64 * 1024;
  s.start();
  TlsClient t;
  ASSERT_NO_FATAL_FAILURE(s.fail(t, 0));
  const auto over = std::chrono::steady_clock::now() + 1200ms;
  const std::string more(1000, 'y');
  size_t sent = 0;
  while (std::chrono::steady_clock::now() < over && t.sock.send_text(more)) {
    sent += more.size();
  }
  EXPECT_GE(sent, 64 * 1024u);
  EXPECT_LT(s.until_open(0, 0), 1500ms) << "after " << sent;
}

namespace {

// How many sockets the server's one loop has, their connections ended or not.
size_t links_of(GNIO_Server * s) {
  GCU_MUTEX_LOCK(s->lock);
  const size_t n = s->loops ? s->loops->links : 0;
  GCU_MUTEX_UNLOCK(s->lock);
  return n;
}

uint64_t refused_by_a_cap(GNIO_Server * s) {
  const GNIO_ServerStats st = stats_of(s);
  return st.refused_address + st.refused_total + st.refused_pressure
      + st.refused_memory + st.refused_proxy;
}

// Another client of the address comes and goes for @p how_long, beside one that
// fails ten times a second, when @p broken, and never closes. How often the
// first was not served; @p out_tries is of how many times.
int turned_away(uint64_t GNIO_Limits::* cap, bool broken,
    std::chrono::milliseconds how_long, int * out_tries) {
  TlsFailure s;
  s.cfg.limits.*cap = 8;
  s.start();
  std::atomic<bool> over{false};
  std::thread other([&] {
    std::vector<std::unique_ptr<TlsClient>> kept;
    while (broken && !over) {
      kept.push_back(std::make_unique<TlsClient>());
      TlsClient & t = *kept.back();
      if (t.sock.connect_to(s.a) && t.handshake()) {
        (void)t.sock.send_text(bad_record(0));
      }
      std::this_thread::sleep_for(100ms);
    }
  });
  int away = 0;
  *out_tries = 0;
  const auto until = std::chrono::steady_clock::now() + how_long;
  while (std::chrono::steady_clock::now() < until) {
    TlsClient c;
    ++*out_tries;
    away += !(c.sock.connect_to(s.a) && c.handshake());
  }
  over = true;
  other.join();
  EXPECT_EQ(refused_by_a_cap(s.f.s), 0u);
  return away;
}

} // namespace

// It has its place in the limits, until a new connection needs that: which has
// it in the same step, and the socket closes at once.
TEST(ServerTlsFailure, ANewConnectionTakesItsPlace) {
  for (uint64_t GNIO_Limits::* cap : {&GNIO_Limits::max_connections,
           &GNIO_Limits::max_connections_per_address}) {
    TlsFailure s;
    s.cfg.limits.*cap = 1;
    s.start();
    TlsClient t;
    ASSERT_NO_FATAL_FAILURE(s.fail(t, 0));
    EXPECT_EQ(s.open(), 1u);
    TlsClient second;
    ASSERT_TRUE(second.sock.connect_to(s.a));
    EXPECT_TRUE(second.handshake()) << "refused for a connection that ended";
    EXPECT_EQ(s.open(), 1u);
    EXPECT_TRUE(eventually([&] { return links_of(s.f.s) == 1; }, 1000ms))
        << "its socket stays";
    // The second is a connection that has not ended: nobody has its place.
    Client third;
    EXPECT_EQ(refused(third, s.a), Got::RESET);
    EXPECT_EQ(refused_by_a_cap(s.f.s), 1u);
  }
}

// Many clients can share one address. One of them that fails again and again
// keeps none of the others out, as it would with eight sockets kept for two
// seconds each.
TEST(ServerTlsFailure, ABrokenClientKeepsNoOtherOfItsAddressOut) {
  int tries = 0;
  EXPECT_EQ(turned_away(&GNIO_Limits::max_connections_per_address, false,
                300ms, &tries),
      0);
  EXPECT_GT(tries, 0);
  EXPECT_EQ(turned_away(&GNIO_Limits::max_connections_per_address, true,
                2500ms, &tries),
      0)
      << "of " << tries;
}

TEST(ServerTlsFailure, ABrokenClientDoesNotFillTheServer) {
  int tries = 0;
  EXPECT_EQ(
      turned_away(&GNIO_Limits::max_connections, false, 300ms, &tries), 0);
  EXPECT_GT(tries, 0);
  EXPECT_EQ(
      turned_away(&GNIO_Limits::max_connections, true, 2500ms, &tries), 0)
      << "of " << tries;
}

// What they hold of the budget is bounded, and the oldest makes way.
TEST(ServerTlsFailure, TellingIsBoundedInMemory) {
  TlsFailure s;
  // Half of the eighth above the pressure share: 512 KiB, for sockets that
  // hold 32 KiB of buffers each.
  s.cfg.limits.budget_bytes = 8u << 20;
  s.start();
  std::vector<std::unique_ptr<TlsClient>> kept;
  uint64_t most = 0;
  for (size_t i = 0; i < 40; i++) {
    kept.push_back(std::make_unique<TlsClient>());
    ASSERT_NO_FATAL_FAILURE(s.fail(*kept.back(), i));
    most = std::max(most, s.open());
  }
  EXPECT_GE(most, 4u);
  EXPECT_LE(most, 17u);
  EXPECT_EQ(refused_by_a_cap(s.f.s), 0u);
}

// So is their number.
TEST(ServerTlsFailure, TellingIsBoundedInNumber) {
  Fixture f;
  f.make();
  const size_t more = 10;
  GNIO_Loop none;
  std::memset(&none, 0, sizeof none);
  none.gone = true; // nothing is posted to it
  std::vector<GNIO_Lingering> all(GNIO_LINGER_MOST + more);
  for (GNIO_Lingering & p : all) {
    std::memset(&p, 0, sizeof p);
    p.loop = &none;
    gnio_counter_add(&f.s->counts.connections, 1);
    gnio_server_linger_begin(f.s, &p);
  }
  EXPECT_EQ(stats_of(f.s).connections, uint64_t{GNIO_LINGER_MOST});
  EXPECT_FALSE(all[more - 1].listed) << "the oldest goes first";
  EXPECT_TRUE(all[more].listed);
  for (GNIO_Lingering & p : all) {
    EXPECT_TRUE(gnio_server_linger_end(f.s, &p));
  }
  EXPECT_EQ(stats_of(f.s).connections, 0u);
}

// It gives way when memory runs short without it.
TEST(ServerTlsFailure, TellingGivesWayToAPressedBudget) {
  TlsFailure s;
  s.start();
  TlsClient t;
  ASSERT_NO_FATAL_FAILURE(s.fail(t, 0));
  EXPECT_EQ(s.open(), 1u) << "closed at once";
  GNIO_Limits less = s.cfg.limits;
  less.budget_bytes = 1;
  ASSERT_EQ(gnio_server_set_limits(s.f.s, &less), GNIO_OK);
  EXPECT_LT(s.until_open(0, 0), 1500ms);
}

TEST(ServerTlsFailure, AStopCutsTellingShort) {
  TlsFailure s;
  s.start();
  TlsClient t;
  ASSERT_NO_FATAL_FAILURE(s.fail(t, 0));
  EXPECT_EQ(s.open(), 1u);
  ASSERT_EQ(gnio_server_stop(s.f.s, 60000), GNIO_OK);
  EXPECT_LT(s.until_open(0, 0), 1500ms);
  EXPECT_TRUE(s.f.wait([&] { return s.f.stopped; }, 1000ms));
  EXPECT_EQ(s.ends.load(), 1);
}

// Nothing is owed to a peer whose own alert was the failure.
TEST(ServerTlsFailure, APeerThatFailedTlsItselfIsToldNothing) {
  TlsFailure s;
  s.start();
  Client c;
  ASSERT_TRUE(c.connect_to(s.a));
  // A fatal handshake_failure, before any key.
  ASSERT_TRUE(c.send_text(std::string("\x15\x03\x03\x00\x02\x02\x28", 7)));
  ASSERT_TRUE(s.f.wait_ended(0));
  EXPECT_EQ(s.f.peer(0)->end, GNIO_END_TLS_FAILED);
  EXPECT_LT(s.until_open(0, 0), 1500ms);
}

// Nor does telling begin while the server stops.
TEST(ServerTlsFailure, AStoppingServerTellsNoOne) {
  TlsFailure s;
  s.start();
  TlsClient t;
  ASSERT_TRUE(t.sock.connect_to(s.a));
  ASSERT_TRUE(t.handshake());
  // The client is done before the server is, and a stop ends a handshake.
  ASSERT_TRUE(eventually([&] { return stats_of(s.f.s).handshakes == 0; }));
  ASSERT_EQ(gnio_server_stop(s.f.s, 60000), GNIO_OK);
  ASSERT_TRUE(eventually([&] { return s.f.peer(0)->told_stop.load(); }));
  ASSERT_TRUE(t.sock.send_text(bad_record(0)));
  ASSERT_TRUE(s.f.wait_ended(0));
  EXPECT_EQ(s.f.peer(0)->end, GNIO_END_TLS_FAILED);
  EXPECT_LT(s.until_open(0, 0), 1500ms);
}

namespace {

// A connection dialed with TLS from a loop's thread to a peer that the test
// plays, which has a small receive buffer. The connection sends @p much as it
// opens, and is destroyed as it ends.
struct DialedFailure {
  const size_t much = 30000;
  Fixture f;
  TestLoop * loop = nullptr;
  GNIO_Budget * budget = nullptr;
  GNIO_Dialer * dialer = nullptr;
  GTLS_ContextConfig cfg;
  GNIO_TlsSettings settings;
  GNIO_TlsRef * trust = nullptr;
  GNIO_TlsEndpoint * ep = nullptr;
  tlsfx::ServerConfig server;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  Client peer;
  std::string plain;
  std::atomic<int> ends{0};
  std::atomic<int> reason{GNIO_END_OPEN};

  // The dial, the handshake, what the connection sends, and a bad record.
  void run() {
    f.make();
    loop = f.add_loop();
    ASSERT_EQ(gnio_budget_create(nullptr, 64u << 20, &budget), GNIO_OK);
    ASSERT_EQ(gnio_tls_ref_create(nullptr, tlsfx::pki().trust, nullptr,
                  nullptr, &trust),
        GNIO_OK);
    gtls_context_config_default(&cfg);
    gnio_tls_settings_default(&settings);
    settings.config = &cfg;
    settings.trust = trust;
    GNIO_TlsEndpointConfig ec;
    std::memset(&ec, 0, sizeof ec);
    ec.role = GTLS_ROLE_CLIENT;
    ec.settings = &settings;
    ASSERT_EQ(gnio_tls_endpoint_create(&ec, &ep), GNIO_OK);

    raw_sockets_ready();
    Client listener;
    ASSERT_TRUE(listener.open(AF_INET));
    small_receive_buffer(listener.fd);
    struct sockaddr_in sin;
    std::memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(listener.fd, reinterpret_cast<struct sockaddr *>(&sin),
                  sizeof sin),
        0);
    ASSERT_EQ(::listen(listener.fd, 1), 0);
    socklen_t len = sizeof sin;
    ASSERT_EQ(getsockname(listener.fd,
                  reinterpret_cast<struct sockaddr *>(&sin), &len),
        0);
    const GCU_Socket_Address to = addr("127.0.0.1", ntohs(sin.sin_port));
    loop->on_thread([&] {
      GNIO_DialerConfig dc;
      gnio_dialer_config_default(&dc);
      dc.budget = budget;
      ASSERT_EQ(gnio_dialer_create(&dc, &dialer), GNIO_OK);
      GNIO_DialOptions o;
      std::memset(&o, 0, sizeof o);
      o.ctx = this;
      o.handler.on_open = [](GNIO_Conn * c, void * ctx) {
        const std::vector<uint8_t> body(
            static_cast<DialedFailure *>(ctx)->much, 'q');
        EXPECT_EQ(gnio_conn_write(c, body.data(), body.size()), GNIO_OK);
      };
      o.handler.on_data = [](GNIO_Conn *, void *, const uint8_t *, size_t) {};
      o.handler.on_end = [](GNIO_Conn * c, void * ctx, GNIO_EndReason why) {
        DialedFailure * d = static_cast<DialedFailure *>(ctx);
        gnio_conn_destroy(c);
        d->reason = why;
        d->ends++;
      };
      o.on_dialed = [](void *, GNIO_Dial *, GNIO_Result r, GNIO_Conn *,
                        const GNIO_DialReport *) { EXPECT_EQ(r, GNIO_OK); };
      o.tls = ep;
      o.tls_host = "toy.test";
      o.tls_host_len = 8;
      GNIO_Dial * dial = nullptr;
      EXPECT_EQ(gnio_dial_address(dialer, loop->gcu, &to, 1, &o, &dial),
          GNIO_OK);
    });
    struct pollfd p;
    p.fd = listener.fd;
    p.events = POLLIN;
    p.revents = 0;
    ASSERT_GT(client_poll(&p, 5000), 0);
    peer.fd = accept(listener.fd, nullptr, nullptr);
    ASSERT_NE(peer.fd, CLIENT_INVALID);

    ASSERT_EQ(gtls_context_new(nullptr, &server.cfg, &ctx), GTLS_OK);
    ASSERT_EQ(gtls_conn_new_server(ctx, &conn), GTLS_OK);
    ASSERT_EQ(gtls_conn_start(conn), GTLS_OK);
    while (!gtls_conn_is_connected(conn)) {
      std::string got;
      ASSERT_EQ(peer.read(got), Got::DATA);
      for (size_t off = 0; off < got.size();) {
        size_t n = 0;
        ASSERT_EQ(gtls_conn_stream_feed(conn, got.data() + off,
                      got.size() - off, static_cast<int64_t>(time(nullptr)),
                      &n),
            GTLS_OK);
        off += n;
      }
      const unsigned char * out = nullptr;
      size_t n = 0;
      ASSERT_EQ(gtls_conn_stream_output(conn, &out, &n), GTLS_OK);
      ASSERT_TRUE(peer.send_text(
          std::string(reinterpret_cast<const char *>(out), n)));
      ASSERT_EQ(gtls_conn_stream_consume(conn, n), GTLS_OK);
    }
    ASSERT_TRUE(peer.send_text(bad_record(IN_FLIGHT)));
    ASSERT_TRUE(eventually([&] { return ends.load() == 1; }));
    EXPECT_EQ(reason.load(), GNIO_END_TLS_FAILED);
    loop->on_thread([&] {
      EXPECT_EQ(gnio_dialer_destroy(dialer, nullptr), GNIO_OK);
      dialer = nullptr;
    });
  }
  ~DialedFailure() {
    if (loop) {
      loop->end();
    }
    gtls_conn_free(conn);
    gtls_context_free(ctx);
    if (ep) {
      EXPECT_EQ(gnio_tls_endpoint_destroy(ep, nullptr), GNIO_OK);
    }
    if (trust) {
      EXPECT_EQ(gnio_tls_ref_release(trust), GNIO_OK);
    }
    if (budget) {
      EXPECT_EQ(gnio_budget_in_use(budget), 0u);
      EXPECT_EQ(gnio_budget_destroy(budget), GNIO_OK);
    }
  }
};

} // namespace

// The dialed side's peer is told in the same way, by a connection that its
// caller has destroyed; and what told it is gone once the peer has closed.
TEST(DialedTlsFailure, APeerWithOctetsInFlightReadsWhy) {
  DialedFailure d;
  ASSERT_NO_FATAL_FAILURE(d.run());
  EXPECT_EQ(read_until_failed(d.conn, d.peer, &d.plain), Got::DATA)
      << "the stream ended with no alert";
  EXPECT_EQ(gtls_conn_failure(d.conn), GTLS_ERR_ALERT);
  EXPECT_EQ(d.ends.load(), 1);
  client_close(d.peer.fd);
  d.peer.fd = CLIENT_INVALID;
  EXPECT_TRUE(eventually([&] { return gnio_budget_in_use(d.budget) == 0; },
      1500ms));
}

// A loop destroyed meanwhile takes it along.
TEST(DialedTlsFailure, ALoopsDestroyCutsTellingShort) {
  DialedFailure d;
  ASSERT_NO_FATAL_FAILURE(d.run());
  EXPECT_GT(gnio_budget_in_use(d.budget), 0u) << "closed at once";
  d.loop->end();
  EXPECT_EQ(gnio_budget_in_use(d.budget), 0u);
}

// So does a budget that is pressed.
TEST(DialedTlsFailure, TellingGivesWayToAPressedBudget) {
  DialedFailure d;
  ASSERT_NO_FATAL_FAILURE(d.run());
  EXPECT_GT(gnio_budget_in_use(d.budget), 0u);
  gnio_budget_set_limit(d.budget, 1);
  EXPECT_TRUE(eventually([&] { return gnio_budget_in_use(d.budget) == 0; },
      1200ms));
}

// The same with one write holding all the output, in flight and the peer
// taking none of it. Where a loop delivers a canceled timer before a canceled
// write (Windows), the write's completion has nothing more to try and tells
// the connection nothing.
TEST(ServerStop, ALoopsDestroyEndsAConnectionWithAWriteTheSystemHolds) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  // A write goes to the system hold_bytes at a time: all of it at once.
  const size_t much = 32 << 20; // more than the system buffers
  cfg.limits.hold_bytes = much;
  cfg.limits.max_output_bytes = much;
  Fixture f;
  f.pause_on = "hush";
  f.write_on_pause = much;
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(c.send_text("hush"));
  ASSERT_TRUE(eventually([&] { return f.paused.load() == 1; }));
  ASSERT_TRUE(c.send_text(std::string(much, 'x')));
  size_t was = 0;
  ASSERT_TRUE(eventually([&] {
    size_t held = 0;
    size_t queued = 0;
    t->on_thread([&] {
      held = gnio_conn_held(f.peer(0)->conn);
      queued = gnio_conn_output_buffered(f.peer(0)->conn);
    });
    // Full, and the output no longer moving.
    bool still = queued == was;
    was = queued;
    std::this_thread::sleep_for(50ms);
    return held == much && still;
  }));
  t->end();
  EXPECT_TRUE(f.wait_ended(0, 0ms)) << "the connection never ended";
  EXPECT_EQ(f.peer(0)->end, GNIO_END_IO);
}

// A connection with reading paused, its holding buffer full, nothing to write
// and no deadline has no operation for its loop's destroy to cancel. It is
// ended with the loop all the same, and the loop can be detached.
TEST(ServerStop, ALoopsDestroyEndsAConnectionWithNothingInFlight) {
  GNIO_ServerConfig cfg;
  gnio_server_config_default(&cfg);
  cfg.limits.hold_bytes = 16; // soon full, and the holding read with it
  Fixture f;
  f.pause_on = "hush";
  f.make(&cfg);
  TestLoop * t = f.add_loop();
  GCU_Socket_Address a = f.listen();
  Client c[2];
  for (size_t i = 0; i < 2; i++) {
    ASSERT_TRUE(c[i].connect_to(a));
    ASSERT_TRUE(c[i].send_text("hush"));
    ASSERT_TRUE(eventually(
        [&] { return f.paused.load() == static_cast<int>(i) + 1; }));
    ASSERT_TRUE(c[i].send_text(std::string(64, 'x')));
    ASSERT_TRUE(eventually([&] {
      size_t held = 0;
      t->on_thread([&] { held = gnio_conn_held(f.peer(i)->conn); });
      return held == 16;
    }));
  }
  t->end();
  for (size_t i = 0; i < 2; i++) {
    EXPECT_TRUE(f.wait_ended(i, 0ms)) << "connection " << i << " never ended";
    EXPECT_EQ(f.peer(i)->end, GNIO_END_IO);
    std::string got;
    EXPECT_EQ(c[i].read_to_end(got), Got::RESET);
  }
}

/* ---- A listener that is finished with --------------------------------------- */

TEST(ListenerClosed, ToldOnceWhenAStopClosesIt) {
  tlsfx::Endpoint e;
  std::atomic<int> endpoint{-1};
  std::atomic<int> destroyed{-1};
  std::atomic<size_t> outstanding{0};
  GNIO_Listener * told = nullptr;
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GNIO_Listener * l = nullptr;
  (void)f.listen(&c, "127.0.0.1", &l);
  f.on_closed_hook = [&](GNIO_Listener * closed) {
    told = closed;
    // The endpoint is the caller's alone again, and the server waits for
    // this call to return.
    endpoint = gnio_tls_endpoint_destroy(e.ep, nullptr);
    outstanding = gnio_server_outstanding(f.s);
    destroyed = gnio_server_destroy(f.s, nullptr);
    GCU_Socket_Address bound;
    EXPECT_EQ(gnio_listener_address(closed, &bound), GNIO_OK);
  };
  std::this_thread::sleep_for(20ms);
  EXPECT_EQ(f.closed_calls.load(), 0) << "told while open";
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  ASSERT_TRUE(eventually([&] { return f.closed_calls.load() >= 1; }));
  EXPECT_EQ(told, l);
  EXPECT_EQ(endpoint.load(), GNIO_OK);
  if (endpoint == GNIO_OK) {
    e.ep = nullptr;
  }
  EXPECT_EQ(outstanding.load(), 2u) << "the loop and this listener";
  EXPECT_EQ(destroyed.load(), GNIO_ERR_REFUSED);
  EXPECT_TRUE(eventually([&] { return gnio_server_outstanding(f.s) == 1; }));
  EXPECT_EQ(f.closed_calls.load(), 1);
}

TEST(ListenerClosed, WaitsForTheConnectionsItAccepted) {
  std::atomic<int> ended_first{-1};
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  f.on_closed_hook = [&](GNIO_Listener *) {
    ended_first = f.peer(0)->ended ? 1 : 0;
  };
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(f.wait_accepted(1));
  expect_echo(c, "before");
  ASSERT_EQ(gnio_server_stop(f.s, 20000), GNIO_OK);
  // The listener is closed, and its connection still served.
  EXPECT_TRUE(eventually([&] {
    Client refusedly;
    return !refusedly.connect_to(a);
  }));
  expect_echo(c, "after");
  EXPECT_EQ(f.closed_calls.load(), 0);
  c.shut_write();
  ASSERT_TRUE(eventually([&] { return f.closed_calls.load() >= 1; }));
  EXPECT_EQ(ended_first.load(), 1);
  EXPECT_EQ(f.closed_calls.load(), 1);
}

// A connection handed to a loop that has not taken it yet will still be given
// to on_accept or closed: the listener is not finished with.
TEST(ListenerClosed, WaitsForAConnectionNoLoopHasTakenYet) {
  Fixture f;
  f.make();
  f.add_loop();
  TestLoop * other = f.add_loop(true, true);
  GCU_Socket_Address a = f.listen();
  Client c[2];
  for (Client & one : c) {
    ASSERT_TRUE(one.connect_to(a));
  }
  // The first loop takes one; the other waits for the gated loop.
  ASSERT_TRUE(eventually([&] {
    GNIO_ServerStats st = stats_of(f.s);
    return st.accepted == 2 && st.handoffs == 1;
  }));
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  EXPECT_TRUE(eventually([&] {
    Client refusedly;
    return !refusedly.connect_to(a);
  }));
  EXPECT_TRUE(eventually([&] { return stats_of(f.s).connections == 1; }));
  std::this_thread::sleep_for(20ms);
  EXPECT_EQ(f.closed_calls.load(), 0);
  other->open_gate();
  EXPECT_TRUE(eventually([&] { return f.closed_calls.load() == 1; }));
}

TEST(ListenerClosed, ToldAfterTheListenerFailed) {
  Fixture f;
  f.make();
  f.add_loop();
  std::atomic<int> events_before{-1};
  std::atomic<bool> again{false};
  GCU_Socket_Address second;
  std::memset(&second, 0, sizeof second);
  f.on_closed_hook = [&](GNIO_Listener *) {
    if (events_before >= 0) {
      return; // the second listener's, at the end
    }
    {
      std::lock_guard<std::mutex> lk(f.m);
      events_before = static_cast<int>(f.events.size());
    }
    // Listening again from inside the call.
    second = f.listen();
    again = true;
  };
  f.s->accept_start = failing_accept;
#ifdef _WIN32
  g_accept_errno = 10038; // WSAENOTSOCK
#else
  g_accept_errno = EBADF;
#endif
  g_accept_fail = 1;
  (void)f.listen();
  ASSERT_TRUE(eventually([&] { return again.load(); }));
  EXPECT_EQ(events_before.load(), 1) << "told before the event";
  Client c;
  ASSERT_TRUE(c.connect_to(second));
  expect_echo(c, "on the second");
}

TEST(ListenerClosed, NotToldForAListenThatFailed) {
  Fixture f;
  f.make();
  f.add_loop();
  GCU_Socket_Address a = f.listen();
  GNIO_ListenerConfig c = f.listener_config();
  GNIO_Listener * l = nullptr;
  ASSERT_NE(gnio_server_listen(f.s, &a, &c, &l), GNIO_OK);
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  EXPECT_TRUE(eventually([&] { return gnio_server_outstanding(f.s) == 1; }));
  EXPECT_EQ(f.closed_calls.load(), 1) << "one listener was made";
}

/* ---- One listener closed by itself ------------------------------------------- */

namespace {

size_t events_of(Fixture & f, GNIO_ServerEventKind kind) {
  std::lock_guard<std::mutex> lk(f.m);
  size_t n = 0;
  for (const GNIO_ServerEvent & e : f.events) {
    n += e.kind == kind;
  }
  return n;
}

bool told_closed(Fixture & f, size_t n = 1) {
  return eventually(
      [&] { return events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED) >= n; });
}

size_t listeners_of(GNIO_Server * s) {
  GCU_MUTEX_LOCK(s->lock);
  size_t n = s->listener_count;
  size_t listed = 0;
  for (GNIO_Listener * l = s->listeners; l; l = l->next) {
    listed++;
  }
  GCU_MUTEX_UNLOCK(s->lock);
  EXPECT_EQ(listed, n);
  return n;
}

} // namespace

TEST(ListenerClose, RefusesNull) {
  EXPECT_EQ(gnio_listener_close(nullptr), GNIO_ERR_INVALID);
}

TEST(ListenerClose, ItsConnectionsGoOnAndSoDoTheOtherListeners) {
  Fixture f;
  f.make();
  f.add_loop();
  f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  GCU_Socket_Address other = f.listen();
  Client c[2];
  for (size_t i = 0; i < 2; i++) { // one on each loop
    ASSERT_TRUE(c[i].connect_to(a));
    expect_echo(c[i], "before");
  }
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  ASSERT_TRUE(told_closed(f));
  // From the event on the system refuses.
  Client late;
  EXPECT_FALSE(late.connect_to(a));
  expect_echo(c[0], "after");
  expect_echo(c[1], "after");
  Client on_other;
  ASSERT_TRUE(on_other.connect_to(other));
  expect_echo(on_other, "the other");
  EXPECT_EQ(f.closed_calls.load(), 0) << "told while its connections run";
  c[0].shut_write();
  ASSERT_TRUE(f.wait_ended(0));
  std::this_thread::sleep_for(20ms);
  EXPECT_EQ(f.closed_calls.load(), 0) << "told while one runs";
  c[1].shut_write();
  EXPECT_TRUE(eventually([&] { return f.closed_calls.load() == 1; }));
  EXPECT_FALSE(f.stopped);
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 1u);
}

// The address is free from the event on, with connections of the listener that
// had it still open; and a listener given back leaves nothing behind.
TEST(ListenerClose, TheAddressCanBeListenedOnAgainAndNothingAccumulates) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  Client held;
  ASSERT_TRUE(held.connect_to(a));
  expect_echo(held, "held");
  size_t held_by_two = 0;
  for (size_t i = 1; i <= 20; i++) {
    ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
    ASSERT_TRUE(told_closed(f, i));
    GNIO_ListenerConfig c = f.listener_config();
    ASSERT_EQ(gnio_server_listen(f.s, &a, &c, &l), GNIO_OK) << "round " << i;
    // The first is kept by its connection; the others are gone.
    ASSERT_TRUE(eventually([&] { return listeners_of(f.s) == 2; }))
        << listeners_of(f.s) << " after round " << i;
    size_t own = gcu_atomic_size_load(&f.s->own_bytes);
    if (i == 1) {
      held_by_two = own;
    }
    EXPECT_EQ(own, held_by_two) << "round " << i;
  }
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "on the last");
  expect_echo(held, "on the first");
  EXPECT_EQ(f.closed_calls.load(), 19);
}

// A connection handed to a loop that has not taken it yet is served.
TEST(ListenerClose, AConnectionOnItsWayToItsLoopIsServed) {
  Fixture f;
  f.make();
  f.add_loop();
  TestLoop * other = f.add_loop(true, true);
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  Client c[2];
  for (Client & one : c) {
    ASSERT_TRUE(one.connect_to(a));
  }
  ASSERT_TRUE(eventually([&] {
    GNIO_ServerStats st = stats_of(f.s);
    return st.accepted == 2 && st.handoffs == 1;
  }));
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  ASSERT_TRUE(told_closed(f));
  EXPECT_EQ(f.closed_calls.load(), 0);
  other->open_gate();
  expect_echo(c[0], "the one taken");
  expect_echo(c[1], "the one on its way");
  EXPECT_EQ(stats_of(f.s).refused_stopping, 0u);
}

// An accept that completes although the listener is closing: the cancellation
// came too late for it. Its connection is served.
TEST(ListenerClose, AnAcceptThatBeatTheCloseIsServed) {
  Fixture f;
  f.make();
  TestLoop * t = f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  ASSERT_TRUE(eventually([&] {
    bool armed = false;
    t->on_thread([&] { armed = gcu_loop_op_is_pending(&l->accept_op); });
    return armed;
  }));
  // Closing, with the accept left in flight for a connection to complete.
  t->on_thread([&] { l->closing = true; });
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "served");
  EXPECT_TRUE(eventually([&] {
    Client late;
    return !late.connect_to(a);
  }));
  EXPECT_EQ(stats_of(f.s).accepted, 1u);
}

// Closed while it pauses after a failed accept, which is when no accept is in
// flight for the close to cancel.
TEST(ListenerClose, APausedListenerClosesAtOnce) {
  Fixture f;
  f.make();
  f.add_loop();
  f.s->accept_start = failing_accept;
  g_accept_errno = 0;
  g_accept_fail = 1000;
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  // The seventh pause in a row is of 640 ms.
  ASSERT_TRUE(eventually([&] { return stats_of(f.s).backoffs >= 7; }));
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  auto asked = std::chrono::steady_clock::now();
  ASSERT_TRUE(told_closed(f));
  EXPECT_LT(std::chrono::steady_clock::now() - asked, 250ms);
  EXPECT_TRUE(eventually([&] { return f.closed_calls.load() == 1; }));
  Client late;
  EXPECT_FALSE(late.connect_to(a));
  g_accept_fail = 0;
}

// The application waits for the event to listen there again, so by then it can.
TEST(ListenerClose, ItsAddressIsFreeAtTheEvent) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  std::atomic<int> connected{-1};
  std::atomic<int> again{-1};
  f.on_event_hook = [&](const GNIO_ServerEvent & e) {
    if (e.kind != GNIO_SERVER_EVENT_LISTENER_CLOSED) {
      return;
    }
    Client late;
    connected = late.connect_to(a);
    GNIO_ListenerConfig lc = f.listener_config();
    GNIO_Listener * next = nullptr;
    again = gnio_server_listen(f.s, &a, &lc, &next);
  };
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  ASSERT_TRUE(eventually([&] { return again.load() != -1; }));
  EXPECT_EQ(connected.load(), 0) << "it still accepts at the event";
  EXPECT_EQ(again.load(), GNIO_OK) << "its address is not free at the event";
}

// The pause's event closes the listener, and then the pause cannot be timed: it
// fails, with the close still on its way to the loop. Nothing listens there
// when it says so, and the close is told of after it.
TEST(ListenerClose, ClosedInsideTheEventOfAPauseThatFails) {
  Fixture f;
  f.make();
  f.s->accept_start = failing_accept;
  f.s->timer_start = failing_timer;
  TestLoop * t = f.add_loop(true, true);
  g_accept_errno = 0;
  g_accept_fail = 1;
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  std::atomic<int> connected{-1};
  std::atomic<int> closes{0};
  f.on_event_hook = [&](const GNIO_ServerEvent & e) {
    if (e.kind == GNIO_SERVER_EVENT_ACCEPT_BACKOFF) {
      EXPECT_EQ(gnio_listener_close(l), GNIO_OK);
    } else if (e.kind == GNIO_SERVER_EVENT_LISTENER_CLOSED) {
      closes++;
    } else if (e.kind == GNIO_SERVER_EVENT_LISTENER_FAILED) {
      EXPECT_EQ(closes.load(), 0) << "told of before the failure";
      Client late;
      connected = late.connect_to(a);
    }
  };
  t->open_gate();
  ASSERT_TRUE(eventually([&] { return connected.load() != -1; }));
  EXPECT_EQ(connected.load(), 0) << "it still accepts as it fails";
  EXPECT_TRUE(eventually([&] { return closes.load() == 1; }));
  EXPECT_TRUE(eventually([&] { return listeners_of(f.s) == 0; }));
  EXPECT_EQ(f.closed_calls.load(), 1);
}

// Closed before its loop has run the start.
TEST(ListenerClose, ClosesOneThatHasNotStarted) {
  Fixture f;
  f.make();
  TestLoop * t = f.add_loop(true, true);
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 0u);
  t->open_gate();
  EXPECT_TRUE(told_closed(f));
  EXPECT_TRUE(eventually([&] { return listeners_of(f.s) == 0; }));
  EXPECT_EQ(f.closed_calls.load(), 1);
  Client late;
  EXPECT_FALSE(late.connect_to(a));
}

TEST(ListenerClose, FromInsideOnClosedAndAfterAFailure) {
  Fixture f;
  f.make();
  f.add_loop();
  f.s->accept_start = failing_accept;
#ifdef _WIN32
  g_accept_errno = 10038; // WSAENOTSOCK
#else
  g_accept_errno = EBADF;
#endif
  // The first is given back from inside its on_closed, the second later.
  std::atomic<int> closed_in{0};
  std::atomic<bool> listened{false};
  f.on_closed_hook = [&](GNIO_Listener * l) {
    if (closed_in == 0) {
      // Not while f.listen() still asks the listener for its address.
      while (!listened) {
        std::this_thread::sleep_for(1ms);
      }
      closed_in = gnio_listener_close(l) == GNIO_OK ? 1 : -1;
    }
  };
  g_accept_fail = 1;
  (void)f.listen();
  listened = true;
  EXPECT_TRUE(eventually([&] { return closed_in.load() == 1; }));
  EXPECT_TRUE(eventually([&] { return listeners_of(f.s) == 0; }));
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_FAILED), 1u);
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 1u);

  g_accept_fail = 1;
  GNIO_Listener * l = nullptr;
  (void)f.listen(nullptr, "127.0.0.1", &l);
  ASSERT_TRUE(eventually([&] { return f.closed_calls.load() == 2; }));
  EXPECT_EQ(listeners_of(f.s), 1u) << "the caller's still";
  GCU_Socket_Address still;
  EXPECT_EQ(gnio_listener_address(l, &still), GNIO_OK);
  // It had closed: the event comes from inside the call. on_closed may still
  // be returning, and the listener goes when it has.
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 2u);
  EXPECT_TRUE(eventually([&] { return listeners_of(f.s) == 0; }));
  EXPECT_EQ(f.closed_calls.load(), 2);
}

TEST(ListenerClose, AStopThatComesMeanwhileEndsItsConnections) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "before");
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  ASSERT_TRUE(told_closed(f));
  ASSERT_EQ(gnio_server_stop(f.s, 50), GNIO_OK);
  ASSERT_TRUE(f.wait_ended(0));
  EXPECT_TRUE(f.peer(0)->told_stop);
  EXPECT_EQ(f.peer(0)->end, GNIO_END_STOPPED);
  EXPECT_TRUE(eventually([&] { return f.closed_calls.load() == 1; }));
  EXPECT_TRUE(f.wait([&] { return f.stopped; }));
}

// One close for each listener from threads of their own, while the server
// stops: each is told once, whichever closed it.
TEST(ListenerClose, RacesAStop) {
  for (int round = 0; round < 40; round++) {
    Fixture f;
    f.make();
    f.add_loop();
    GNIO_Listener * l[4];
    for (GNIO_Listener *& one : l) {
      (void)f.listen(nullptr, "127.0.0.1", &one);
    }
    std::vector<std::thread> threads;
    std::atomic<bool> go{false};
    for (GNIO_Listener * one : l) {
      threads.emplace_back([&go, one] {
        while (!go) {
        }
        EXPECT_EQ(gnio_listener_close(one), GNIO_OK);
      });
    }
    go = true;
    EXPECT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
    for (std::thread & t : threads) {
      t.join();
    }
    ASSERT_TRUE(told_closed(f, 4));
    ASSERT_TRUE(eventually([&] { return f.closed_calls.load() == 4; }));
    EXPECT_TRUE(eventually([&] { return listeners_of(f.s) == 0; }));
    EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 4u);
  }
}

// The loop it accepts on is destroyed with the close posted and not run.
TEST(ListenerClose, ItsLoopIsDestroyedFirst) {
  Fixture f;
  f.make();
  TestLoop * idle = f.add_loop(false); // never run
  GNIO_Listener * l = nullptr;
  (void)f.listen(nullptr, "127.0.0.1", &l);
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 0u);
  idle->finish();
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 1u);
  EXPECT_EQ(f.closed_calls.load(), 1);
  EXPECT_EQ(listeners_of(f.s), 0u);
}

// Against the contract, and refused while the listener is there to say so: its
// close is on its way already.
TEST(ListenerClose, ASecondCallIsRefused) {
  Fixture f;
  f.make();
  TestLoop * idle = f.add_loop(false); // never run
  GNIO_Listener * l = nullptr;
  (void)f.listen(nullptr, "127.0.0.1", &l);
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  EXPECT_EQ(gnio_listener_close(l), GNIO_ERR_REFUSED);
  idle->finish();
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 1u);
  EXPECT_EQ(f.closed_calls.load(), 1);
  EXPECT_EQ(listeners_of(f.s), 0u);
}

// The system will not wake the loop: the caller is told, and has the listener.
TEST(ListenerClose, OneThatCannotBeAskedForIsReported) {
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_Listener * l = nullptr;
  GCU_Socket_Address a = f.listen(nullptr, "127.0.0.1", &l);
  f.s->close_post = [](GCU_Loop *, GCU_Loop_Op *) { return GCU_LOOP_ERR_OS; };
  EXPECT_EQ(gnio_listener_close(l), GNIO_ERR_IO);
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  expect_echo(c, "still open");
  EXPECT_EQ(events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED), 0u);
  f.s->close_post = gcu_loop_post;
  EXPECT_EQ(gnio_listener_close(l), GNIO_OK);
  EXPECT_TRUE(told_closed(f));
}

TEST(ListenerClose, ItsEndpointCanGoWhileTheServerRuns) {
  tlsfx::Endpoint e;
  Fixture f;
  f.make();
  f.add_loop();
  GNIO_ListenerConfig c = f.listener_config();
  c.tls = e.ep;
  GNIO_Listener * l = nullptr;
  (void)f.listen(&c, "127.0.0.1", &l);
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  ASSERT_TRUE(eventually([&] { return f.closed_calls.load() == 1; }));
  EXPECT_EQ(gnio_tls_endpoint_destroy(e.ep, nullptr), GNIO_OK);
  e.ep = nullptr;
  EXPECT_FALSE(f.stopped);
}

namespace {
// Another handle for the same socket, as another process would hold.
ClientSocket another_handle(ClientSocket fd) {
#ifdef _WIN32
  WSAPROTOCOL_INFOW info;
  if (WSADuplicateSocketW(fd, GetCurrentProcessId(), &info) != 0) {
    return CLIENT_INVALID;
  }
  return WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
      &info, 0, WSA_FLAG_OVERLAPPED);
#else
  return dup(fd);
#endif
}
} // namespace

// Only the server's handle to an adopted socket is closed: whoever else holds
// the socket goes on being connected to.
TEST(ListenerClose, AnAdoptedSocketIsLeftToWhoeverElseHoldsIt) {
  Fixture f;
  f.make();
  f.add_loop();
  ClientSocket fd = native_listener(AF_INET, true);
  ASSERT_NE(fd, CLIENT_INVALID);
  ClientSocket other = another_handle(fd);
  ASSERT_NE(other, CLIENT_INVALID);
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
  ASSERT_EQ(gnio_listener_close(l), GNIO_OK);
  ASSERT_TRUE(told_closed(f));
  Client next;
  ASSERT_TRUE(next.connect_to(a));
  ClientSocket taken = CLIENT_INVALID; // the socket is non-blocking
  EXPECT_TRUE(eventually([&] {
    taken = accept(other, nullptr, nullptr);
    return taken != CLIENT_INVALID;
  })) << "the connection went to the closed listener";
  EXPECT_EQ(stats_of(f.s).accepted, 1u);
  if (taken != CLIENT_INVALID) {
    client_close(taken);
  }
  client_close(other);
  Client late;
  EXPECT_FALSE(late.connect_to(a));
}

TEST(ListenerClosed, ToldWhenTheAcceptingLoopIsDestroyed) {
  Fixture f;
  f.make();
  TestLoop * t = f.add_loop();
  (void)f.listen();
  t->end();
  EXPECT_EQ(f.closed_calls.load(), 1);
}

// Listening again from on_closed while the accepting loop is being destroyed:
// that loop refuses the start before the server knows it is going, and the
// next one accepts.
TEST(ListenerClosed, ListeningAgainFromALoopsDestroyUsesAnotherLoop) {
  Fixture f;
  f.make();
  GCU_Loop * gcu = nullptr;
  ASSERT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
  GNIO_Loop * loop = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(f.s, gcu, &loop), GNIO_OK);
  TestLoop * other = f.add_loop();
  (void)f.listen(); // on the first loop, which this thread never runs
  GNIO_ListenerConfig c = f.listener_config();
  std::atomic<int> again{-1};
  GNIO_Listener * second = nullptr;
  f.on_closed_hook = [&](GNIO_Listener *) {
    if (again >= 0) {
      return; // the second listener's, at the end
    }
    GCU_Socket_Address at;
    ASSERT_EQ(gcu_socket_address_parse(&at, "127.0.0.1", 0), GCU_SOCKET_OK);
    again = gnio_server_listen(f.s, &at, &c, &second);
  };
  ASSERT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
  ASSERT_EQ(again.load(), GNIO_OK);
  EXPECT_EQ(gnio_server_detach_loop(loop), GNIO_OK);
  GCU_Socket_Address bound;
  ASSERT_EQ(gnio_listener_address(second, &bound), GNIO_OK);
  Client client;
  ASSERT_TRUE(client.connect_to(bound));
  expect_echo(client, "served");
  EXPECT_EQ(f.peer(0)->info.loop, other->loop);
}

namespace {

// A listen held between the start of its listener and its return until that
// listener, whose first accept fails, has been told as closed.
Fixture * g_returning;

void until_told(GNIO_Server *) {
  EXPECT_TRUE(eventually([] { return g_returning->closed_calls.load() >= 1; }));
}

void told_before_the_return(Fixture & f) {
  f.make();
  f.add_loop();
  g_returning = &f;
  f.s->listen_returning = until_told;
  f.s->accept_start = failing_accept;
#ifdef _WIN32
  g_accept_errno = 10038; // WSAENOTSOCK
#else
  g_accept_errno = EBADF;
#endif
  g_accept_fail = 1;
}

} // namespace

TEST(ListenerClosed, NotToldBeforeListenHasGivenTheListener) {
  std::atomic<bool> given{false};
  GNIO_Listener * l = nullptr;
  Fixture f;
  told_before_the_return(f);
  f.on_closed_hook = [&](GNIO_Listener * closed) { given = l == closed; };
  GNIO_ListenerConfig c = f.listener_config();
  GCU_Socket_Address at;
  ASSERT_EQ(gcu_socket_address_parse(&at, "127.0.0.1", 0), GCU_SOCKET_OK);
  ASSERT_EQ(gnio_server_listen(f.s, &at, &c, &l), GNIO_OK);
  EXPECT_TRUE(given.load());
}

TEST(ListenerClosed, NotToldBeforeAdoptHasClosedTheHandle) {
  std::atomic<int> open_when_told{-1};
  std::atomic<bool> given{false};
  GNIO_Listener * l = nullptr;
  Fixture f;
  told_before_the_return(f);
  ClientSocket fd = native_listener(AF_INET, true);
  ASSERT_NE(fd, CLIENT_INVALID);
  GCU_Socket_Native native = static_cast<GCU_Socket_Native>(fd);
  auto open_still = [native] {
    sockaddr_storage name;
    socklen_t length = sizeof name;
    return getsockname(native, reinterpret_cast<sockaddr *>(&name), &length)
        == 0;
  };
  ASSERT_TRUE(open_still());
  f.on_closed_hook = [&](GNIO_Listener * closed) {
    open_when_told = open_still() ? 1 : 0;
    given = l == closed;
  };
  GNIO_ListenerConfig c = f.listener_config();
  ASSERT_EQ(gnio_server_adopt_listener(f.s, native, GCU_SOCKET_IPV4, &c, &l),
      GNIO_OK);
  EXPECT_EQ(open_when_told.load(), 0);
  EXPECT_TRUE(given.load());
}

namespace {

// Destroys the loop that accepts, with a connection on it or none, and tries
// to detach it from inside on_closed.
void detach_from_on_closed(bool with_a_connection) {
  Fixture f;
  f.make();
  GCU_Loop * gcu = nullptr;
  ASSERT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
  GNIO_Loop * loop = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(f.s, gcu, &loop), GNIO_OK);
  GCU_Socket_Address a = f.listen();
  Client c;
  if (with_a_connection) {
    ASSERT_TRUE(c.connect_to(a));
    for (int i = 0;
        i < 500 && !(f.accepted() == 1 && f.peer(0)->conn != nullptr); i++) {
      (void)gcu_loop_run_once(gcu, 10);
    }
    ASSERT_EQ(f.accepted(), 1u);
  }
  int inside = -1;
  f.on_closed_hook = [&](GNIO_Listener *) {
    inside = gnio_server_detach_loop(loop);
  };
  ASSERT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
  ASSERT_EQ(inside, GNIO_ERR_REFUSED);
  EXPECT_EQ(gnio_server_detach_loop(loop), GNIO_OK);
}

} // namespace

TEST(ListenerClosed, ALoopIsNotDetachedFromInsideIt) {
  detach_from_on_closed(false);
}

TEST(ListenerClosed, ALoopIsNotDetachedFromInsideItAfterAConnection) {
  detach_from_on_closed(true);
}

// on_stopped may detach the loop whose drain it reports, after which the
// server does not look at the loop again. The drain timer is failed so that
// the loop has nothing of the server's in flight by then.
TEST(ListenerClosed, ALoopDetachedFromOnStoppedIsNotUsedAfter) {
  Fixture f;
  f.make();
  f.s->timer_start = failing_timer;
  GCU_Loop * gcu = nullptr;
  GCU_Loop * spy = nullptr;
  ASSERT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
  ASSERT_EQ(gcu_loop_create(&spy, nullptr), GCU_LOOP_OK);
  GNIO_Loop * loop = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(f.s, gcu, &loop), GNIO_OK);
  int inside = -1;
  f.on_stopped_hook = [&] {
    inside = gnio_server_detach_loop(loop);
    // The handle is freed when the loop's next iteration lets it go. Were it
    // still read as a helper's before then, it would stop the spy.
    loop->helper = true;
    loop->gcu = spy;
  };
  ASSERT_EQ(gnio_server_stop(f.s, 0), GNIO_OK);
  for (int i = 0; i < 500 && inside < 0; i++) {
    (void)gcu_loop_run_once(gcu, 10);
  }
  ASSERT_EQ(inside, GNIO_OK);
  // The spy runs until its own timer stops it, or returns at once when it has
  // been told to stop already.
  struct Spy {
    GCU_Loop * loop;
    bool fired;
  } watched = {spy, false};
  GCU_Loop_Op op;
  gcu_loop_op_init(&op,
      [](GCU_Loop_Op *, void * ud) {
        Spy * w = static_cast<Spy *>(ud);
        w->fired = true;
        (void)gcu_loop_stop(w->loop);
      },
      &watched);
  ASSERT_EQ(gcu_loop_timer_start(spy, &op, 10), GCU_LOOP_OK);
  ASSERT_EQ(gcu_loop_run(spy), GCU_LOOP_OK);
  EXPECT_TRUE(watched.fired) << "the server stopped a loop it had let go of";
  EXPECT_EQ(gcu_loop_destroy(spy), GCU_LOOP_OK);
  EXPECT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
}

// A connection's link can be freed while a callback of the connection is still
// running: here its loop is destroyed from inside on_end, itself run by a call
// made outside the loop's run. The listener is told once that call is over.
TEST(ListenerClosed, ToldAfterEveryCallbackOfItsConnections) {
  Fixture f;
  f.make();
  GCU_Loop * gcu = nullptr;
  ASSERT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
  GNIO_Loop * loop = nullptr;
  ASSERT_EQ(gnio_server_attach_loop(f.s, gcu, &loop), GNIO_OK);
  auto run_until = [&](const std::function<bool()> & done) {
    for (int i = 0; i < 500 && !done(); i++) {
      (void)gcu_loop_run_once(gcu, 10);
    }
    return done();
  };
  GCU_Socket_Address a = f.listen();
  Client c;
  ASSERT_TRUE(c.connect_to(a));
  ASSERT_TRUE(run_until(
      [&] { return f.accepted() == 1 && f.peer(0)->conn != nullptr; }));
  // Closed by a stop, so that only the connection is waited for.
  ASSERT_EQ(gnio_server_stop(f.s, 60000), GNIO_OK);
  ASSERT_TRUE(run_until([&] {
    Client refusedly;
    return !refusedly.connect_to(a);
  }));
  int inside = -1;
  f.on_end_hook = [&] {
    EXPECT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
    inside = f.closed_calls.load();
  };
  // The connection went with its loop, inside the call.
  EXPECT_EQ(gnio_conn_close(f.peer(0)->conn, GNIO_END_LOCAL),
      GNIO_ERR_CANCELLED);
  EXPECT_EQ(inside, 0) << "told while a callback of its connection ran";
  EXPECT_EQ(f.closed_calls.load(), 1);
  EXPECT_EQ(gnio_server_detach_loop(loop), GNIO_OK);
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
