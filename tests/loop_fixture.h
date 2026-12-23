/**
 * @file
 *
 * A server and a dialer on one cutil loop, run by the test's own thread over
 * the loopback interface.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GNIO_TESTS_LOOP_FIXTURE_H
#define GHOTI_IO_GNIO_TESTS_LOOP_FIXTURE_H

#include <gtest/gtest.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/net.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <string>

namespace loopfx {

inline GCU_Socket_Address address(const char * text, uint16_t port = 0) {
  GCU_Socket_Address a;
  EXPECT_EQ(gcu_socket_address_parse(&a, text, port), GCU_SOCKET_OK) << text;
  return a;
}

struct Loop {
  GCU_Loop * gcu = nullptr;
  explicit Loop(const GCU_Allocator * allocator = nullptr) {
    EXPECT_EQ(gcu_loop_create(&gcu, allocator), GCU_LOOP_OK);
  }
  ~Loop() {
    destroy();
  }
  void destroy() {
    if (gcu) {
      EXPECT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
      gcu = nullptr;
    }
  }
  // Run until `done` holds, or ten seconds have passed.
  bool until(const std::function<bool()> & done) {
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!done()) {
      if (std::chrono::steady_clock::now() > end) {
        return false;
      }
      (void)gcu_loop_run_once(gcu, 10);
    }
    return true;
  }
};

// A loop's allocator that can be made to fail, so that starting a timer
// does: exhaust() fills the loop's timer table first, so that the next start
// needs room it cannot have.
struct LoopMemory {
  GCU_Allocator a;
  bool failing = false;
  std::deque<GCU_Loop_Op> fillers;
  LoopMemory() {
    a = *gcu_allocator_default();
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) -> void * {
      return static_cast<LoopMemory *>(ctx)->failing ? nullptr
                                                     : std::malloc(n ? n : 1);
    };
    a.calloc_fn = [](void * ctx, size_t n, size_t size) -> void * {
      return static_cast<LoopMemory *>(ctx)->failing
          ? nullptr
          : std::calloc(n ? n : 1, size ? size : 1);
    };
    a.realloc_fn = [](void * ctx, void * p, size_t n) -> void * {
      return static_cast<LoopMemory *>(ctx)->failing
          ? nullptr
          : std::realloc(p, n ? n : 1);
    };
    a.free_fn = [](void *, void * p) { std::free(p); };
  }
  void exhaust(Loop & loop) {
    failing = true;
    for (;;) {
      fillers.emplace_back();
      gcu_loop_op_init(&fillers.back(), [](GCU_Loop_Op *, void *) {}, nullptr);
      if (gcu_loop_timer_start(loop.gcu, &fillers.back(), 3600 * 1000)
          != GCU_LOOP_OK) {
        break;
      }
    }
  }
  // Let timers start again, and take the fillers back.
  void restore(Loop & loop) {
    failing = false;
    for (GCU_Loop_Op & op : fillers) {
      if (gcu_loop_op_is_pending(&op)) {
        (void)gcu_loop_timer_cancel(loop.gcu, &op);
      }
    }
    for (int i = 0; i < 5; i++) {
      (void)gcu_loop_run_once(loop.gcu, 0);
    }
  }
};

// A server that answers what it reads, on `loop`.
struct EchoServer {
  Loop & loop;
  GNIO_Server * server = nullptr;
  GNIO_Loop * attached = nullptr;
  size_t accepted = 0;

  explicit EchoServer(Loop & l) : loop(l) {
    EXPECT_EQ(gnio_server_create(nullptr, &server), GNIO_OK);
    EXPECT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
  }
  // Listen on `ip`, at `port` or one of the system's choosing; 0 when the
  // system refused.
  uint16_t listen(const char * ip, uint16_t port = 0) {
    GNIO_ListenerConfig c;
    std::memset(&c, 0, sizeof c);
    c.ctx = this;
    c.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                      void **) {
      static_cast<EchoServer *>(ctx)->accepted++;
      h->on_data = [](GNIO_Conn * conn, void *, const uint8_t * data,
                       size_t len) {
        (void)gnio_conn_write(conn, data, len);
      };
      h->on_end = [](GNIO_Conn * conn, void *, GNIO_EndReason) {
        gnio_conn_destroy(conn);
      };
      return GNIO_OK;
    };
    GCU_Socket_Address a = address(ip, port);
    GNIO_Listener * listener = nullptr;
    if (gnio_server_listen(server, &a, &c, &listener) != GNIO_OK) {
      return 0;
    }
    GCU_Socket_Address bound;
    EXPECT_EQ(gnio_listener_address(listener, &bound), GNIO_OK);
    return bound.port;
  }
  void stop() {
    EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
  }
  // Stop and destroy, running the loop until the server lets go.
  ~EchoServer() {
    if (server) {
      stop();
      // The connections drain; then only the loop is left to let go of.
      EXPECT_TRUE(loop.until(
          [this] { return gnio_server_outstanding(server) <= 1; }));
      if (loop.gcu) {
        // Refused until the loop has turned for what stopping canceled.
        EXPECT_TRUE(loop.until(
            [this] { return gnio_server_detach_loop(attached) == GNIO_OK; }));
      }
      EXPECT_TRUE(loop.until([this] {
        if (gnio_server_destroy(server, nullptr) != GNIO_OK) {
          return false;
        }
        server = nullptr;
        return true;
      }));
    }
  }
};

// One dial, with what it was told and what its connection read.
struct Client {
  int calls = 0;
  GNIO_Result result = GNIO_RESULT_COUNT;
  GNIO_DialReport report{};
  GNIO_Conn * conn = nullptr;
  GNIO_Dial * dial = nullptr;
  std::string read;
  GNIO_EndReason ended = GNIO_END_OPEN;
  GCU_Loop * loop_at_end = nullptr; // gnio_conn_loop() in on_end

  ~Client() {
    destroy();
  }
  void destroy() {
    if (conn) {
      gnio_conn_destroy(conn);
      conn = nullptr;
    }
  }
  GNIO_DialOptions options() {
    GNIO_DialOptions o;
    std::memset(&o, 0, sizeof o);
    o.ctx = this;
    o.handler.on_data = [](GNIO_Conn *, void * ctx, const uint8_t * data,
                            size_t len) {
      static_cast<Client *>(ctx)->read.append(
          reinterpret_cast<const char *>(data), len);
    };
    o.handler.on_end = [](GNIO_Conn * conn, void * ctx,
                           GNIO_EndReason reason) {
      static_cast<Client *>(ctx)->ended = reason;
      static_cast<Client *>(ctx)->loop_at_end = gnio_conn_loop(conn);
    };
    o.user = this;
    o.on_dialed = [](void * user, GNIO_Dial *, GNIO_Result result,
                      GNIO_Conn * conn, const GNIO_DialReport * report) {
      Client * c = static_cast<Client *>(user);
      c->calls++;
      c->result = result;
      c->conn = conn;
      c->report = *report;
    };
    return o;
  }
  GNIO_Result send(const std::string & s) {
    return gnio_conn_write(conn,
        reinterpret_cast<const uint8_t *>(s.data()), s.size());
  }
};

struct Dialer {
  Loop & loop;
  GNIO_Dialer * d = nullptr;

  Dialer(Loop & l, const GNIO_DialerConfig * config = nullptr) : loop(l) {
    GNIO_DialerConfig c;
    gnio_dialer_config_default(&c);
    EXPECT_EQ(gnio_dialer_create(config ? config : &c, &d), GNIO_OK);
  }
  ~Dialer() {
    destroy();
  }
  void destroy() {
    if (d) {
      EXPECT_TRUE(loop.until([this] { return !gnio_dialer_outstanding(d); }));
      EXPECT_EQ(gnio_dialer_destroy(d, nullptr), GNIO_OK);
      d = nullptr;
    }
  }
  GNIO_Result dial(Client & c, const GCU_Socket_Address & a) {
    GNIO_DialOptions o = c.options();
    return gnio_dial_address(d, loop.gcu, &a, 1, &o, &c.dial);
  }
  GNIO_Result dial(Client & c, const char * name, uint16_t port) {
    GNIO_DialOptions o = c.options();
    return gnio_dial_name(d, loop.gcu, name, std::strlen(name), port, &o,
        &c.dial);
  }
};

} // namespace loopfx

#endif // GHOTI_IO_GNIO_TESTS_LOOP_FIXTURE_H
