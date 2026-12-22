/**
 * @file
 *
 * The fiber layer: a fiber parked for bytes, room or a deadline, over a
 * scripted peer with a scheduler the test drives, and over the loopback
 * interface with the loop's own scheduler.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/net/net.h>

#include "loop_fixture.h"

#include <cstdlib>
#include <cstring>
#include "tls_fixture.h"

#include <functional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
#include <ucontext.h>
#endif

#define NEEDS_FIBERS()                                                        \
  if (!GCU_FIBER_SUPPORTED) {                                                 \
    GTEST_SKIP() << "this build has no fibers";                               \
  }

namespace {

// An allocator that keeps what is freed, so that a test can ask whether an
// adapter has been.
struct Kept {
  std::set<void *> freed;
  size_t made = 0;
  size_t refuse_from = SIZE_MAX; // the allocations that are refused
  GNIO_Allocator a;
  Kept() {
    a = *gnio_allocator_default();
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) -> void * {
      Kept * k = static_cast<Kept *>(ctx);
      return k->made++ >= k->refuse_from ? nullptr : std::malloc(n ? n : 1);
    };
    a.free_fn = [](void * ctx, void * p) {
      static_cast<Kept *>(ctx)->freed.insert(p);
    };
  }
  ~Kept() {
    for (void * p : freed) {
      std::free(p);
    }
  }
};

// A scheduler the test drives: a park yields to the test, which resumes.
struct Manual {
  int parks = 0;
  int wakes = 0;
  bool woken = false;
  uint64_t delay = 0;
  GNIO_FiberScheduler s;
  Manual() {
    s.ctx = this;
    s.park = [](void * ctx, GNIO_FiberPark *, uint64_t delay_ms) {
      Manual * m = static_cast<Manual *>(ctx);
      m->parks++;
      m->delay = delay_ms;
      // Not on a fiber: a park that the layer should have refused.
      return gcu_fiber_yield() == GCU_FIBER_OK ? GNIO_OK : GNIO_ERR_LIMIT;
    };
    s.wake = [](void * ctx, GNIO_FiberPark *) {
      Manual * m = static_cast<Manual *>(ctx);
      m->wakes++;
      m->woken = true;
    };
  }
};

// A connection over a scripted peer whose protocol is the adapter, and the
// fiber that serves it.
struct Rig {
  Kept memory;
  Manual manual;
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_FiberConn * fc = nullptr;
  GCU_Fiber * fiber = nullptr;
  std::function<void(Rig &)> body;
  bool done = false;

  explicit Rig(size_t window = GNIO_SCRIPT_UNLIMITED) {
    EXPECT_EQ(gnio_virtual_clock_create(nullptr, 1000, 1700000000, &vc), GNIO_OK);
    EXPECT_EQ(gnio_script_create(nullptr, vc, window, &script), GNIO_OK);
  }
  uint64_t now() {
    const GNIO_Clock * c = gnio_virtual_clock_clock(vc);
    return c->monotonic_ms(c->ctx);
  }
  void start(std::function<void(Rig &)> b, const GNIO_Limits * limits = nullptr) {
    body = std::move(b);
    ASSERT_EQ(gnio_fiber_conn_create(&memory.a, &manual.s,
                  [](void * user, GNIO_FiberConn *) {
                    Rig * r = static_cast<Rig *>(user);
                    ASSERT_EQ(gcu_fiber_create(&r->fiber,
                                  [](void * arg) {
                                    Rig * r = static_cast<Rig *>(arg);
                                    r->body(*r);
                                    r->done = true;
                                  },
                                  r, 256 * 1024, nullptr),
                        GCU_FIBER_OK);
                    ASSERT_EQ(gcu_fiber_switch_to(r->fiber), GCU_FIBER_OK);
                  },
                  this, &fc),
        GNIO_OK);
    GNIO_ConnHandler h;
    void * ctx = nullptr;
    ASSERT_EQ(gnio_fiber_conn_handler(fc, &h, &ctx), GNIO_OK);
    handler = h;
    handler_ctx = ctx;
    GNIO_Conn * conn = nullptr;
    ASSERT_EQ(gnio_conn_create(nullptr, limits,
                  gnio_script_transport(script),
                  gnio_virtual_clock_clock(vc), &h, ctx, &conn),
        GNIO_OK);
    conn_ = conn;
    // Canceled when the fiber destroyed the adapter as it started.
    GNIO_Result started = gnio_conn_start(conn);
    ASSERT_TRUE(started == GNIO_OK || (done && started == GNIO_ERR_CANCELLED))
        << started;
  }
  // The adapter destroys the connection at its end: nothing may run it then.
  bool over() const {
    return gnio_fiber_conn_end_reason(fc) != GNIO_END_OPEN;
  }
  // Run what the peer does, resuming the fiber whenever it is woken.
  void run() {
    if (!over()) {
      ASSERT_EQ(gnio_script_run(script, conn_), GNIO_OK);
    }
    while (manual.woken && !done) {
      resume();
      if (!over()) {
        ASSERT_EQ(gnio_script_run(script, conn_), GNIO_OK);
      }
    }
  }
  void resume() {
    manual.woken = false;
    ASSERT_EQ(gcu_fiber_switch_to(fiber), GCU_FIBER_OK);
  }
  void send(const std::string & text) {
    ASSERT_EQ(gnio_script_send(script,
                  reinterpret_cast<const uint8_t *>(text.data()), text.size()),
        GNIO_OK);
    run();
  }
  std::string received() {
    size_t len = 0;
    const uint8_t * p = gnio_script_received(script, &len);
    return p ? std::string(reinterpret_cast<const char *>(p), len) : "";
  }
  ~Rig() {
    // A test that did not finish its fiber lets the connection go first.
    if (!done && fiber && !over()) {
      (void)gnio_script_reset(script);
      (void)gnio_script_run(script, conn_);
      while (manual.woken && !done) {
        manual.woken = false;
        (void)gcu_fiber_switch_to(fiber);
      }
    }
    if (fiber) {
      (void)gcu_fiber_destroy(fiber);
    }
    // The adapter, and the connection it owns, unless the test let go.
    if (fc && !memory.freed.count(fc)) {
      (void)gnio_fiber_conn_destroy(fc);
    }
    gnio_script_destroy(script);
    gnio_virtual_clock_destroy(vc);
  }
  GNIO_Conn * conn_ = nullptr;
  GNIO_ConnHandler handler{};
  void * handler_ctx = nullptr;
};

std::string read_some(GNIO_FiberConn * fc) {
  char buf[256];
  size_t n = 0;
  EXPECT_EQ(gnio_fiber_conn_read(fc, buf, sizeof buf, &n), GNIO_OK);
  return std::string(buf, n);
}

GNIO_FiberWake park(Rig & r, GNIO_FiberWait what,
    uint64_t deadline = GNIO_FIBER_NO_DEADLINE) {
  GNIO_FiberWake why = GNIO_FIBER_WAKE_COUNT;
  EXPECT_EQ(gnio_fiber_park(r.fc, what, deadline, &why), GNIO_OK);
  return why;
}

} // namespace

TEST(Fiber, ParksForBytesAndTheEndOfTheStream) {
  NEEDS_FIBERS();
  std::string got;
  std::vector<GNIO_FiberWake> whys;
  Rig r;
  r.start([&](Rig & r) {
    for (;;) {
      whys.push_back(park(r, GNIO_FIBER_READABLE));
      got += read_some(r.fc);
      if (gnio_fiber_conn_eof(r.fc) || whys.back() != GNIO_FIBER_WAKE_READY) {
        break;
      }
    }
    ASSERT_EQ(gnio_conn_write(gnio_fiber_conn_conn(r.fc),
                  reinterpret_cast<const uint8_t *>("bye"), 3),
        GNIO_OK);
    EXPECT_EQ(gnio_fiber_conn_destroy(r.fc), GNIO_OK);
    EXPECT_EQ(r.memory.freed.count(r.fc), 1u);
  });
  r.send("ab");
  r.send("cd");
  EXPECT_FALSE(r.done);
  ASSERT_EQ(gnio_script_fin(r.script), GNIO_OK);
  r.run();
  EXPECT_TRUE(r.done);
  EXPECT_EQ(got, "abcd");
  EXPECT_EQ(whys, std::vector<GNIO_FiberWake>(3, GNIO_FIBER_WAKE_READY));
  EXPECT_EQ(r.received(), "bye");
}

TEST(Fiber, TheEndOfTheConnectionEndsThePark) {
  NEEDS_FIBERS();
  GNIO_FiberWake readable = GNIO_FIBER_WAKE_COUNT;
  GNIO_FiberWake writable = GNIO_FIBER_WAKE_COUNT;
  GNIO_EndReason reason = GNIO_END_OPEN;
  bool gone = false;
  Rig r;
  r.start([&](Rig & r) {
    readable = park(r, GNIO_FIBER_READABLE);
    writable = park(r, GNIO_FIBER_WRITABLE);
    reason = gnio_fiber_conn_end_reason(r.fc);
    gone = gnio_fiber_conn_conn(r.fc) == nullptr;
    EXPECT_EQ(gnio_fiber_conn_destroy(r.fc), GNIO_OK);
  });
  ASSERT_EQ(gnio_script_reset(r.script), GNIO_OK);
  r.run();
  ASSERT_TRUE(r.done);
  EXPECT_EQ(readable, GNIO_FIBER_WAKE_ENDED);
  EXPECT_EQ(writable, GNIO_FIBER_WAKE_ENDED);
  EXPECT_EQ(reason, GNIO_END_RESET);
  EXPECT_TRUE(gone);
}

TEST(Fiber, TheDeadlineEndsThePark) {
  NEEDS_FIBERS();
  GNIO_FiberWake why = GNIO_FIBER_WAKE_COUNT;
  Rig r;
  r.start([&](Rig & r) { why = park(r, GNIO_FIBER_READABLE, r.now() + 100); });
  EXPECT_EQ(r.manual.delay, 100u);
  ASSERT_EQ(gnio_virtual_clock_advance(r.vc, 60), GNIO_OK);
  r.resume(); // early: parked again for what is left
  EXPECT_EQ(r.manual.delay, 40u);
  EXPECT_FALSE(r.done);
  ASSERT_EQ(gnio_virtual_clock_advance(r.vc, 40), GNIO_OK);
  r.resume();
  ASSERT_TRUE(r.done);
  EXPECT_EQ(why, GNIO_FIBER_WAKE_DEADLINE);
}

TEST(Fiber, WakeWithoutTheConditionParksAgain) {
  NEEDS_FIBERS();
  bool returned = false;
  Rig r;
  r.start([&](Rig & r) {
    (void)park(r, GNIO_FIBER_READABLE);
    returned = true;
  });
  ASSERT_EQ(r.manual.parks, 1);
  r.resume(); // nothing has arrived
  EXPECT_FALSE(returned);
  EXPECT_EQ(r.manual.parks, 2);
  r.send("x");
  EXPECT_TRUE(returned);
}

TEST(Fiber, ParksForRoomToWrite) {
  NEEDS_FIBERS();
  GNIO_FiberWake why = GNIO_FIBER_WAKE_COUNT;
  size_t room = 0;
  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.max_output_bytes = 8;
  Rig r(0);
  r.start(
      [&](Rig & r) {
        ASSERT_EQ(gnio_conn_write(gnio_fiber_conn_conn(r.fc),
                      reinterpret_cast<const uint8_t *>("01234567"), 8),
            GNIO_OK);
        why = park(r, GNIO_FIBER_WRITABLE);
        room = gnio_conn_output_room(gnio_fiber_conn_conn(r.fc));
      },
      &limits);
  r.run();
  EXPECT_FALSE(r.done);
  ASSERT_EQ(gnio_script_peer_read(r.script, 8), GNIO_OK);
  r.run();
  ASSERT_TRUE(r.done);
  EXPECT_EQ(why, GNIO_FIBER_WAKE_READY);
  EXPECT_EQ(room, 8u);
}

TEST(Fiber, WhatIsBufferedIsBounded) {
  NEEDS_FIBERS();
  std::vector<size_t> sizes;
  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.hold_bytes = 8;
  Rig r;
  r.start(
      [&](Rig & r) {
        ASSERT_EQ(gcu_fiber_yield(), GCU_FIBER_OK); // while bytes arrive
        for (;;) {
          std::string s = read_some(r.fc);
          if (s.empty()) {
            break;
          }
          sizes.push_back(s.size());
        }
      },
      &limits);
  std::string text(32, 'x');
  ASSERT_EQ(gnio_script_send_cuts(r.script,
                reinterpret_cast<const uint8_t *>(text.data()), text.size(), 8),
      GNIO_OK);
  r.run();
  r.resume();
  ASSERT_TRUE(r.done);
  EXPECT_EQ(sizes, std::vector<size_t>(4, 8));
}

TEST(Fiber, ParkOffTheLoopThreadIsRefused) {
  NEEDS_FIBERS();
  Rig r;
  r.start([&](Rig &) { (void)gcu_fiber_yield(); });
  GNIO_Result parked = GNIO_OK;
  GNIO_Result read = GNIO_OK;
  std::thread([&] {
    GNIO_FiberWake why;
    parked = gnio_fiber_park(r.fc, GNIO_FIBER_READABLE,
        GNIO_FIBER_NO_DEADLINE, &why);
    char buf[1];
    size_t n = 0;
    read = gnio_fiber_conn_read(r.fc, buf, 1, &n);
  }).join();
  EXPECT_EQ(parked, GNIO_ERR_INVALID);
  EXPECT_EQ(read, GNIO_ERR_INVALID);
  EXPECT_EQ(r.manual.parks, 0);
  r.resume();
}

TEST(Fiber, DestroyWhileParkedIsRefused) {
  NEEDS_FIBERS();
  Rig r;
  r.start([&](Rig & r) {
    (void)park(r, GNIO_FIBER_READABLE);
    EXPECT_EQ(gnio_fiber_conn_destroy(r.fc), GNIO_OK);
  });
  GNIO_Result refused = gnio_fiber_conn_destroy(r.fc);
  if (refused == GNIO_OK) {
    r.done = true; // the fiber's adapter is gone: it is not resumed
  }
  ASSERT_EQ(refused, GNIO_ERR_REFUSED);
  r.send("x");
  EXPECT_TRUE(r.done);
}

// Woken but not yet resumed, the fiber is still in its park, and the record
// of it is the adapter's.
TEST(Fiber, ParkRecordOutlivesTheWait) {
  NEEDS_FIBERS();
  Rig r;
  r.start([&](Rig & r) {
    (void)park(r, GNIO_FIBER_READABLE);
    EXPECT_EQ(gnio_fiber_conn_destroy(r.fc), GNIO_OK);
  });
  ASSERT_EQ(gnio_script_send(r.script,
                reinterpret_cast<const uint8_t *>("x"), 1),
      GNIO_OK);
  ASSERT_EQ(gnio_script_run(r.script, r.conn_), GNIO_OK);
  ASSERT_TRUE(r.manual.woken);
  GNIO_Result refused = gnio_fiber_conn_destroy(r.fc);
  if (refused == GNIO_OK) {
    r.done = true;
  }
  ASSERT_EQ(refused, GNIO_ERR_REFUSED);
  r.resume();
  EXPECT_TRUE(r.done);
}

TEST(Fiber, DestroyedInTheStartItIsFreedAfterTheCallbacks) {
  NEEDS_FIBERS();
  bool freed_at_once = true;
  Rig r;
  r.start([&](Rig & r) {
    EXPECT_EQ(gnio_fiber_conn_destroy(r.fc), GNIO_OK);
    freed_at_once = r.memory.freed.count(r.fc) != 0;
  });
  EXPECT_TRUE(r.done);
  EXPECT_FALSE(freed_at_once);
  EXPECT_EQ(r.memory.freed.count(r.fc), 1u);
}

TEST(Fiber, WhatIsNotThereIsRefused) {
  Manual m;
  GNIO_FiberConn * fc = nullptr;
  GNIO_FiberStartFn start = [](void *, GNIO_FiberConn *) {};
  EXPECT_EQ(gnio_fiber_conn_create(nullptr, nullptr, start, nullptr, &fc),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_fiber_conn_create(nullptr, &m.s, nullptr, nullptr, &fc),
      GNIO_ERR_INVALID);
  ASSERT_EQ(gnio_fiber_conn_create(nullptr, &m.s, start, nullptr, &fc),
      GNIO_OK);
  // No callback yet: there is no connection and no thread.
  GNIO_FiberWake why;
  EXPECT_EQ(gnio_fiber_park(fc, GNIO_FIBER_READABLE, GNIO_FIBER_NO_DEADLINE,
                &why),
      GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_fiber_conn_conn(fc), nullptr);
  EXPECT_EQ(gnio_fiber_conn_end_reason(fc), GNIO_END_OPEN);
  EXPECT_FALSE(gnio_fiber_conn_eof(fc));
  EXPECT_EQ(gnio_fiber_conn_destroy(fc), GNIO_OK);
  EXPECT_EQ(gnio_fiber_conn_destroy(nullptr), GNIO_OK);
  EXPECT_EQ(gnio_fiber_scheduler_loop(nullptr, &m.s), GNIO_ERR_INVALID);
}

TEST(Fiber, DefaultSchedulerNeedsFibers) {
  if (GCU_FIBER_SUPPORTED && GCU_LOOP_SUPPORTED) {
    GTEST_SKIP() << "this build has fibers and a loop";
  }
  GNIO_FiberScheduler s;
  GCU_Loop * loop = reinterpret_cast<GCU_Loop *>(&s); // not read
  EXPECT_EQ(gnio_fiber_scheduler_loop(loop, &s), GNIO_ERR_UNSUPPORTED);
}

// The loop's scheduler over a real connection: resumed by bytes, then by its
// deadline.
TEST(Fiber, TheLoopSchedulerResumesOnBytesAndTheDeadline) {
  if (!GCU_FIBER_SUPPORTED || !GCU_LOOP_SUPPORTED) {
    GTEST_SKIP() << "this build lacks fibers or a loop";
  }
  loopfx::Loop loop;
  loopfx::EchoServer server(loop);
  uint16_t port = server.listen("127.0.0.1");
  ASSERT_NE(port, 0);
  struct Served {
    GNIO_FiberScheduler s;
    GNIO_FiberConn * fc = nullptr;
    GCU_Fiber * fiber = nullptr;
    std::string got;
    GNIO_FiberWake first = GNIO_FIBER_WAKE_COUNT;
    GNIO_FiberWake second = GNIO_FIBER_WAKE_COUNT;
    GNIO_Result off_fiber = GNIO_OK;
    bool done = false;
  } v;
  ASSERT_EQ(gnio_fiber_scheduler_loop(loop.gcu, &v.s), GNIO_OK);
  ASSERT_EQ(gnio_fiber_conn_create(nullptr, &v.s,
                [](void * user, GNIO_FiberConn *) {
                  Served * v = static_cast<Served *>(user);
                  // A park off a fiber starts nothing.
                  GNIO_FiberWake why;
                  v->off_fiber = gnio_fiber_park(v->fc, GNIO_FIBER_READABLE,
                      GNIO_FIBER_NO_DEADLINE, &why);
                  ASSERT_EQ(gcu_fiber_create(&v->fiber,
                                [](void * arg) {
                                  Served * v = static_cast<Served *>(arg);
                                  GNIO_Conn * conn =
                                      gnio_fiber_conn_conn(v->fc);
                                  (void)gnio_conn_write(conn,
                                      reinterpret_cast<const uint8_t *>("hi"),
                                      2);
                                  (void)gnio_fiber_park(v->fc,
                                      GNIO_FIBER_READABLE,
                                      GNIO_FIBER_NO_DEADLINE, &v->first);
                                  v->got = read_some(v->fc);
                                  const GNIO_Clock * c = gnio_clock_system();
                                  (void)gnio_fiber_park(v->fc,
                                      GNIO_FIBER_READABLE,
                                      c->monotonic_ms(c->ctx) + 30,
                                      &v->second);
                                  (void)gnio_fiber_conn_destroy(v->fc);
                                  v->done = true;
                                },
                                v, 256 * 1024, nullptr),
                      GCU_FIBER_OK);
                  ASSERT_EQ(gcu_fiber_switch_to(v->fiber), GCU_FIBER_OK);
                },
                &v, &v.fc),
      GNIO_OK);
  {
    loopfx::Dialer dialer(loop);
    GNIO_DialOptions o;
    std::memset(&o, 0, sizeof o);
    ASSERT_EQ(gnio_fiber_conn_handler(v.fc, &o.handler, &o.ctx), GNIO_OK);
    o.on_dialed = [](void *, GNIO_Dial *, GNIO_Result, GNIO_Conn *,
                      const GNIO_DialReport *) {};
    GCU_Socket_Address a = loopfx::address("127.0.0.1", port);
    ASSERT_EQ(gnio_dial_address(dialer.d, loop.gcu, &a, 1, &o, nullptr),
        GNIO_OK);
    EXPECT_TRUE(loop.until([&] { return v.done; }));
  }
  EXPECT_EQ(v.off_fiber, GNIO_ERR_INVALID);
  EXPECT_EQ(v.first, GNIO_FIBER_WAKE_READY);
  EXPECT_EQ(v.got, "hi");
  EXPECT_EQ(v.second, GNIO_FIBER_WAKE_DEADLINE);
  if (v.done) {
    (void)gcu_fiber_destroy(v.fiber);
  }
}

// A fiber parked for room across a STARTTLS has it when the handshake is
// done, and nothing else would say so.
TEST(Fiber, ParkedForRoomAcrossAnUpgradeIsWoken) {
  NEEDS_FIBERS();
  tlsfx::Endpoint server;
  GNIO_Result upgraded = GNIO_RESULT_COUNT;
  GNIO_FiberWake why = GNIO_FIBER_WAKE_COUNT;
  GNIO_Result wrote = GNIO_RESULT_COUNT;
  Rig r;
  r.start([&](Rig & r) {
    upgraded = gnio_conn_start_tls(gnio_fiber_conn_conn(r.fc), server.ep,
        nullptr);
    why = park(r, GNIO_FIBER_WRITABLE);
    wrote = gnio_conn_write(gnio_fiber_conn_conn(r.fc),
        reinterpret_cast<const uint8_t *>("hi"), 2);
  });
  ASSERT_EQ(upgraded, GNIO_OK);
  ASSERT_FALSE(r.done);
  tlsfx::Client client("toy.test");
  for (int i = 0; i < 10 && !r.done; i++) {
    size_t len = 0;
    const uint8_t * got = gnio_script_received(r.script, &len);
    size_t taken = 0;
    if (len > client.taken) {
      ASSERT_EQ(gtls_conn_stream_feed(client.conn, got + client.taken,
                    len - client.taken, client.unix_s, &taken),
          GTLS_OK);
      client.taken += taken;
    }
    const unsigned char * out = nullptr;
    size_t out_len = 0;
    ASSERT_EQ(gtls_conn_stream_output(client.conn, &out, &out_len), GTLS_OK);
    if (out_len) {
      ASSERT_EQ(gnio_script_send(r.script, out, out_len), GNIO_OK);
      gtls_conn_stream_consume(client.conn, out_len);
    }
    r.run();
  }
  ASSERT_TRUE(r.done);
  EXPECT_EQ(why, GNIO_FIBER_WAKE_READY);
  EXPECT_EQ(wrote, GNIO_OK);
}

// A server's stop is said by the next park that has to wait, and only by it.
TEST(Fiber, AServersStopIsSaidOnce) {
  NEEDS_FIBERS();
  std::vector<GNIO_FiberWake> whys;
  std::string got;
  bool stopping_before = true;
  bool stopping_after = false;
  Rig r;
  r.start([&](Rig & r) {
    stopping_before = gnio_fiber_conn_stopping(r.fc);
    whys.push_back(park(r, GNIO_FIBER_READABLE));
    got = read_some(r.fc);
    whys.push_back(park(r, GNIO_FIBER_READABLE));
    stopping_after = gnio_fiber_conn_stopping(r.fc);
    whys.push_back(park(r, GNIO_FIBER_READABLE, r.now() + 100));
  });
  ASSERT_EQ(gnio_script_send(r.script,
                reinterpret_cast<const uint8_t *>("x"), 1),
      GNIO_OK);
  ASSERT_EQ(gnio_script_run(r.script, r.conn_), GNIO_OK);
  // The bytes and the stop both before the fiber runs again.
  ASSERT_NE(r.handler.on_stop, nullptr);
  r.handler.on_stop(r.conn_, r.handler_ctx);
  r.resume();
  EXPECT_EQ(got, "x");
  ASSERT_EQ(whys.size(), 2u);
  EXPECT_EQ(whys[0], GNIO_FIBER_WAKE_READY);
  EXPECT_EQ(whys[1], GNIO_FIBER_WAKE_STOPPING);
  EXPECT_FALSE(stopping_before);
  EXPECT_TRUE(stopping_after);
  EXPECT_FALSE(r.done) << "the stop was said twice";
}

// The same for a fiber that was waiting when the stop came.
TEST(Fiber, AStopWakesTheWaitingPark) {
  NEEDS_FIBERS();
  GNIO_FiberWake why = GNIO_FIBER_WAKE_COUNT;
  Rig r;
  r.start([&](Rig & r) { why = park(r, GNIO_FIBER_READABLE); });
  ASSERT_NE(r.handler.on_stop, nullptr);
  r.handler.on_stop(r.conn_, r.handler_ctx);
  r.run();
  ASSERT_TRUE(r.done);
  EXPECT_EQ(why, GNIO_FIBER_WAKE_STOPPING);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

// A second fiber may not park on an adapter already parked on: here the park
// asks from inside the scheduler's.
TEST(Fiber, ASecondParkIsRefused) {
  NEEDS_FIBERS();
  struct Twice {
    Rig * rig = nullptr;
    int depth = 0;
    GNIO_Result second = GNIO_RESULT_COUNT;
  } twice;
  Rig r;
  twice.rig = &r;
  r.manual.s.ctx = &twice;
  r.manual.s.park = [](void * ctx, GNIO_FiberPark *, uint64_t) {
    Twice * t = static_cast<Twice *>(ctx);
    if (t->depth++) {
      return GNIO_ERR_IO; // a second park reached the scheduler
    }
    GNIO_FiberWake why;
    t->second = gnio_fiber_park(t->rig->fc, GNIO_FIBER_READABLE,
        GNIO_FIBER_NO_DEADLINE, &why);
    return GNIO_ERR_LIMIT; // and end the first
  };
  GNIO_Result first = GNIO_RESULT_COUNT;
  r.start([&](Rig & r) {
    GNIO_FiberWake why;
    first = gnio_fiber_park(r.fc, GNIO_FIBER_READABLE, GNIO_FIBER_NO_DEADLINE,
        &why);
  });
  EXPECT_EQ(twice.second, GNIO_ERR_INVALID);
  EXPECT_EQ(first, GNIO_ERR_LIMIT) << "what the scheduler answered";
}

// What arrives and cannot be kept cannot be dropped from a stream: the
// connection ends.
TEST(Fiber, NoMemoryForWhatArrivesEndsTheConnection) {
  NEEDS_FIBERS();
  Rig r;
  r.start([&](Rig & r) { (void)park(r, GNIO_FIBER_READABLE); });
  r.memory.refuse_from = r.memory.made;
  r.send("lost");
  EXPECT_EQ(gnio_fiber_conn_end_reason(r.fc), GNIO_END_OOM);
  EXPECT_TRUE(r.done);
}

// Every allocation of an adapter's life, refused in turn.
TEST(Fiber, EveryAllocationMayFail) {
  NEEDS_FIBERS();
  size_t needed = 0;
  for (size_t n = 0; n <= needed; n++) {
    SCOPED_TRACE(n);
    std::string got;
    GNIO_EndReason ended = GNIO_END_OPEN;
    Rig r;
    // The first allocation is the adapter's own.
    r.memory.refuse_from = n ? n : SIZE_MAX;
    if (!n) {
      r.memory.refuse_from = 0;
      GNIO_FiberConn * none = nullptr;
      EXPECT_EQ(gnio_fiber_conn_create(&r.memory.a, &r.manual.s,
                    [](void *, GNIO_FiberConn *) {}, nullptr, &none),
          GNIO_ERR_OOM);
      EXPECT_EQ(none, nullptr);
      // What a run that refuses nothing needs.
      r.memory.refuse_from = SIZE_MAX;
    }
    r.start([&](Rig & r) {
      while (park(r, GNIO_FIBER_READABLE) == GNIO_FIBER_WAKE_READY) {
        got += read_some(r.fc);
        if (got.size() >= 9 || !gnio_fiber_conn_conn(r.fc)) {
          break;
        }
      }
      ended = gnio_fiber_conn_end_reason(r.fc);
    });
    for (const char * piece : {"one", "twotwo", "x"}) {
      if (!r.done) {
        r.send(piece);
      }
    }
    if (ended == GNIO_END_OPEN) {
      EXPECT_EQ(got, "onetwotwo");
    } else {
      EXPECT_EQ(ended, GNIO_END_OOM);
    }
    if (!n) {
      needed = r.memory.made - 1;
      EXPECT_GT(needed, 1u);
    }
  }
}

// A scheduler that moves fibers between threads: the adapter is its
// connection's thread's, and a park resumed elsewhere says so.
#ifndef __linux__
TEST(Fiber, AParkResumedOnAnotherThreadIsRefused) {
  GTEST_SKIP() << "no ucontext to resume a park with on another thread";
}
#elif defined(__SANITIZE_THREAD__)
TEST(Fiber, AParkResumedOnAnotherThreadIsRefused) {
  GTEST_SKIP() << "ThreadSanitizer keeps a stack for each thread and cannot "
                  "follow one that ucontext moves to another";
}
#else
TEST(Fiber, AParkResumedOnAnotherThreadIsRefused) {
  NEEDS_FIBERS();
  struct Moving {
    ucontext_t fiber;
    ucontext_t back;
    int parks = 0;
    GNIO_Result result = GNIO_RESULT_COUNT;
    GNIO_FiberConn * fc = nullptr;
    std::vector<char> stack = std::vector<char>(256 * 1024);
    static Moving *& the() {
      static Moving * m = nullptr;
      return m;
    }
  } moving;
  Moving::the() = &moving;
  GNIO_FiberScheduler s;
  s.ctx = &moving;
  s.park = [](void * ctx, GNIO_FiberPark *, uint64_t) {
    Moving * m = static_cast<Moving *>(ctx);
    if (m->parks++) {
      return GNIO_ERR_IO; // it parked again, and so took no notice
    }
    swapcontext(&m->fiber, &m->back);
    return GNIO_OK;
  };
  s.wake = [](void *, GNIO_FiberPark *) {};
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  ASSERT_EQ(gnio_virtual_clock_create(nullptr, 1000, 1700000000, &vc), GNIO_OK);
  ASSERT_EQ(gnio_script_create(nullptr, vc, GNIO_SCRIPT_UNLIMITED, &script),
      GNIO_OK);
  ASSERT_EQ(gnio_fiber_conn_create(nullptr, &s,
                [](void * user, GNIO_FiberConn *) {
                  Moving * m = static_cast<Moving *>(user);
                  getcontext(&m->fiber);
                  m->fiber.uc_stack.ss_sp = m->stack.data();
                  m->fiber.uc_stack.ss_size = m->stack.size();
                  m->fiber.uc_link = &m->back;
                  makecontext(&m->fiber, [] {
                    Moving * m = Moving::the();
                    GNIO_FiberWake why;
                    m->result = gnio_fiber_park(m->fc, GNIO_FIBER_READABLE,
                        GNIO_FIBER_NO_DEADLINE, &why);
                  }, 0);
                  swapcontext(&m->back, &m->fiber);
                },
                &moving, &moving.fc),
      GNIO_OK);
  GNIO_ConnHandler h;
  void * ctx = nullptr;
  ASSERT_EQ(gnio_fiber_conn_handler(moving.fc, &h, &ctx), GNIO_OK);
  GNIO_Conn * conn = nullptr;
  ASSERT_EQ(gnio_conn_create(nullptr, nullptr, gnio_script_transport(script),
                gnio_virtual_clock_clock(vc), &h, ctx, &conn),
      GNIO_OK);
  ASSERT_EQ(gnio_conn_start(conn), GNIO_OK);
  ASSERT_EQ(moving.parks, 1);
  std::thread other([&] { swapcontext(&moving.back, &moving.fiber); });
  other.join();
  EXPECT_EQ(moving.result, GNIO_ERR_INVALID);
  EXPECT_EQ(gnio_fiber_conn_destroy(moving.fc), GNIO_OK);
  gnio_script_destroy(script);
  gnio_virtual_clock_destroy(vc);
}
#endif // __linux__
