/**
 * @file
 *
 * fuzz_net_stream: a connection running the toy line protocol against a
 * scripted peer whose every action comes from the input.
 *
 * The first byte is the options byte every harness in the suite starts with:
 *   bits 0-1  hold_bytes        16, 64, 1 KiB, 16 KiB
 *   bits 2-3  max_output_bytes  32, 128, 1 KiB, 64 KiB
 *   bits 4-5  budget            4 KiB, 16 KiB, 128 KiB, 4 MiB
 *   bit  6    the peer reads only when told (else it reads everything)
 *   bit  7    a read-progress rule, from the next four bytes
 * Then each byte is an action, some with argument bytes after it:
 *   0 send (length 1-64, then the bytes)   1 advance (n x 50 ms)
 *   2 peer reads (n x 8 bytes)   3 peer fin   4 peer reset
 *   5 pause reading   6 resume reading   7 half-close
 *   8 deadline (now + n x 100 ms)
 *   9 write-progress rule (grace, window, minimum, stall: four bytes)
 *   10 the protocol closes the connection (the reason from one byte)
 *   11 the protocol destroys the connection from its next callback
 *   12 the wall clock jumps ((n - 128) hours, either way)
 *   13 the protocol writes (n x 64 + m bytes, from two bytes)
 *   14 the test destroys the connection from a script call
 *   15 a read error   16 a write error
 *   17 the protocol closes in stages (n x 100 ms, then m x 16 bytes)
 *
 * After every action the invariants are checked, and a failed one is printed
 * as "fuzz_net_stream: invariant: <name>" before the harness aborts:
 *   output bound          the connection never holds more than its struct,
 *                         its holding buffer and max_output_bytes, measured
 *                         by what the allocator handed it, and never reports
 *                         more output buffered than the bound
 *   use after close       no callback after on_end, a write after the end is
 *                         refused, and a call that freed the connection says
 *                         so (GNIO_ERR_CANCELLED)
 *   budget exceeded       the bytes the budget took from the allocator under
 *                         it never pass its limit, counted by that allocator
 *                         and not by the budget
 *   deadline early        a connection ended by its deadline ended at or
 *                         after it on the monotonic clock, whatever the wall
 *                         clock did
 *   allocation not freed  once the connection is destroyed, the budget, and
 *                         the allocator under it, hold nothing of it
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/net/net.h>

#include "toy_line.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <unordered_map>

namespace {

[[noreturn]] void broken(const char * invariant) {
  std::fprintf(stderr, "fuzz_net_stream: invariant: %s\n", invariant);
  std::abort();
}

struct Input {
  const uint8_t * p;
  size_t n;
  size_t i = 0;
  bool more() const {
    return i < n;
  }
  uint8_t next() {
    return i < n ? p[i++] : 0;
  }
};

const uint64_t kHold[] = {16, 64, 1024, 16384};
const uint64_t kOutput[] = {32, 128, 1024, 65536};
const uint64_t kBudget[] = {4096, 16384, 131072, 4u << 20};

// The allocator under the budget, counting every live block by the size it
// was asked for: the harness's own measure of what the budget took, so that
// the budget invariant does not rest on the budget's own count.
struct Counting {
  std::unordered_map<uintptr_t, size_t> live; // keyed by address
  size_t bytes = 0;
  size_t peak = 0;
  GNIO_Allocator a{};

  Counting() {
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) {
      return static_cast<Counting *>(ctx)->take(std::malloc(n ? n : 1), n);
    };
    a.calloc_fn = [](void * ctx, size_t k, size_t n) -> void * {
      if (n && k > SIZE_MAX / n) {
        return nullptr;
      }
      return static_cast<Counting *>(ctx)->take(
          std::calloc(k ? k : 1, n ? n : 1), k * n);
    };
    a.realloc_fn = [](void * ctx, void * p, size_t n) -> void * {
      Counting * c = static_cast<Counting *>(ctx);
      if (!p) {
        return c->take(std::malloc(n ? n : 1), n);
      }
      uintptr_t old = reinterpret_cast<uintptr_t>(p);
      void * q = std::realloc(p, n ? n : 1);
      if (q) {
        c->give(old);
        c->take(q, n);
      }
      return q;
    };
    a.free_fn = [](void * ctx, void * p) {
      if (p) {
        static_cast<Counting *>(ctx)->give(reinterpret_cast<uintptr_t>(p));
        std::free(p);
      }
    };
  }
  void * take(void * p, size_t n) {
    if (p) {
      live[reinterpret_cast<uintptr_t>(p)] = n;
      bytes += n;
      peak = bytes > peak ? bytes : peak;
    }
    return p;
  }
  void give(uintptr_t p) {
    auto it = live.find(p);
    if (it != live.end()) {
      bytes -= it->second;
      live.erase(it);
    }
  }
};

// What the harness knows of the connection and its world.
struct World {
  Counting base;
  size_t budget_self = 0; // the budget's own bytes, before any block
  size_t conn_self = 0;   // the connection's struct and its header
  uint64_t limit = 0;
  uint64_t hold = 0;
  uint64_t max_output = 0;
  GNIO_Budget * budget = nullptr;
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  GNIO_Conn * conn = nullptr; // null once destroyed
  ToyLine toy;
  uint64_t deadline = GNIO_NEVER;
  bool closed_by_protocol = false; // which may name any reason
  bool destroyed_by_call = false;

  uint64_t now() {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  }
};

// The allowance per block for the budget's size header.
const size_t kHeaderSlack = 64;

void check_freed(World & w) {
  if (gnio_budget_in_use(w.budget) != 0
      || w.base.bytes != w.budget_self) {
    broken("allocation not freed");
  }
}

void check(World & w) {
  if (w.base.peak - w.budget_self > w.limit) {
    broken("budget exceeded");
  }
  if (w.toy.callbacks_after_end > 0) {
    broken("use after close");
  }
  if (!w.conn) {
    check_freed(w);
    return;
  }
  size_t held = w.base.bytes - w.budget_self;
  if (held > w.conn_self + w.hold + w.max_output + 2 * kHeaderSlack
      || gnio_conn_output_buffered(w.conn) > w.max_output) {
    broken("output bound");
  }
  GNIO_EndReason end = gnio_conn_end_reason(w.conn);
  if (end == GNIO_END_DEADLINE && !w.closed_by_protocol
      && (w.deadline == GNIO_NEVER || w.now() < w.deadline)) {
    broken("deadline early");
  }
  if (end != GNIO_END_OPEN) {
    static const uint8_t x = 'x';
    if (gnio_conn_write(w.conn, &x, 1) != GNIO_ERR_INVALID) {
      broken("use after close");
    }
  }
}

// A call into the connection that may call the protocol back: if the
// protocol destroyed it there, the call must say so.
void called(World & w, GNIO_Result r) {
  if (w.toy.destroyed && w.conn) {
    if (r != GNIO_ERR_CANCELLED) {
      broken("use after close");
    }
    w.conn = nullptr;
  } else if (r == GNIO_ERR_CANCELLED) {
    broken("use after close");
  }
}

GNIO_Progress progress(Input & in) {
  GNIO_Progress p;
  p.grace_ms = in.next() * 100u;
  p.window_ms = in.next() * 100u;
  p.min_bytes = in.next();
  p.stall_ms = in.next() * 100u;
  return p;
}

void act(World & w, Input & in, uint8_t op) {
  GNIO_Script * s = w.script;
  switch (op) {
  case 0: {
    size_t len = in.next() % 64u + 1u;
    if (len > in.n - in.i) {
      len = in.n - in.i;
    }
    gnio_script_send(s, in.p + in.i, len);
    in.i += len;
    return;
  }
  case 1:
    gnio_script_advance(s, in.next() * 50u);
    return;
  case 2:
    gnio_script_peer_read(s, in.next() * 8u);
    return;
  case 3:
    gnio_script_fin(s);
    return;
  case 4:
    gnio_script_reset(s);
    return;
  case 15:
    gnio_script_read_error(s);
    return;
  case 16:
    gnio_script_write_error(s);
    return;
  case 12: {
    int64_t hours = static_cast<int64_t>(in.next()) - 128;
    gnio_virtual_clock_set_unix(w.vc,
        gnio_clock_unix_s(gnio_virtual_clock_clock(w.vc)) + hours * 3600);
    return;
  }
  case 14:
    gnio_script_call(s, [](void * ctx) {
      World * self = static_cast<World *>(ctx);
      if (self->conn && !self->destroyed_by_call) {
        self->destroyed_by_call = true;
        gnio_conn_destroy(self->conn);
      }
    }, &w);
    return;
  default:
    break;
  }
  // The rest are the protocol's own calls; their arguments are read even
  // once the connection is gone, so that an input means the same throughout.
  switch (op) {
  case 5:
    if (w.conn) {
      called(w, gnio_conn_pause_read(w.conn));
    }
    break;
  case 6:
    if (w.conn) {
      called(w, gnio_conn_resume_read(w.conn));
    }
    break;
  case 7:
    if (w.conn) {
      called(w, gnio_conn_shutdown_write(w.conn));
    }
    break;
  case 8: {
    uint64_t at = w.now() + in.next() * 100u;
    if (w.conn && gnio_conn_set_deadline(w.conn, at) == GNIO_OK) {
      w.deadline = at;
    }
    break;
  }
  case 9: {
    GNIO_Progress p = progress(in);
    if (w.conn) {
      gnio_conn_set_write_progress(w.conn, &p);
    }
    break;
  }
  case 10: {
    GNIO_EndReason why = static_cast<GNIO_EndReason>(
        1 + in.next() % (GNIO_END_COUNT - 1));
    if (w.conn && gnio_conn_end_reason(w.conn) == GNIO_END_OPEN) {
      w.closed_by_protocol = true;
      called(w, gnio_conn_close(w.conn, why));
    }
    break;
  }
  case 11:
    w.toy.destroy_in_next_callback = true;
    break;
  case 17: {
    uint64_t ms = in.next() * 100u;
    uint64_t bytes = in.next() * 16u;
    if (w.conn) {
      called(w, gnio_conn_close_staged(w.conn, ms, bytes));
    }
    break;
  }
  case 13: {
    static const uint8_t junk[64 * 255 + 64] = {0};
    size_t len = in.next() * 64u;
    len += in.next() % 64u;
    if (w.conn) {
      called(w, gnio_conn_write(w.conn, junk, len));
    }
    break;
  }
  default:
    break;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  Input in{data, size};
  const unsigned opt = in.next();
  World w;
  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.hold_bytes = w.hold = kHold[opt & 3u];
  limits.max_output_bytes = w.max_output = kOutput[(opt >> 2) & 3u];
  w.limit = kBudget[(opt >> 4) & 3u];

  if (gnio_budget_create(&w.base.a, w.limit, &w.budget) != GNIO_OK) {
    return 0;
  }
  w.budget_self = w.base.bytes;
  if (gnio_virtual_clock_create(nullptr, 1000, 1700000000, &w.vc) != GNIO_OK
      || gnio_script_create(nullptr, w.vc,
             (opt & 0x40u) ? 0 : GNIO_SCRIPT_UNLIMITED, &w.script)
          != GNIO_OK) {
    gnio_virtual_clock_destroy(w.vc);
    gnio_budget_destroy(w.budget);
    return 0;
  }

  GNIO_ConnHandler h = ToyLine::handler();
  if (gnio_conn_create(gnio_budget_allocator(w.budget), &limits,
          gnio_script_transport(w.script), gnio_virtual_clock_clock(w.vc), &h,
          &w.toy, &w.conn) == GNIO_OK) {
    w.conn_self = w.base.bytes - w.budget_self;
    w.toy.conn = w.conn;
    called(w, gnio_conn_start(w.conn));
    if (w.conn && (opt & 0x80u)) {
      GNIO_Progress p = progress(in);
      gnio_conn_set_read_progress(w.conn, &p);
    }
    check(w);
    while (in.more() && w.conn) {
      act(w, in, in.next() % 18u);
      if (w.conn) {
        gnio_script_run(w.script, w.conn);
        if (w.toy.destroyed || w.destroyed_by_call) {
          // Freed during the run; the script must not have touched it since.
          w.conn = nullptr;
        }
      }
      check(w);
    }
    if (w.conn) {
      gnio_conn_destroy(w.conn);
      w.conn = nullptr;
    }
    if (w.toy.callbacks_after_end > 0) {
      broken("use after close");
    }
  }
  check_freed(w);
  // Also when no connection was made: its parts are allocations too.
  if (w.base.peak - w.budget_self > w.limit) {
    broken("budget exceeded");
  }
  gnio_script_destroy(w.script);
  gnio_virtual_clock_destroy(w.vc);
  if (gnio_budget_destroy(w.budget) != GNIO_OK) {
    broken("allocation not freed");
  }
  return 0;
}
