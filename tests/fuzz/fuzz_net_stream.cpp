/**
 * @file
 *
 * fuzz_net_stream: a connection running the toy line protocol against a
 * scripted peer whose every action comes from the input.
 *
 * The first byte is the options byte every harness in the suite starts with:
 *   bits 0-1  hold_bytes        16, 64, 1 KiB, 16 KiB
 *   bits 2-3  max_output_bytes  32, 128, 1 KiB, 64 KiB
 *   bits 4-5  budget            2 KiB, 16 KiB, 128 KiB, 4 MiB
 *   bit  6    the peer reads only when told (else it reads everything)
 *   bit  7    a read-progress rule, from the next four bytes
 * Then each byte is an action, some with an argument byte after it:
 *   0 send (length 1-64, then the bytes)   1 advance (n x 50 ms)
 *   2 peer reads (n x 8 bytes)   3 peer fin   4 peer reset
 *   5 pause reading   6 resume reading   7 half-close
 *   8 deadline (now + n x 100 ms)
 *
 * After every action the invariants are checked, and a failed one is printed
 * as "fuzz_net_stream: invariant: <name>" before the harness aborts:
 *   output bound          the output held never passes max_output_bytes
 *   use after close       no callback after on_end, and a write after the
 *                         end is refused
 *   budget exceeded       the budget's peak never passes its limit
 *   allocation not freed  once the connection is destroyed, the budget
 *                         holds nothing
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/net/net.h>

#include "toy_line.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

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
const uint64_t kBudget[] = {2048, 16384, 131072, 4u << 20};

void check(GNIO_Conn * conn, GNIO_Budget * budget, const ToyLine & toy,
    uint64_t max_output) {
  if (gnio_conn_output_buffered(conn) > max_output) {
    broken("output bound");
  }
  if (gnio_budget_peak(budget) > gnio_budget_limit(budget)) {
    broken("budget exceeded");
  }
  if (toy.callbacks_after_end > 0) {
    broken("use after close");
  }
  if (gnio_conn_end_reason(conn) != GNIO_END_OPEN) {
    static const uint8_t x = 'x';
    if (gnio_conn_write(conn, &x, 1) != GNIO_ERR_INVALID) {
      broken("use after close");
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  Input in{data, size};
  const unsigned opt = in.next();
  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.hold_bytes = kHold[opt & 3u];
  limits.max_output_bytes = kOutput[(opt >> 2) & 3u];

  GNIO_Budget * budget = nullptr;
  if (gnio_budget_create(nullptr, kBudget[(opt >> 4) & 3u], &budget)
      != GNIO_OK) {
    return 0;
  }
  GNIO_VirtualClock * vc = nullptr;
  GNIO_Script * script = nullptr;
  if (gnio_virtual_clock_create(nullptr, 1000, 1700000000, &vc) != GNIO_OK
      || gnio_script_create(nullptr, vc,
             (opt & 0x40u) ? 0 : GNIO_SCRIPT_UNLIMITED, &script) != GNIO_OK) {
    gnio_virtual_clock_destroy(vc);
    gnio_budget_destroy(budget);
    return 0;
  }

  ToyLine toy;
  GNIO_ConnHandler h = ToyLine::handler();
  GNIO_Conn * conn = nullptr;
  if (gnio_conn_create(gnio_budget_allocator(budget), &limits,
          gnio_script_transport(script), gnio_virtual_clock_clock(vc), &h,
          &toy, &conn) == GNIO_OK) {
    toy.conn = conn;
    gnio_conn_start(conn);
    if (opt & 0x80u) {
      GNIO_Progress p;
      p.grace_ms = in.next() * 100u;
      p.window_ms = in.next() * 100u;
      p.min_bytes = in.next();
      p.stall_ms = in.next() * 100u;
      gnio_conn_set_read_progress(conn, &p);
    }
    check(conn, budget, toy, limits.max_output_bytes);
    while (in.more()) {
      uint8_t op = in.next() % 9u;
      switch (op) {
      case 0: {
        size_t len = in.next() % 64u + 1u;
        if (len > in.n - in.i) {
          len = in.n - in.i;
        }
        gnio_script_send(script, in.p + in.i, len);
        in.i += len;
        break;
      }
      case 1:
        gnio_script_advance(script, in.next() * 50u);
        break;
      case 2:
        gnio_script_peer_read(script, in.next() * 8u);
        break;
      case 3:
        gnio_script_fin(script);
        break;
      case 4:
        gnio_script_reset(script);
        break;
      case 5:
        gnio_conn_pause_read(conn);
        break;
      case 6:
        gnio_conn_resume_read(conn);
        break;
      case 7:
        gnio_conn_shutdown_write(conn);
        break;
      case 8:
        gnio_conn_set_deadline(conn, gnio_clock_monotonic_ms(
            gnio_virtual_clock_clock(vc)) + in.next() * 100u);
        break;
      }
      gnio_script_run(script, conn);
      check(conn, budget, toy, limits.max_output_bytes);
    }
    gnio_conn_destroy(conn);
    if (toy.callbacks_after_end > 0) {
      broken("use after close");
    }
  }
  if (gnio_budget_in_use(budget) != 0) {
    broken("allocation not freed");
  }
  gnio_script_destroy(script);
  gnio_virtual_clock_destroy(vc);
  gnio_budget_destroy(budget);
  return 0;
}
