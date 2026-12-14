/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Net.
 *
 * Ghoti.io Net is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License version 3 as published by
 * the Free Software Foundation.
 *
 * Ghoti.io Net is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The fiber layer's adapter: a connection's protocol that buffers what
 * arrives, records what happened, and wakes the fiber parked for it.
 */

#include <ghoti.io/net/fiber.h>

#include <ghoti.io/cutil/thread.h>
#include <string.h>

#include "../conn/conn_internal.h"

struct GNIO_FiberConn {
  const GNIO_Allocator * alloc;
  GNIO_FiberScheduler scheduler;
  GNIO_FiberStartFn start;
  void * user;

  GNIO_Conn * conn;   // from the first callback to the end
  GNIO_Clock clock;   // the connection's, read at the first callback
  size_t bound;       // hold_bytes, read at the first callback
  GCU_Thread thread;  // the callbacks' thread
  GNIO_EndReason reason;
  bool seen;          // a callback has been made
  bool eof;
  bool ended;
  bool paused;        // by this adapter, at the bound
  bool parked;
  bool woken;
  bool stopping;      // the server that accepted it is stopping
  bool stop_told;     // a park has said so
  bool doomed;        // destroyed, and freed once no callback of its is left
  unsigned calling;   // callbacks of this adapter running

  uint8_t * data;     // what arrived and was not read: data[from, from+held)
  size_t from;
  size_t held;
  size_t cap;

  GNIO_FiberPark park;
};

static void free_adapter(GNIO_FiberConn * fc) {
  const GNIO_Allocator * a = fc->alloc;
  if (fc->data) {
    a->free_fn(a->ctx, fc->data);
  }
  a->free_fn(a->ctx, fc);
}

static void poke(GNIO_FiberConn * fc) {
  if (fc->parked && !fc->woken) {
    fc->woken = true;
    fc->scheduler.wake(fc->scheduler.ctx, &fc->park);
  }
}

/* Bytes that arrived and the fiber has not read: an upgrade over them would
 * take plaintext for what followed the upgrade command. */
static bool buffered(const void * ctx) {
  return ((const GNIO_FiberConn *)ctx)->held > 0;
}

/* What every callback does first: the first one learns the connection, and
 * starts the fiber. */
static void enter(GNIO_FiberConn * fc, GNIO_Conn * conn) {
  fc->calling++;
  if (!fc->seen) {
    fc->seen = true;
    fc->conn = conn;
    fc->clock = *gnio_conn_clock(conn);
    fc->bound = gnio_conn_hold_bytes(conn);
    fc->thread = gcu_thread_get_current_id();
    gnio_conn_set_buffered(conn, buffered, fc);
  }
}

static void leave(GNIO_FiberConn * fc) {
  fc->calling--;
  if (fc->doomed && !fc->calling && fc->ended) {
    free_adapter(fc);
  }
}

/* The first callback starts the fiber, which finds what that callback
 * brought; a later one wakes it. */
static void announce(GNIO_FiberConn * fc, bool first) {
  if (first) {
    fc->start(fc->user, fc);
  } else {
    poke(fc);
  }
}

static void on_open(GNIO_Conn * conn, void * ctx) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  announce(fc, first);
  leave(fc);
}

/* Append, growing as needed; false when memory is refused. */
static bool append(GNIO_FiberConn * fc, const uint8_t * data, size_t len) {
  if (len > fc->cap - fc->from - fc->held) {
    if (len <= fc->cap - fc->held) {
      memmove(fc->data, fc->data + fc->from, fc->held);
    } else {
      if (len > SIZE_MAX - fc->held) {
        return false;
      }
      size_t cap = fc->held + len;
      uint8_t * grown = fc->alloc->malloc_fn(fc->alloc->ctx, cap);
      if (!grown) {
        return false;
      }
      if (fc->held) {
        memcpy(grown, fc->data + fc->from, fc->held);
      }
      if (fc->data) {
        fc->alloc->free_fn(fc->alloc->ctx, fc->data);
      }
      fc->data = grown;
      fc->cap = cap;
    }
    fc->from = 0;
  }
  memcpy(fc->data + fc->from + fc->held, data, len);
  fc->held += len;
  return true;
}

static void on_data(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  if (!append(fc, data, len)) {
    // Bytes cannot be dropped from a stream.
    (void)gnio_conn_close(conn, GNIO_END_OOM);
  } else if (fc->held >= fc->bound && !fc->paused) {
    fc->paused = gnio_conn_pause_read(conn) == GNIO_OK;
  }
  announce(fc, first);
  leave(fc);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  fc->eof = true;
  announce(fc, first);
  leave(fc);
}

static void on_drain(GNIO_Conn * conn, void * ctx) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  announce(fc, first);
  leave(fc);
}

/* A STARTTLS completed: there is room to write again. */
static void on_tls_ready(GNIO_Conn * conn, void * ctx) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  announce(fc, first);
  leave(fc);
}

static void on_stop(GNIO_Conn * conn, void * ctx) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  fc->stopping = true;
  announce(fc, first);
  leave(fc);
}

static void on_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  GNIO_FiberConn * fc = ctx;
  bool first = !fc->seen;
  enter(fc, conn);
  fc->ended = true;
  fc->reason = reason;
  // The connection is finished with: a dialed one is freed by this, and a
  // server's is the server's to free once this returns.
  fc->conn = NULL;
  gnio_conn_destroy(conn);
  announce(fc, first);
  leave(fc);
}

GNIO_Result gnio_fiber_conn_create(const GNIO_Allocator * allocator,
    const GNIO_FiberScheduler * scheduler, GNIO_FiberStartFn start,
    void * user, GNIO_FiberConn ** out_fc) {
  if (!scheduler || !scheduler->park || !scheduler->wake || !start || !out_fc) {
    return GNIO_ERR_INVALID;
  }
  if (!allocator) {
    allocator = gnio_allocator_default();
  }
  GNIO_FiberConn * fc = allocator->malloc_fn(allocator->ctx, sizeof *fc);
  if (!fc) {
    return GNIO_ERR_OOM;
  }
  memset(fc, 0, sizeof *fc);
  fc->alloc = allocator;
  fc->scheduler = *scheduler;
  fc->start = start;
  fc->user = user;
  *out_fc = fc;
  return GNIO_OK;
}

GNIO_Result gnio_fiber_conn_handler(GNIO_FiberConn * fc,
    GNIO_ConnHandler * out_handler, void ** out_ctx) {
  if (!fc || !out_handler || !out_ctx) {
    return GNIO_ERR_INVALID;
  }
  memset(out_handler, 0, sizeof *out_handler);
  out_handler->on_open = on_open;
  out_handler->on_data = on_data;
  out_handler->on_read_eof = on_read_eof;
  out_handler->on_drain = on_drain;
  out_handler->on_end = on_end;
  out_handler->on_stop = on_stop;
  out_handler->on_tls_ready = on_tls_ready;
  *out_ctx = fc;
  return GNIO_OK;
}

GNIO_Conn * gnio_fiber_conn_conn(const GNIO_FiberConn * fc) {
  return fc ? fc->conn : NULL;
}

GNIO_EndReason gnio_fiber_conn_end_reason(const GNIO_FiberConn * fc) {
  return fc && fc->ended ? fc->reason : GNIO_END_OPEN;
}

bool gnio_fiber_conn_stopping(const GNIO_FiberConn * fc) {
  return fc && fc->stopping;
}

bool gnio_fiber_conn_eof(const GNIO_FiberConn * fc) {
  return fc && fc->eof && !fc->held;
}

static bool on_thread(const GNIO_FiberConn * fc) {
  return fc->seen && gcu_thread_get_current_id() == fc->thread;
}

static bool holds(const GNIO_FiberConn * fc, GNIO_FiberWait what,
    GNIO_FiberWake * why) {
  *why = GNIO_FIBER_WAKE_READY;
  if (what == GNIO_FIBER_READABLE) {
    if (fc->held || (fc->eof && !fc->ended)) {
      return true;
    }
  } else if (fc->conn && gnio_conn_output_room(fc->conn)) {
    return true;
  }
  *why = GNIO_FIBER_WAKE_ENDED;
  return fc->ended;
}

GNIO_Result gnio_fiber_park(GNIO_FiberConn * fc, GNIO_FiberWait what,
    uint64_t deadline_ms, GNIO_FiberWake * out_why) {
  if (!fc || !out_why || what < GNIO_FIBER_READABLE
      || what >= GNIO_FIBER_WAIT_COUNT || !on_thread(fc) || fc->parked) {
    return GNIO_ERR_INVALID;
  }
  for (;;) {
    GNIO_FiberWake why;
    if (holds(fc, what, &why)) {
      *out_why = why;
      return GNIO_OK;
    }
    if (fc->stopping && !fc->stop_told) {
      // Said once: what is in hand may still need parks of its own.
      fc->stop_told = true;
      *out_why = GNIO_FIBER_WAKE_STOPPING;
      return GNIO_OK;
    }
    uint64_t delay = GNIO_FIBER_NO_DEADLINE;
    if (deadline_ms != GNIO_FIBER_NO_DEADLINE) {
      uint64_t now = fc->clock.monotonic_ms(fc->clock.ctx);
      if (now >= deadline_ms) {
        *out_why = GNIO_FIBER_WAKE_DEADLINE;
        return GNIO_OK;
      }
      delay = deadline_ms - now;
    }
    fc->parked = true;
    fc->woken = false;
    GNIO_Result r = fc->scheduler.park(fc->scheduler.ctx, &fc->park, delay);
    fc->parked = false;
    if (!on_thread(fc)) {
      return GNIO_ERR_INVALID;
    }
    if (r != GNIO_OK) {
      return r;
    }
  }
}

GNIO_Result gnio_fiber_conn_read(GNIO_FiberConn * fc, void * buffer,
    size_t length, size_t * out_length) {
  if (!fc || !buffer || !out_length || !on_thread(fc)) {
    return GNIO_ERR_INVALID;
  }
  size_t n = length < fc->held ? length : fc->held;
  if (n) {
    memcpy(buffer, fc->data + fc->from, n);
    fc->from += n;
    fc->held -= n;
  }
  *out_length = n;
  if (fc->paused && fc->held < fc->bound && fc->conn) {
    // Last: what was held is delivered from inside this.
    fc->paused = false;
    (void)gnio_conn_resume_read(fc->conn);
  }
  return GNIO_OK;
}

GNIO_Result gnio_fiber_conn_destroy(GNIO_FiberConn * fc) {
  if (!fc) {
    return GNIO_OK;
  }
  if (fc->parked) {
    return GNIO_ERR_REFUSED;
  }
  fc->doomed = true;
  if (fc->conn) {
    // Its end frees the adapter, here or when the callback running returns.
    gnio_conn_destroy(fc->conn);
  } else if (!fc->calling) {
    free_adapter(fc);
  }
  return GNIO_OK;
}
