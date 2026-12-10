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
 * A connection: backpressure both ways, the half-close, the holding read, the
 * output bound, and one report of how it ended.
 *
 * RFC 9293, section 3.6: closing is one direction at a time ("The user who
 * CLOSEs may continue to RECEIVE"), and the peer's close is signaled "even if
 * no RECEIVEs are outstanding" - which, for a protocol that has paused
 * reading, is what the holding read provides.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/conn.h>

#include "conn_internal.h"

#include <string.h>

/*
 * A progress rule's state. Windows are fixed: the first starts when the grace
 * ends (or when the rule starts running, if later), and each later one where
 * the last ended. A byte is counted in the window it arrives in.
 */
typedef struct {
  GNIO_Progress rule;
  bool armed;            // set, and not fired since
  bool running;          // armed and measuring (see sync_trackers)
  uint64_t grace_until;  // no window starts before this
  uint64_t window_start;
  uint64_t window_bytes; // bytes counted in [window_start, +window_ms)
  uint64_t last_byte;    // the stall is measured from here
} Tracker;

struct GNIO_Conn {
  const GNIO_Allocator * alloc;
  GNIO_Transport transport;
  GNIO_Clock clock;
  GNIO_ConnHandler h;
  void * ctx;

  size_t hold_cap;   // limits.hold_bytes
  size_t out_max;    // limits.max_output_bytes

  // The read buffer. Not paused, a read lands here and goes straight to the
  // protocol; paused, reads accumulate here (the holding read) up to
  // hold_cap. Allocated at the first read, which gnio_conn_start() makes, so
  // a started connection holds hold_cap bytes until it ends; one created and
  // never started holds none.
  uint8_t * hold;
  size_t held;

  // Output not yet taken by the transport: out[out_start, out_start+out_len).
  uint8_t * out;
  size_t out_alloc;
  size_t out_start;
  size_t out_len;

  bool started;
  bool ended;        // no more I/O; buffers emptied, transport closed
  bool end_reported; // on_end called and buffers freed
  GNIO_EndReason reason;

  bool paused;
  bool may_read;     // the driver said readable, and no read has blocked since
  bool may_write;    // likewise for writing
  bool eof_pending;  // the peer's end of stream is read and not yet delivered
  bool read_eof;     // on_read_eof delivered
  bool shut_requested;
  bool write_shut;   // the transport's sending side is closed
  bool drain_due;    // bytes were queued since the last on_drain

  // The staged close (gnio_conn_close_staged): every byte read from the
  // call on is discarded, counted in linger_seen; the time bound starts
  // once the FIN is out and the peer has acknowledged everything sent, as
  // far as the transport can tell, and the wait for that acknowledgment is
  // itself bounded by linger_ms from the FIN.
  bool lingering;
  uint64_t linger_ms;
  uint64_t linger_bytes;
  uint64_t linger_seen;
  uint64_t linger_until; // monotonic ms, or GNIO_NEVER before the FIN
  bool ack_waiting;      // the FIN is out, the peer has not acknowledged all
  uint64_t ack_poll_at;  // when to ask the transport again

  uint64_t deadline; // monotonic ms, or GNIO_NEVER
  unsigned fired;    // timers fired in this outermost call (1 << GNIO_Timeout)
  Tracker rd;
  Tracker wr;

  unsigned depth;    // calls into this connection in progress
  bool destroy_pending;

  // Set by the driver that owns the connection (a listener's): told when
  // the next wakeup may have moved, and gnio_conn_destroy() is a close.
  GNIO_ConnDriver driver;
  bool driven;
};

const char * gnio_end_reason_string(GNIO_EndReason reason) {
  switch (reason) {
  case GNIO_END_OPEN:
    return "open";
  case GNIO_END_CLOSED:
    return "closed";
  case GNIO_END_LOCAL:
    return "closed locally";
  case GNIO_END_RESET:
    return "reset by peer";
  case GNIO_END_IO:
    return "transport error";
  case GNIO_END_OOM:
    return "out of memory";
  case GNIO_END_LIMIT:
    return "limit exceeded";
  case GNIO_END_DEADLINE:
    return "deadline passed";
  case GNIO_END_READ_STALL:
    return "read stalled";
  case GNIO_END_READ_RATE:
    return "read too slow";
  case GNIO_END_WRITE_STALL:
    return "write stalled";
  case GNIO_END_WRITE_RATE:
    return "write too slow";
  case GNIO_END_LINGER_TIMEOUT:
    return "staged close timed out";
  case GNIO_END_LINGER_LIMIT:
    return "staged close limit exceeded";
  case GNIO_END_STOPPED:
    return "server stopped";
  case GNIO_END_COUNT:
    break;
  }
  return "unknown";
}

const char * gnio_timeout_string(GNIO_Timeout which) {
  switch (which) {
  case GNIO_TIMEOUT_DEADLINE:
    return "deadline";
  case GNIO_TIMEOUT_READ_STALL:
    return "read stall";
  case GNIO_TIMEOUT_READ_RATE:
    return "read rate";
  case GNIO_TIMEOUT_WRITE_STALL:
    return "write stall";
  case GNIO_TIMEOUT_WRITE_RATE:
    return "write rate";
  case GNIO_TIMEOUT_COUNT:
    break;
  }
  return "unknown";
}

static uint64_t sat_add(uint64_t a, uint64_t b) {
  return a > GNIO_NEVER - b ? GNIO_NEVER : a + b;
}

static uint64_t now_ms(const GNIO_Conn * c) {
  return c->clock.monotonic_ms(c->clock.ctx);
}

/* Bytes the transport took and has not passed on yet. */
static size_t unsent(const GNIO_Conn * c) {
  return c->transport.unsent ? c->transport.unsent(c->transport.ctx) : 0;
}

/* Bytes (and the FIN) the transport passed on that the peer has not yet
 * acknowledged; 0 when it has acknowledged all, or the transport cannot
 * tell. */
static size_t unacked(const GNIO_Conn * c) {
  return c->transport.unacked ? c->transport.unacked(c->transport.ctx) : 0;
}

/* How often a staged close asks the transport whether the peer has
 * acknowledged everything: nothing reports it, so it is asked. A later
 * answer only starts the time bound later, never ends it sooner. */
#define ACK_POLL_MS 10

/* The staged close's FIN is out (now, or before the call): start the time
 * bound, at once if the peer has acknowledged everything sent (or the
 * transport cannot tell), or once it has, the wait for that bounded by the
 * time bound itself. */
static void linger_from(GNIO_Conn * c, uint64_t now) {
  c->linger_until = sat_add(now, c->linger_ms);
  c->ack_waiting = unacked(c) != 0;
  c->ack_poll_at = c->ack_waiting ? sat_add(now, ACK_POLL_MS) : GNIO_NEVER;
}

/* After a staged close's FIN the protocol has closed: no timer of its own
 * (the deadline, the read and write rules) reaches it any more, and only the
 * staged close's bounds apply. */
static bool protocol_closed(const GNIO_Conn * c) {
  return c->lingering && c->write_shut;
}

/* Output not yet passed on: queued here, or taken and held by the
 * transport. */
static bool output_waiting(const GNIO_Conn * c) {
  return c->out_len > 0 || unsent(c) > 0;
}

/* Start measuring at @p now: a fresh window, and the stall counted from it. */
static void tracker_start(Tracker * t, uint64_t now) {
  uint64_t start = now > t->grace_until ? now : t->grace_until;
  t->running = true;
  t->window_start = start;
  t->window_bytes = 0;
  t->last_byte = start;
}

static void tracker_sync(Tracker * t, bool active, uint64_t now) {
  if (!t->armed || !active) {
    t->running = false;
  } else if (!t->running) {
    tracker_start(t, now);
  }
}

/* The read rule measures the peer, so it runs only while reading. */
static bool read_active(const GNIO_Conn * c) {
  return c->started && !c->ended && !c->paused && !c->read_eof
      && !c->eof_pending && !c->lingering;
}

static void sync_trackers(GNIO_Conn * c) {
  if (!c->rd.armed && !c->wr.armed) {
    return;
  }
  uint64_t now = now_ms(c);
  tracker_sync(&c->rd, read_active(c), now);
  tracker_sync(&c->wr, !c->ended && output_waiting(c), now);
}

/*
 * Bytes moved at @p now. A window that has ended is settled first: one that
 * met its minimum rolls forward to the window holding @p now; one that did
 * not is left due, for run_timers to fire, and the bytes are not counted.
 */
static void tracker_bytes(Tracker * t, uint64_t now, uint64_t n) {
  if (!t->armed) {
    return;
  }
  if (!t->running) {
    // The bytes are the transition: output was written and taken, or reading
    // resumed and bytes came, within the call that made the rule active,
    // before the end of that call would have started it.
    tracker_start(t, now);
  }
  if (now > t->last_byte) {
    t->last_byte = now;
  }
  uint64_t w = t->rule.window_ms;
  if (w == 0) {
    return;
  }
  if (now >= sat_add(t->window_start, w)) {
    if (t->window_bytes < t->rule.min_bytes) {
      return;
    }
    uint64_t k = (now - t->window_start) / w;
    if (k > 1 && t->rule.min_bytes > 0) {
      // The window after the one that met its minimum ended empty.
      t->window_start += w;
      t->window_bytes = 0;
      return;
    }
    t->window_start += k * w;
    t->window_bytes = 0;
  }
  if (now >= t->window_start) {
    t->window_bytes = sat_add(t->window_bytes, n);
  }
}

/* When the tracker next needs looking at, or GNIO_NEVER. */
static uint64_t tracker_wakeup(const Tracker * t) {
  if (!t->running) {
    return GNIO_NEVER;
  }
  uint64_t wake = GNIO_NEVER;
  if (t->rule.stall_ms > 0) {
    wake = sat_add(t->last_byte, t->rule.stall_ms);
  }
  if (t->rule.window_ms > 0) {
    uint64_t end = sat_add(t->window_start, t->rule.window_ms);
    if (end < wake) {
      wake = end;
    }
  }
  return wake;
}

/* 0 if nothing is due; 1 for the stall; 2 for the rate. */
static int tracker_due(Tracker * t, uint64_t now) {
  if (!t->running) {
    return 0;
  }
  if (t->rule.stall_ms > 0 && now >= sat_add(t->last_byte, t->rule.stall_ms)) {
    return 1;
  }
  uint64_t w = t->rule.window_ms;
  if (w > 0 && now >= sat_add(t->window_start, w)) {
    if (t->window_bytes < t->rule.min_bytes) {
      return 2;
    }
    uint64_t k = (now - t->window_start) / w;
    if (k > 1 && t->rule.min_bytes > 0) {
      return 2;
    }
    t->window_start += k * w;
    t->window_bytes = 0;
  }
  return 0;
}

static void * conn_alloc(GNIO_Conn * c, size_t n) {
  return c->alloc->malloc_fn(c->alloc->ctx, n);
}

static void conn_free(GNIO_Conn * c, void * p) {
  if (p) {
    c->alloc->free_fn(c->alloc->ctx, p);
  }
}

/*
 * End the connection: no more I/O, no more callbacks except on_end. The
 * buffers are emptied now and freed (and on_end called) only when the
 * outermost call into the connection is about to return, because a callback
 * that closed the connection may still be reading the bytes it was given.
 */
static void end_conn(GNIO_Conn * c, GNIO_EndReason reason) {
  if (c->ended) {
    return;
  }
  // Orderly only when the peer was told the stream is complete and it is:
  // the FIN went out after every queued byte, and no byte the peer sent is
  // being thrown away unread. Anything else is an abort, so that a peer never
  // takes a truncated stream for a whole one (RFC 9293, sections 3.6 and
  // 3.6.1).
  bool orderly = c->write_shut && c->out_len == 0 && c->held == 0
      && reason != GNIO_END_RESET && reason != GNIO_END_IO
      && reason != GNIO_END_LINGER_LIMIT && reason != GNIO_END_STOPPED;
  c->ended = true;
  c->reason = reason;
  c->held = 0;
  c->out_len = 0;
  c->out_start = 0;
  c->transport.close(c->transport.ctx, !orderly);
}

static void finalize(GNIO_Conn * c) {
  if (!c->ended || c->end_reported) {
    return;
  }
  c->end_reported = true;
  conn_free(c, c->hold);
  c->hold = NULL;
  conn_free(c, c->out);
  c->out = NULL;
  c->out_alloc = 0;
  // A connection never started has told the protocol nothing, so it is not
  // told of the end either: destroying or closing it only releases it.
  if (c->started && c->h.on_end) {
    c->h.on_end(c, c->ctx, c->reason);
  }
}

/*
 * Both sides have closed their sending side: the connection is done. The
 * peer's side counts as closed once its end of stream has been delivered, or
 * - while the protocol has paused reading - once it has been seen: a protocol
 * that has closed its own sending side can answer nothing, so the bytes still
 * held (which on_hangup reported) are discarded rather than leaving the
 * connection open until a deadline.
 */
static void check_finish(GNIO_Conn * c) {
  if (!c->ended && c->write_shut
      && (c->read_eof
          || (c->eof_pending && (c->paused || c->lingering)))) {
    end_conn(c, GNIO_END_CLOSED);
  }
}

/* A timer fired: the protocol decides, or with no on_timeout the connection
 * ends with the matching reason. */
static void fire(GNIO_Conn * c, GNIO_Timeout which) {
  if (c->h.on_timeout) {
    c->h.on_timeout(c, c->ctx, which);
  } else {
    end_conn(c, (GNIO_EndReason)(GNIO_END_DEADLINE + (int)which));
  }
}

static bool fired_once(GNIO_Conn * c, GNIO_Timeout which) {
  return (c->fired & (1u << which)) != 0;
}

/*
 * Fire the first timer that is due, if any. True if one fired, so the caller
 * moves bytes again (the protocol may have written or closed) and looks again.
 * Each timer fires at most once in one outermost call: a protocol that re-arms
 * it from on_timeout at or before now is told again at the next call (the
 * driver's next tick), not again here, where it would never return.
 * Deadlines are on the monotonic clock only: the wall clock being set must
 * neither fire nor delay one.
 */
static bool run_timers(GNIO_Conn * c) {
  if (!c->started || c->ended) {
    return false;
  }
  uint64_t now = now_ms(c);
  // The staged close's time bound is the connection's own: it ends the
  // connection rather than asking the protocol, which has closed.
  if (c->lingering && c->ack_waiting && now >= c->ack_poll_at) {
    if (unacked(c) == 0) {
      // Acknowledged: the time to read on starts now.
      c->ack_waiting = false;
      c->ack_poll_at = GNIO_NEVER;
      c->linger_until = sat_add(now, c->linger_ms);
    } else {
      c->ack_poll_at = sat_add(now, ACK_POLL_MS);
    }
  }
  if (c->lingering && now >= c->linger_until) {
    end_conn(c, GNIO_END_LINGER_TIMEOUT);
    return true;
  }
  if (protocol_closed(c)) {
    return false;
  }
  uint64_t deadline_now = now;
  if (c->deadline != GNIO_NEVER && deadline_now >= c->deadline
      && !fired_once(c, GNIO_TIMEOUT_DEADLINE)) {
    c->deadline = GNIO_NEVER;
    c->fired |= 1u << GNIO_TIMEOUT_DEADLINE;
    fire(c, GNIO_TIMEOUT_DEADLINE);
    return true;
  }
  Tracker * ts[2] = {&c->rd, &c->wr};
  for (int i = 0; i < 2; i++) {
    int due = tracker_due(ts[i], now);
    GNIO_Timeout which =
        (GNIO_Timeout)(GNIO_TIMEOUT_READ_STALL + 2 * i + (due - 1));
    if (due && !fired_once(c, which)) {
      ts[i]->armed = false;
      ts[i]->running = false;
      c->fired |= 1u << which;
      fire(c, which);
      return true;
    }
  }
  return false;
}

static void end_for(GNIO_Conn * c, GNIO_IoStatus st) {
  end_conn(c, st == GNIO_IO_RESET ? GNIO_END_RESET : GNIO_END_IO);
}

/* Send what the transport takes. True if anything changed. */
static bool flush(GNIO_Conn * c) {
  bool progressed = false;
  while (!c->ended && c->out_len > 0 && c->may_write) {
    size_t n = 0;
    GNIO_IoStatus st = c->transport.write(c->transport.ctx,
        c->out + c->out_start, c->out_len, &n);
    if (st == GNIO_IO_WOULD_BLOCK) {
      c->may_write = false;
      break;
    }
    if (st != GNIO_IO_OK || n == 0 || n > c->out_len) {
      end_for(c, st == GNIO_IO_OK ? GNIO_IO_ERROR : st);
      return true;
    }
    tracker_bytes(&c->wr, now_ms(c), n);
    c->out_start += n;
    c->out_len -= n;
    if (c->out_len == 0) {
      c->out_start = 0;
    }
    progressed = true;
  }
  if (c->ended || output_waiting(c)) {
    return progressed;
  }
  // All passed on: the write rule is suspended here, so that output written
  // after this (by on_drain, in this same call, or later) starts a new
  // window rather than continuing this one.
  c->wr.running = false;
  if (c->drain_due) {
    c->drain_due = false;
    if (c->h.on_drain) {
      c->h.on_drain(c, c->ctx);
    }
    return true;
  }
  if (c->shut_requested && !c->write_shut) {
    c->write_shut = true;
    GNIO_IoStatus st = c->transport.shutdown_write(c->transport.ctx);
    if (st != GNIO_IO_OK) {
      end_for(c, st);
      return true;
    }
    if (c->lingering) {
      linger_from(c, now_ms(c));
    }
    check_finish(c);
    return true;
  }
  return progressed;
}

/* One read from the transport. True if anything changed. */
static bool read_once(GNIO_Conn * c) {
  if (c->read_eof || c->eof_pending) {
    return false;
  }
  if (!c->hold) {
    c->hold = conn_alloc(c, c->hold_cap);
    if (!c->hold) {
      end_conn(c, GNIO_END_OOM);
      return true;
    }
  }
  size_t n = 0;
  GNIO_IoStatus st;
  if (c->lingering) {
    // The staged close: read on, so that the peer's bytes are taken rather
    // than left to reset the connection, and discard them. Past the bound
    // the peer is sending more than the protocol will wait for.
    st = c->transport.read(c->transport.ctx, c->hold, c->hold_cap, &n);
    if (st == GNIO_IO_OK && n > 0 && n <= c->hold_cap) {
      c->linger_seen = sat_add(c->linger_seen, n);
      if (c->linger_seen > c->linger_bytes) {
        end_conn(c, GNIO_END_LINGER_LIMIT);
      }
      return true;
    }
  } else if (c->paused) {
    // The holding read: while the protocol has paused reading, one bounded
    // read stays posted, so that the peer's close or reset is still seen.
    // Once the buffer is full the peer has sent that much more than was
    // asked for, and its close is seen when reading resumes.
    size_t space = c->hold_cap - c->held;
    if (space == 0) {
      return false;
    }
    st = c->transport.read(c->transport.ctx, c->hold + c->held, space, &n);
    if (st == GNIO_IO_OK && n > 0 && n <= space) {
      c->held += n;
      return true;
    }
  } else {
    st = c->transport.read(c->transport.ctx, c->hold, c->hold_cap, &n);
    if (st == GNIO_IO_OK && n > 0 && n <= c->hold_cap) {
      tracker_bytes(&c->rd, now_ms(c), n);
      c->h.on_data(c, c->ctx, c->hold, n);
      return true;
    }
  }
  switch (st) {
  case GNIO_IO_WOULD_BLOCK:
    c->may_read = false;
    return false;
  case GNIO_IO_EOF:
    c->eof_pending = true;
    if (c->paused && !c->lingering && c->h.on_hangup) {
      c->h.on_hangup(c, c->ctx, c->held);
    }
    check_finish(c);
    return true;
  case GNIO_IO_OK:
    // A count of zero, or more than was asked for: the transport is broken.
    end_conn(c, GNIO_END_IO);
    return true;
  default:
    end_for(c, st);
    return true;
  }
}

/*
 * Move bytes until nothing more can move: output to the transport, held
 * input and a held end of stream to the protocol, then fresh input. Runs only
 * at the outermost call into the connection, so callbacks are never nested.
 */
static void pump(GNIO_Conn * c) {
  while (!c->ended) {
    bool progressed = flush(c);
    if (c->ended) {
      break;
    }
    if (!c->paused && c->held > 0) {
      size_t n = c->held;
      c->held = 0;
      c->h.on_data(c, c->ctx, c->hold, n);
      continue;
    }
    if (!c->paused && !c->lingering && c->eof_pending) {
      c->eof_pending = false;
      c->read_eof = true;
      if (c->h.on_read_eof) {
        c->h.on_read_eof(c, c->ctx);
      }
      check_finish(c);
      continue;
    }
    if (c->may_read && read_once(c)) {
      continue;
    }
    if (!progressed) {
      break;
    }
  }
}

static void free_conn(GNIO_Conn * c) {
  conn_free(c, c->hold);
  conn_free(c, c->out);
  const GNIO_Allocator * alloc = c->alloc;
  alloc->free_fn(alloc->ctx, c);
}

/* The next wakeup may have moved: a driver that keeps a timer for it
 * re-reads it. */
static void notify_driver(GNIO_Conn * c) {
  if (c->driven && c->driver.wakeup_changed) {
    c->driver.wakeup_changed(c->driver.ctx);
  }
}

static void enter(GNIO_Conn * c) {
  if (c->depth == 0) {
    c->fired = 0;
  }
  c->depth++;
}

/* Returns true if the connection was freed, so the caller must not touch it. */
static bool leave(GNIO_Conn * c) {
  if (c->depth == 1) {
    while (c->started && !c->ended) {
      pump(c);
      sync_trackers(c);
      if (!run_timers(c)) {
        break;
      }
    }
    finalize(c);
  }
  c->depth--;
  if (c->depth == 0 && c->destroy_pending) {
    free_conn(c);
    return true;
  }
  if (c->depth == 0) {
    notify_driver(c);
  }
  return false;
}

GNIO_Result gnio_conn_create(const GNIO_Allocator * allocator,
    const GNIO_Limits * limits, const GNIO_Transport * transport,
    const GNIO_Clock * clock, const GNIO_ConnHandler * handler, void * ctx,
    GNIO_Conn ** out_conn) {
  if (!transport || !clock || !handler || !handler->on_data || !out_conn
      || !transport->read || !transport->write || !transport->shutdown_write
      || !transport->close || !clock->monotonic_ms || !clock->unix_s) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Limits defaults;
  if (!limits) {
    gnio_limits_default(&defaults);
    limits = &defaults;
  }
  if (limits->hold_bytes == 0 || limits->hold_bytes > SIZE_MAX
      || limits->max_output_bytes == 0 || limits->max_output_bytes > SIZE_MAX) {
    return GNIO_ERR_INVALID;
  }
  if (!allocator) {
    allocator = gnio_allocator_default();
  }
  GNIO_Conn * c = allocator->malloc_fn(allocator->ctx, sizeof *c);
  if (!c) {
    return GNIO_ERR_OOM;
  }
  memset(c, 0, sizeof *c);
  c->alloc = allocator;
  c->transport = *transport;
  c->clock = *clock;
  c->h = *handler;
  c->ctx = ctx;
  c->hold_cap = (size_t)limits->hold_bytes;
  c->out_max = (size_t)limits->max_output_bytes;
  c->reason = GNIO_END_OPEN;
  c->deadline = GNIO_NEVER;
  *out_conn = c;
  return GNIO_OK;
}

void gnio_conn_destroy(GNIO_Conn * c) {
  if (!c) {
    return;
  }
  if (c->driven) {
    // The driver frees it once its transport is released; for the protocol
    // this is a close.
    if (!c->ended) {
      enter(c);
      end_conn(c, GNIO_END_LOCAL);
      leave(c);
    }
    return;
  }
  c->destroy_pending = true;
  enter(c);
  end_conn(c, GNIO_END_LOCAL);
  leave(c);
}

GNIO_Result gnio_conn_start(GNIO_Conn * c) {
  if (!c || c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->started = true;
  c->may_read = true;
  c->may_write = true;
  enter(c);
  if (c->h.on_open) {
    c->h.on_open(c, c->ctx);
  }
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_readable(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->may_read = true;
  enter(c);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_writable(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->may_write = true;
  enter(c);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_write(GNIO_Conn * c, const uint8_t * data, size_t len) {
  if (!c || (!data && len > 0)) {
    return GNIO_ERR_INVALID;
  }
  if (!c->started || c->ended || c->shut_requested) {
    return GNIO_ERR_INVALID;
  }
  if (len == 0) {
    return GNIO_OK;
  }
  // The output bound: refused whole, never truncated.
  if (len > c->out_max - c->out_len) {
    return GNIO_ERR_LIMIT;
  }
  size_t need = c->out_len + len;
  if (c->out_start + need > c->out_alloc) {
    if (c->out_start > 0) {
      memmove(c->out, c->out + c->out_start, c->out_len);
      c->out_start = 0;
    }
    if (need > c->out_alloc) {
      // Grow by doubling from 1 KiB, and no further than the bound, so that
      // a connection that writes little holds little. The loop ends whatever
      // the check above decided: the buffer is sized from what it must hold.
      size_t cap = c->out_alloc ? c->out_alloc : 1024;
      while (cap < need) {
        cap = cap > SIZE_MAX / 2 ? need : cap * 2;
      }
      if (cap > c->out_max && need <= c->out_max) {
        cap = c->out_max;
      }
      uint8_t * grown = c->alloc->realloc_fn(c->alloc->ctx, c->out, cap);
      if (!grown) {
        return GNIO_ERR_OOM;
      }
      c->out = grown;
      c->out_alloc = cap;
    }
  }
  memcpy(c->out + c->out_start + c->out_len, data, len);
  c->out_len += len;
  c->drain_due = true;
  enter(c);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_shutdown_write(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->shut_requested = true;
  enter(c);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_close_staged(GNIO_Conn * c, uint64_t linger_ms,
    uint64_t linger_bytes) {
  if (!c || !c->started || c->ended || c->lingering) {
    return GNIO_ERR_INVALID;
  }
  c->lingering = true;
  c->linger_ms = linger_ms;
  c->linger_bytes = linger_bytes;
  // Bytes held while paused are the protocol's no longer: discarded, and
  // counted, as every byte from here on is.
  c->linger_seen = c->held;
  c->held = 0;
  c->linger_until = GNIO_NEVER;
  c->ack_waiting = false;
  c->ack_poll_at = GNIO_NEVER;
  c->shut_requested = true;
  if (c->write_shut) {
    // Already half-closed: the FIN has gone, so the bounds run from now.
    linger_from(c, now_ms(c));
  }
  enter(c);
  if (c->linger_seen > c->linger_bytes) {
    end_conn(c, GNIO_END_LINGER_LIMIT);
  }
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_pause_read(GNIO_Conn * c) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->paused = true;
  sync_trackers(c);
  if (c->depth == 0) {
    notify_driver(c);
  }
  return GNIO_OK;
}

GNIO_Result gnio_conn_resume_read(GNIO_Conn * c) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->paused = false;
  enter(c);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_close(GNIO_Conn * c, GNIO_EndReason reason) {
  if (!c || c->ended || reason <= GNIO_END_OPEN || reason >= GNIO_END_COUNT) {
    return GNIO_ERR_INVALID;
  }
  enter(c);
  end_conn(c, reason);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_set_deadline(GNIO_Conn * c, uint64_t at_ms) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->deadline = at_ms;
  if (c->depth == 0) {
    notify_driver(c);
  }
  return GNIO_OK;
}

uint64_t gnio_conn_deadline(const GNIO_Conn * c) {
  return c ? c->deadline : GNIO_NEVER;
}

static GNIO_Result set_progress(GNIO_Conn * c, Tracker * t,
    const GNIO_Progress * rule) {
  if (!rule) {
    memset(t, 0, sizeof *t);
    return GNIO_OK;
  }
  // A rule must ask for something: a window with no minimum would wake the
  // driver at the end of every window to check nothing.
  if ((rule->window_ms == 0 && rule->stall_ms == 0)
      || (rule->window_ms != 0 && rule->min_bytes == 0)) {
    return GNIO_ERR_INVALID;
  }
  uint64_t now = now_ms(c);
  memset(t, 0, sizeof *t);
  t->rule = *rule;
  t->armed = true;
  t->grace_until = sat_add(now, rule->grace_ms);
  sync_trackers(c);
  if (c->depth == 0) {
    notify_driver(c);
  }
  return GNIO_OK;
}

GNIO_Result gnio_conn_set_read_progress(GNIO_Conn * c,
    const GNIO_Progress * rule) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  return set_progress(c, &c->rd, rule);
}

GNIO_Result gnio_conn_set_write_progress(GNIO_Conn * c,
    const GNIO_Progress * rule) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  return set_progress(c, &c->wr, rule);
}

uint64_t gnio_conn_next_wakeup(const GNIO_Conn * c) {
  // Nothing fires before gnio_conn_start(), and gnio_conn_tick() refuses a
  // connection not started, so there is nothing to wake for.
  if (!c || !c->started || c->ended) {
    return GNIO_NEVER;
  }
  uint64_t wake = protocol_closed(c) ? GNIO_NEVER : c->deadline;
  if (c->lingering && c->linger_until < wake) {
    wake = c->linger_until;
  }
  if (c->lingering && c->ack_waiting && c->ack_poll_at < wake) {
    wake = c->ack_poll_at;
  }
  if (protocol_closed(c)) {
    return wake;
  }
  uint64_t r = tracker_wakeup(&c->rd);
  uint64_t w = tracker_wakeup(&c->wr);
  if (r < wake) {
    wake = r;
  }
  if (w < wake) {
    wake = w;
  }
  return wake;
}

GNIO_Result gnio_conn_tick(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  enter(c);
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

uint64_t gnio_conn_now_ms(const GNIO_Conn * c) {
  return c ? now_ms(c) : 0;
}

size_t gnio_conn_output_buffered(const GNIO_Conn * c) {
  return c ? c->out_len : 0;
}

size_t gnio_conn_output_room(const GNIO_Conn * c) {
  if (!c || !c->started || c->ended || c->shut_requested) {
    return 0;
  }
  return c->out_max - c->out_len;
}

size_t gnio_conn_held(const GNIO_Conn * c) {
  return c ? c->held : 0;
}

bool gnio_conn_is_paused(const GNIO_Conn * c) {
  return c ? c->paused : false;
}

GNIO_EndReason gnio_conn_end_reason(const GNIO_Conn * c) {
  return c ? c->reason : GNIO_END_OPEN;
}

void gnio_conn_set_driver(GNIO_Conn * c, const GNIO_ConnDriver * driver) {
  c->driver = *driver;
  c->driven = true;
}

const GNIO_ConnDriver * gnio_conn_driver(const GNIO_Conn * c) {
  return c && c->driven ? &c->driver : NULL;
}

void gnio_conn_set_handler(GNIO_Conn * c, const GNIO_ConnHandler * handler,
    void * ctx) {
  c->h = *handler;
  c->ctx = ctx;
}

void gnio_conn_release(GNIO_Conn * c) {
  if (!c) {
    return;
  }
  c->driven = false;
  gnio_conn_destroy(c);
}
