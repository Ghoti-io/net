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
#include <string.h>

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
  // hold_cap. Allocated at the first read, so an idle connection holds none.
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

  unsigned depth;    // calls into this connection in progress
  bool destroy_pending;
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
  case GNIO_END_COUNT:
    break;
  }
  return "unknown";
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
  c->ended = true;
  c->reason = reason;
  c->held = 0;
  c->out_len = 0;
  c->out_start = 0;
  c->transport.close(c->transport.ctx);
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
  if (c->h.on_end) {
    c->h.on_end(c, c->ctx, c->reason);
  }
}

static void check_finish(GNIO_Conn * c) {
  if (!c->ended && c->read_eof && c->write_shut) {
    end_conn(c, GNIO_END_CLOSED);
  }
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
    c->out_start += n;
    c->out_len -= n;
    if (c->out_len == 0) {
      c->out_start = 0;
    }
    progressed = true;
  }
  if (c->ended || c->out_len > 0) {
    return progressed;
  }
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
  if (c->paused) {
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
    if (c->paused && c->h.on_hangup) {
      c->h.on_hangup(c, c->ctx, c->held);
    }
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
    if (!c->paused && c->eof_pending) {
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

static void enter(GNIO_Conn * c) {
  c->depth++;
}

/* Returns true if the connection was freed, so the caller must not touch it. */
static bool leave(GNIO_Conn * c) {
  if (c->depth == 1) {
    if (c->started && !c->ended) {
      pump(c);
    }
    finalize(c);
  }
  c->depth--;
  if (c->depth == 0 && c->destroy_pending) {
    free_conn(c);
    return true;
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
  *out_conn = c;
  return GNIO_OK;
}

void gnio_conn_destroy(GNIO_Conn * c) {
  if (!c) {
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
  leave(c);
  return GNIO_OK;
}

GNIO_Result gnio_conn_readable(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->may_read = true;
  enter(c);
  leave(c);
  return GNIO_OK;
}

GNIO_Result gnio_conn_writable(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->may_write = true;
  enter(c);
  leave(c);
  return GNIO_OK;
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
  leave(c);
  return GNIO_OK;
}

GNIO_Result gnio_conn_shutdown_write(GNIO_Conn * c) {
  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->shut_requested = true;
  enter(c);
  leave(c);
  return GNIO_OK;
}

GNIO_Result gnio_conn_pause_read(GNIO_Conn * c) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->paused = true;
  return GNIO_OK;
}

GNIO_Result gnio_conn_resume_read(GNIO_Conn * c) {
  if (!c || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->paused = false;
  enter(c);
  leave(c);
  return GNIO_OK;
}

GNIO_Result gnio_conn_close(GNIO_Conn * c, GNIO_EndReason reason) {
  if (!c || c->ended || reason <= GNIO_END_OPEN || reason >= GNIO_END_COUNT) {
    return GNIO_ERR_INVALID;
  }
  enter(c);
  end_conn(c, reason);
  leave(c);
  return GNIO_OK;
}

size_t gnio_conn_output_buffered(const GNIO_Conn * c) {
  return c ? c->out_len : 0;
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
