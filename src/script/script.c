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
 * The scripted transport: a peer that follows a script, for tests.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/script.h>
#include <string.h>

typedef enum {
  ACT_SEND,
  ACT_ADVANCE,
  ACT_PEER_READ,
  ACT_FIN,
  ACT_RESET,
  ACT_CALL,
} ActKind;

typedef struct {
  ActKind kind;
  uint8_t * data;   // ACT_SEND: the cut, owned
  size_t len;       // ACT_SEND: its length; ACT_PEER_READ: the bytes
  uint64_t ms;      // ACT_ADVANCE
  GNIO_ScriptCall fn;
  void * ctx;
} Action;

struct GNIO_Script {
  GNIO_Transport iface;
  const GNIO_Allocator * alloc;
  GNIO_VirtualClock * clock;

  Action * actions;
  size_t count;
  size_t cap;
  size_t cursor;    // the next action to run

  // The cuts sent and not yet read: the SEND actions from first_cut up to the
  // cursor, read from offset cut_off of the first.
  size_t first_cut;
  size_t cut_off;

  bool fin;         // the peer has closed its sending side
  bool reset;       // the peer has reset the connection
  size_t window;    // bytes the peer will take before blocking

  uint8_t * received;
  size_t received_len;
  size_t received_cap;
  bool saw_fin;
  bool closed;
};

/* The next SEND at or after index i that has been run, or SIZE_MAX. */
static size_t next_sent_cut(const GNIO_Script * s, size_t i) {
  for (; i < s->cursor; i++) {
    if (s->actions[i].kind == ACT_SEND) {
      return i;
    }
  }
  return SIZE_MAX;
}

static GNIO_IoStatus script_read(void * ctx, uint8_t * buf, size_t cap,
    size_t * out_n) {
  GNIO_Script * s = ctx;
  if (s->reset) {
    return GNIO_IO_RESET;
  }
  size_t i = next_sent_cut(s, s->first_cut);
  if (i != SIZE_MAX) {
    const Action * a = &s->actions[i];
    size_t n = a->len - s->cut_off;
    if (n > cap) {
      n = cap;
    }
    memcpy(buf, a->data + s->cut_off, n);
    s->cut_off += n;
    if (s->cut_off == a->len) {
      s->first_cut = i + 1;
      s->cut_off = 0;
    } else {
      s->first_cut = i;
    }
    *out_n = n;
    return GNIO_IO_OK;
  }
  s->first_cut = s->cursor;
  return s->fin ? GNIO_IO_EOF : GNIO_IO_WOULD_BLOCK;
}

static GNIO_IoStatus script_write(void * ctx, const uint8_t * data, size_t len,
    size_t * out_n) {
  GNIO_Script * s = ctx;
  if (s->reset) {
    return GNIO_IO_RESET;
  }
  if (s->saw_fin || s->closed) {
    return GNIO_IO_ERROR;
  }
  size_t n = len < s->window ? len : s->window;
  if (n == 0) {
    return GNIO_IO_WOULD_BLOCK;
  }
  if (n > s->received_cap - s->received_len) {
    size_t want = s->received_len + n;
    size_t cap = s->received_cap ? s->received_cap : 256;
    while (cap < want) {
      cap = cap > SIZE_MAX / 2 ? want : cap * 2;
    }
    uint8_t * grown = s->alloc->realloc_fn(s->alloc->ctx, s->received, cap);
    if (!grown) {
      // The peer could not take the bytes: to the connection, a failed
      // transport, which it reports as such.
      return GNIO_IO_ERROR;
    }
    s->received = grown;
    s->received_cap = cap;
  }
  memcpy(s->received + s->received_len, data, n);
  s->received_len += n;
  if (s->window != GNIO_SCRIPT_UNLIMITED) {
    s->window -= n;
  }
  *out_n = n;
  return GNIO_IO_OK;
}

static GNIO_IoStatus script_shutdown_write(void * ctx) {
  GNIO_Script * s = ctx;
  if (s->reset) {
    return GNIO_IO_RESET;
  }
  s->saw_fin = true;
  return GNIO_IO_OK;
}

static void script_close(void * ctx) {
  ((GNIO_Script *)ctx)->closed = true;
}

GNIO_Result gnio_script_create(const GNIO_Allocator * allocator,
    GNIO_VirtualClock * clock, size_t window, GNIO_Script ** out_script) {
  if (!clock || !out_script) {
    return GNIO_ERR_INVALID;
  }
  if (!allocator) {
    allocator = gnio_allocator_default();
  }
  GNIO_Script * s = allocator->malloc_fn(allocator->ctx, sizeof *s);
  if (!s) {
    return GNIO_ERR_OOM;
  }
  memset(s, 0, sizeof *s);
  s->iface.ctx = s;
  s->iface.read = script_read;
  s->iface.write = script_write;
  s->iface.shutdown_write = script_shutdown_write;
  s->iface.close = script_close;
  s->alloc = allocator;
  s->clock = clock;
  s->window = window;
  *out_script = s;
  return GNIO_OK;
}

void gnio_script_destroy(GNIO_Script * s) {
  if (!s) {
    return;
  }
  for (size_t i = 0; i < s->count; i++) {
    if (s->actions[i].data) {
      s->alloc->free_fn(s->alloc->ctx, s->actions[i].data);
    }
  }
  if (s->actions) {
    s->alloc->free_fn(s->alloc->ctx, s->actions);
  }
  if (s->received) {
    s->alloc->free_fn(s->alloc->ctx, s->received);
  }
  s->alloc->free_fn(s->alloc->ctx, s);
}

const GNIO_Transport * gnio_script_transport(GNIO_Script * s) {
  return s ? &s->iface : NULL;
}

static Action * append(GNIO_Script * s, ActKind kind) {
  if (s->count == s->cap) {
    size_t cap = s->cap ? s->cap * 2 : 16;
    if (cap > SIZE_MAX / sizeof(Action)) {
      return NULL;
    }
    Action * grown = s->alloc->realloc_fn(s->alloc->ctx, s->actions,
        cap * sizeof(Action));
    if (!grown) {
      return NULL;
    }
    s->actions = grown;
    s->cap = cap;
  }
  Action * a = &s->actions[s->count];
  memset(a, 0, sizeof *a);
  a->kind = kind;
  return a;
}

GNIO_Result gnio_script_send(GNIO_Script * s, const uint8_t * data,
    size_t len) {
  if (!s || (!data && len > 0)) {
    return GNIO_ERR_INVALID;
  }
  if (len == 0) {
    return GNIO_OK;
  }
  uint8_t * copy = s->alloc->malloc_fn(s->alloc->ctx, len);
  if (!copy) {
    return GNIO_ERR_OOM;
  }
  Action * a = append(s, ACT_SEND);
  if (!a) {
    s->alloc->free_fn(s->alloc->ctx, copy);
    return GNIO_ERR_OOM;
  }
  memcpy(copy, data, len);
  a->data = copy;
  a->len = len;
  s->count++;
  return GNIO_OK;
}

GNIO_Result gnio_script_send_cuts(GNIO_Script * s, const uint8_t * data,
    size_t len, size_t cut) {
  if (!s || (!data && len > 0) || cut == 0) {
    return GNIO_ERR_INVALID;
  }
  for (size_t off = 0; off < len; off += cut) {
    size_t n = len - off < cut ? len - off : cut;
    GNIO_Result r = gnio_script_send(s, data + off, n);
    if (r != GNIO_OK) {
      return r;
    }
  }
  return GNIO_OK;
}

GNIO_Result gnio_script_advance(GNIO_Script * s, uint64_t ms) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  Action * a = append(s, ACT_ADVANCE);
  if (!a) {
    return GNIO_ERR_OOM;
  }
  a->ms = ms;
  s->count++;
  return GNIO_OK;
}

GNIO_Result gnio_script_peer_read(GNIO_Script * s, size_t bytes) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  Action * a = append(s, ACT_PEER_READ);
  if (!a) {
    return GNIO_ERR_OOM;
  }
  a->len = bytes;
  s->count++;
  return GNIO_OK;
}

GNIO_Result gnio_script_fin(GNIO_Script * s) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  if (!append(s, ACT_FIN)) {
    return GNIO_ERR_OOM;
  }
  s->count++;
  return GNIO_OK;
}

GNIO_Result gnio_script_reset(GNIO_Script * s) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  if (!append(s, ACT_RESET)) {
    return GNIO_ERR_OOM;
  }
  s->count++;
  return GNIO_OK;
}

GNIO_Result gnio_script_call(GNIO_Script * s, GNIO_ScriptCall fn, void * ctx) {
  if (!s || !fn) {
    return GNIO_ERR_INVALID;
  }
  Action * a = append(s, ACT_CALL);
  if (!a) {
    return GNIO_ERR_OOM;
  }
  a->fn = fn;
  a->ctx = ctx;
  s->count++;
  return GNIO_OK;
}

/*
 * Whether the connection may still be called. Once it has closed the
 * transport it has ended, and may already have been freed (destroyed from one
 * of its callbacks, or by the test in a call action), so the script never
 * touches it again: the transport's own close record decides, never a query
 * on the connection.
 */
static bool conn_open(const GNIO_Script * s) {
  return !s->closed;
}

/*
 * Let time pass. Every wakeup the connection asks for on the way is honored
 * at its own time, in order, so that a deadline due at 3 s fires at 3 s and
 * not at the end of a 10 s step. Each tick fires each due timer at most once;
 * a protocol that re-arms a timer for the same instant gets one more tick one
 * millisecond later, so the script always reaches its target.
 */
static void advance(GNIO_Script * s, GNIO_Conn * conn, uint64_t ms) {
  const GNIO_Clock * clock = gnio_virtual_clock_clock(s->clock);
  uint64_t now = gnio_clock_monotonic_ms(clock);
  uint64_t target = ms >= GNIO_NEVER - 1 - now ? GNIO_NEVER - 1 : now + ms;
  bool ticked_at_target = false;
  while (conn_open(s)) {
    uint64_t wake = gnio_conn_next_wakeup(conn);
    if (wake > target) {
      break;
    }
    if (wake > now) {
      gnio_virtual_clock_advance_to(s->clock, wake);
      now = wake;
    }
    gnio_conn_tick(conn);
    ticked_at_target = now == target;
    if (conn_open(s) && gnio_conn_next_wakeup(conn) <= now) {
      // Asked again for the same instant: move on rather than spin.
      if (now == target) {
        break;
      }
      gnio_virtual_clock_advance_to(s->clock, now + 1);
      now++;
    }
  }
  gnio_virtual_clock_advance_to(s->clock, target);
  if (conn_open(s) && !ticked_at_target) {
    gnio_conn_tick(conn);
  }
}

GNIO_Result gnio_script_run(GNIO_Script * s, GNIO_Conn * conn) {
  if (!s || !conn) {
    return GNIO_ERR_INVALID;
  }
  while (s->cursor < s->count) {
    Action * a = &s->actions[s->cursor++];
    switch (a->kind) {
    case ACT_SEND:
    case ACT_FIN:
    case ACT_RESET:
      if (a->kind == ACT_FIN) {
        s->fin = true;
      } else if (a->kind == ACT_RESET) {
        s->reset = true;
      }
      if (conn_open(s)) {
        gnio_conn_readable(conn);
      }
      break;
    case ACT_PEER_READ:
      if (s->window != GNIO_SCRIPT_UNLIMITED) {
        s->window = a->len >= GNIO_SCRIPT_UNLIMITED - s->window
            ? GNIO_SCRIPT_UNLIMITED - 1
            : s->window + a->len;
      }
      if (conn_open(s)) {
        gnio_conn_writable(conn);
      }
      break;
    case ACT_ADVANCE:
      advance(s, conn, a->ms);
      break;
    case ACT_CALL:
      a->fn(a->ctx);
      break;
    }
  }
  return GNIO_OK;
}

const uint8_t * gnio_script_received(const GNIO_Script * s, size_t * out_len) {
  *out_len = s->received_len;
  return s->received_len ? s->received : NULL;
}

bool gnio_script_peer_saw_fin(const GNIO_Script * s) {
  return s->saw_fin;
}

bool gnio_script_closed(const GNIO_Script * s) {
  return s->closed;
}
