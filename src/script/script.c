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
  ACT_READ_ERROR,
  ACT_WRITE_ERROR,
  ACT_CALL,
  ACT_ACK,
} ActKind;

typedef struct {
  ActKind kind;
  uint8_t * data;   // ACT_SEND: the cut, owned
  size_t len;       // ACT_SEND: its length; ACT_PEER_READ, ACT_ACK: the bytes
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
  bool read_error;  // reading fails once the bytes sent before are read
  bool write_error; // writing fails from now on
  size_t window;    // bytes the peer will take before blocking
  size_t unacked;   // bytes (and the FIN) passed on, not yet acknowledged

  // What has been built, so that a script that makes no sense is refused
  // when it is written rather than run: no byte follows the end of the
  // peer's stream, and nothing about its streams follows a reset.
  bool built_read_end;
  bool built_reset;

  // Running: when this script's next action is due, whether it is waiting
  // on an advance, and the last instant its connection was ticked.
  uint64_t at;
  bool waiting;
  uint64_t last_tick;

  uint8_t * received;
  size_t received_len;
  size_t received_cap;
  bool saw_fin;
  bool closed;
  bool abortive;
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
  if (s->read_error) {
    return GNIO_IO_ERROR;
  }
  return s->fin ? GNIO_IO_EOF : GNIO_IO_WOULD_BLOCK;
}

static GNIO_IoStatus script_write(void * ctx, const uint8_t * data, size_t len,
    size_t * out_n) {
  GNIO_Script * s = ctx;
  if (s->reset) {
    return GNIO_IO_RESET;
  }
  if (s->saw_fin || s->closed || s->write_error) {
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
  s->unacked += n;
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
  if (s->write_error) {
    return GNIO_IO_ERROR;
  }
  s->saw_fin = true;
  s->unacked++; // the FIN takes a place in the stream, and is acknowledged
  return GNIO_IO_OK;
}

static size_t script_unacked(void * ctx) {
  const GNIO_Script * s = ctx;
  return s->unacked;
}


static void script_close(void * ctx, bool abortive) {
  GNIO_Script * s = ctx;
  s->closed = true;
  s->abortive = abortive;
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
  if (!s || (!data && len > 0) || s->built_read_end) {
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
  if (!s || (!data && len > 0) || cut == 0 || s->built_read_end) {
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

GNIO_Result gnio_script_track_acks(GNIO_Script * s) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  s->iface.unacked = script_unacked;
  return GNIO_OK;
}

GNIO_Result gnio_script_ack(GNIO_Script * s, size_t bytes) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  Action * a = append(s, ACT_ACK);
  if (!a) {
    return GNIO_ERR_OOM;
  }
  a->len = bytes;
  s->count++;
  return GNIO_OK;
}

size_t gnio_script_unacked(const GNIO_Script * s) {
  return s ? s->unacked : 0;
}

GNIO_Result gnio_script_fin(GNIO_Script * s) {
  if (!s || s->built_read_end) {
    return GNIO_ERR_INVALID;
  }
  if (!append(s, ACT_FIN)) {
    return GNIO_ERR_OOM;
  }
  s->count++;
  s->built_read_end = true;
  return GNIO_OK;
}

GNIO_Result gnio_script_reset(GNIO_Script * s) {
  if (!s || s->built_reset) {
    return GNIO_ERR_INVALID;
  }
  if (!append(s, ACT_RESET)) {
    return GNIO_ERR_OOM;
  }
  s->count++;
  s->built_reset = true;
  s->built_read_end = true;
  return GNIO_OK;
}

GNIO_Result gnio_script_read_error(GNIO_Script * s) {
  if (!s || s->built_read_end) {
    return GNIO_ERR_INVALID;
  }
  if (!append(s, ACT_READ_ERROR)) {
    return GNIO_ERR_OOM;
  }
  s->count++;
  s->built_read_end = true;
  return GNIO_OK;
}

GNIO_Result gnio_script_write_error(GNIO_Script * s) {
  if (!s || s->built_reset) {
    return GNIO_ERR_INVALID;
  }
  if (!append(s, ACT_WRITE_ERROR)) {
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
 * Let time pass from now to target, for every connection at once. Every
 * wakeup a connection asks for on the way is honored at its own time, in
 * order across all of them, so that a deadline due at 3 s fires at 3 s and
 * not at the end of a 10 s step. Each connection is ticked at most once per
 * instant, and each tick fires each due timer at most once; a protocol that
 * re-arms a timer for the same instant gets one more tick one millisecond
 * later, so time always reaches its target. Every connection is ticked at
 * the target itself.
 */
static uint64_t pass_time(const GNIO_ScriptConn * set, size_t n,
    GNIO_VirtualClock * vc, uint64_t now, uint64_t target) {
  for (;;) {
    uint64_t wake = GNIO_NEVER;
    for (size_t i = 0; i < n; i++) {
      if (!conn_open(set[i].script)) {
        continue;
      }
      uint64_t w = gnio_conn_next_wakeup(set[i].conn);
      if (w <= now && set[i].script->last_tick == now) {
        w = now + 1; // asked again for an instant it was ticked at
      }
      wake = w < wake ? w : wake;
    }
    if (wake > target) {
      break;
    }
    if (wake > now) {
      gnio_virtual_clock_advance_to(vc, wake);
      now = wake;
    }
    for (size_t i = 0; i < n; i++) {
      GNIO_Script * s = set[i].script;
      if (conn_open(s) && s->last_tick != now
          && gnio_conn_next_wakeup(set[i].conn) <= now) {
        s->last_tick = now;
        gnio_conn_tick(set[i].conn);
      }
    }
  }
  gnio_virtual_clock_advance_to(vc, target);
  for (size_t i = 0; i < n; i++) {
    GNIO_Script * s = set[i].script;
    if (conn_open(s) && s->last_tick != target) {
      s->last_tick = target;
      gnio_conn_tick(set[i].conn);
    }
  }
  return target;
}

/* Run one script's actions due now, up to its next advance. */
static void run_due(GNIO_Script * s, GNIO_Conn * conn, uint64_t now) {
  while (!s->waiting && s->cursor < s->count) {
    Action * a = &s->actions[s->cursor++];
    switch (a->kind) {
    case ACT_SEND:
    case ACT_FIN:
    case ACT_RESET:
    case ACT_READ_ERROR:
      if (a->kind == ACT_FIN) {
        s->fin = true;
      } else if (a->kind == ACT_RESET) {
        s->reset = true;
      } else if (a->kind == ACT_READ_ERROR) {
        s->read_error = true;
      }
      if (conn_open(s)) {
        gnio_conn_readable(conn);
      }
      break;
    case ACT_PEER_READ:
    case ACT_WRITE_ERROR:
      if (a->kind == ACT_WRITE_ERROR) {
        s->write_error = true;
      } else if (s->window != GNIO_SCRIPT_UNLIMITED) {
        s->window = a->len >= GNIO_SCRIPT_UNLIMITED - s->window
            ? GNIO_SCRIPT_UNLIMITED - 1
            : s->window + a->len;
      }
      if (conn_open(s)) {
        gnio_conn_writable(conn);
      }
      break;
    case ACT_ADVANCE:
      s->at = a->ms >= GNIO_NEVER - 1 - now ? GNIO_NEVER - 1 : now + a->ms;
      s->waiting = true;
      break;
    case ACT_CALL:
      a->fn(a->ctx);
      break;
    case ACT_ACK:
      // Nothing tells the connection: it asks the transport.
      s->unacked = a->len >= s->unacked ? 0 : s->unacked - a->len;
      break;
    }
  }
}

GNIO_Result gnio_script_run_many(const GNIO_ScriptConn * set, size_t count) {
  if (!set || count == 0) {
    return GNIO_ERR_INVALID;
  }
  for (size_t i = 0; i < count; i++) {
    if (!set[i].script || !set[i].conn
        || set[i].script->clock != set[0].script->clock) {
      return GNIO_ERR_INVALID;
    }
    for (size_t j = 0; j < i; j++) {
      if (set[j].script == set[i].script || set[j].conn == set[i].conn) {
        return GNIO_ERR_INVALID;
      }
    }
  }
  GNIO_VirtualClock * vc = set[0].script->clock;
  uint64_t now = gnio_clock_monotonic_ms(gnio_virtual_clock_clock(vc));
  for (size_t i = 0; i < count; i++) {
    set[i].script->waiting = false;
    set[i].script->last_tick = GNIO_NEVER;
  }
  for (;;) {
    // Every script whose time has come runs, in the order given, up to its
    // next advance; then time passes to the earliest one any script waits
    // for.
    for (size_t i = 0; i < count; i++) {
      run_due(set[i].script, set[i].conn, now);
    }
    uint64_t next = GNIO_NEVER;
    for (size_t i = 0; i < count; i++) {
      if (set[i].script->waiting && set[i].script->at < next) {
        next = set[i].script->at;
      }
    }
    if (next == GNIO_NEVER) {
      return GNIO_OK;
    }
    now = pass_time(set, count, vc, now, next);
    for (size_t i = 0; i < count; i++) {
      if (set[i].script->waiting && set[i].script->at == now) {
        set[i].script->waiting = false;
      }
    }
  }
}

GNIO_Result gnio_script_run(GNIO_Script * s, GNIO_Conn * conn) {
  GNIO_ScriptConn one = {s, conn};
  return gnio_script_run_many(&one, 1);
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

bool gnio_script_closed_abortively(const GNIO_Script * s) {
  return s->closed && s->abortive;
}
