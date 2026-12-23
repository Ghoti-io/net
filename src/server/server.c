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
 * The server: loops, listeners, accept and its errors, the caps, the
 * hand-off, stop and destroy, and the threads that run loops.
 *
 * Sources: POSIX `accept` (XSH, Issue 8) and the Linux accept(2) page for
 * which accept errors mean a resource ran out, which are the new
 * connection's own, and which mean the listening socket is unusable;
 * Winsock's error codes and `AcceptEx` for the same on Windows.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE // accept4, so a shed connection is never inheritable
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L // F_DUPFD_CLOEXEC
#endif

#ifdef _WIN32
// Before anything that includes windows.h (cutil's mutex and semaphore do).
#include <winsock2.h>
#endif

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/clock.h>
#include <ghoti.io/cutil/error.h>
#include <ghoti.io/cutil/semaphore.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/server.h>

#include "../conn/conn_internal.h"
#include "../memory/budget_internal.h"
#include "../tls/tls_internal.h"
#include "server_internal.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define BACKOFF_FIRST_MS 10
#define BACKOFF_MAX_MS 1000
// The most accepts one refusal for memory makes to empty a backlog,
// resetting each connection taken, so that shedding never holds the loop for
// long; any left wait for the next retry, at most BACKOFF_MAX_MS away.
#define SHED_MAX 64

static uint64_t now_ms(void) {
  int64_t t = gcu_clock_monotonic_ms();
  return t < 0 ? 0 : (uint64_t)t;
}

static uint64_t sat_add(uint64_t a, uint64_t b) {
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static void lock(GNIO_Server * s) {
  GCU_MUTEX_LOCK(s->lock);
}

static void unlock(GNIO_Server * s) {
  GCU_MUTEX_UNLOCK(s->lock);
}

/* The server's own allocator: a block of the budget's with its size in
 * front, counted in own_bytes as the budget counts it (its size, this header
 * and the budget's own header). */
typedef union {
  size_t size;
  max_align_t align;
} OwnHeader;

static size_t own_charge(size_t n) {
  return n + sizeof(OwnHeader) + gnio_budget_overhead();
}

static void * own_malloc(void * ctx, size_t n) {
  GNIO_Server * s = ctx;
  if (n > SIZE_MAX - sizeof(OwnHeader) - gnio_budget_overhead()) {
    return NULL;
  }
  OwnHeader * h = s->alloc->malloc_fn(s->alloc->ctx, sizeof *h + n);
  if (!h) {
    return NULL;
  }
  h->size = n;
  gcu_atomic_size_fetch_add(&s->own_bytes, own_charge(n));
  return h + 1;
}

static void own_free(void * ctx, void * p) {
  GNIO_Server * s = ctx;
  if (!p) {
    return;
  }
  OwnHeader * h = (OwnHeader *)p - 1;
  gcu_atomic_size_fetch_sub(&s->own_bytes, own_charge(h->size));
  s->alloc->free_fn(s->alloc->ctx, h);
}

static void * own_calloc(void * ctx, size_t count, size_t size) {
  if (size != 0 && count > SIZE_MAX / size) {
    return NULL;
  }
  void * p = own_malloc(ctx, count * size);
  if (p) {
    memset(p, 0, count * size);
  }
  return p;
}

static void * own_realloc(void * ctx, void * p, size_t n) {
  if (!p) {
    return own_malloc(ctx, n);
  }
  size_t old = ((OwnHeader *)p - 1)->size;
  void * q = own_malloc(ctx, n);
  if (!q) {
    return NULL; // the block is unchanged
  }
  memcpy(q, p, old < n ? old : n);
  own_free(ctx, p);
  return q;
}

static void * s_alloc(GNIO_Server * s, size_t n) {
  return own_malloc(s, n);
}

static void s_free(GNIO_Server * s, void * p) {
  own_free(s, p);
}

/* Bytes of the budget held by anyone but the server itself: an endpoint
 * allocated from gnio_server_budget(), for one. */
static size_t foreign_bytes(GNIO_Server * s) {
  size_t in_use = gnio_budget_in_use(s->budget);
  size_t own = gcu_atomic_size_load(&s->own_bytes);
  return in_use > own ? in_use - own : 0;
}

static void event(GNIO_Server * s, GNIO_ServerEventKind kind,
    const GNIO_Listener * l, int os_error, uint64_t delay_ms) {
  if (!s->config.on_event) {
    return;
  }
  GNIO_ServerEvent e;
  memset(&e, 0, sizeof e);
  e.kind = kind;
  e.listener = l->name;
  e.os_error = os_error;
  e.delay_ms = delay_ms;
  s->config.on_event(s->config.ctx, &e);
}

void gnio_server_count(GNIO_Server * s, GNIO_Counter * counter) {
  (void)s;
  gnio_counter_add(counter, 1);
}

#define COUNT_FIELD(s, field) gnio_counter_add(&(s)->counts.field, 1)
#define UNCOUNT_FIELD(s, field) gnio_counter_sub(&(s)->counts.field, 1)
#define READ_FIELD(s, field) gnio_counter_read(&(s)->counts.field)

void gnio_server_reset_socket(GCU_Socket * sock) {
  if (!sock) {
    return;
  }
  // A reset rather than a FIN: the client is told at once that nothing will
  // be served, and no TIME_WAIT is left on this side.
  (void)gcu_socket_set_option(sock, GCU_SOCKET_OPT_LINGER, 0);
  (void)gcu_socket_close(sock);
}

/* ---- Address prefixes ----------------------------------------------------- */

static bool v4_bytes(const GCU_Socket_Address * a, uint8_t out[4]) {
  static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
  if (a->family == GCU_SOCKET_IPV4) {
    memcpy(out, a->bytes, 4);
    return true;
  }
  if (a->family == GCU_SOCKET_IPV6 && memcmp(a->bytes, mapped, 12) == 0) {
    memcpy(out, a->bytes + 12, 4);
    return true;
  }
  return false;
}

/* How many bits an address of the prefix's family has; 0 for no family. */
static unsigned prefix_width(const GNIO_AddressPrefix * p) {
  return p->address.family == GCU_SOCKET_IPV4 ? 32
      : p->address.family == GCU_SOCKET_IPV6  ? 128
                                              : 0;
}

static bool bits_equal(const uint8_t * a, const uint8_t * b, unsigned bits) {
  unsigned whole = bits / 8;
  if (memcmp(a, b, whole) != 0) {
    return false;
  }
  unsigned rest = bits % 8;
  if (rest == 0) {
    return true;
  }
  uint8_t mask = (uint8_t)(0xFFu << (8 - rest));
  return (a[whole] & mask) == (b[whole] & mask);
}

bool gnio_prefix_match(const GNIO_AddressPrefix * list, size_t count,
    const GCU_Socket_Address * a) {
  if (!list || !a) {
    return false;
  }
  // A mapped address is an IPv4 one on either side: whom a list trusts does not
  // depend on which listener a client came to.
  uint8_t v4[4];
  const bool is_v4 = v4_bytes(a, v4);
  for (size_t i = 0; i < count; i++) {
    const GNIO_AddressPrefix * p = &list[i];
    const unsigned width = prefix_width(p);
    if (p->bits > width) {
      continue;
    }
    uint8_t net[4];
    if (p->bits + 32 >= width && v4_bytes(&p->address, net)) {
      if (is_v4 && bits_equal(v4, net, p->bits + 32 - width)) {
        return true;
      }
    } else if (!is_v4 && p->address.family == GCU_SOCKET_IPV6
        && a->family == GCU_SOCKET_IPV6
        && bits_equal(a->bytes, p->address.bytes, p->bits)) {
      return true;
    }
  }
  return false;
}

static bool prefixes_valid(const GNIO_AddressPrefix * list, size_t count) {
  if (count > 0 && !list) {
    return false;
  }
  for (size_t i = 0; i < count; i++) {
    unsigned max = prefix_width(&list[i]);
    if (max == 0 || list[i].bits > max) {
      return false;
    }
  }
  return true;
}

/* ---- Creating and destroying ---------------------------------------------- */

void gnio_server_config_default(GNIO_ServerConfig * config) {
  if (!config) {
    return;
  }
  memset(config, 0, sizeof *config);
  gnio_limits_default(&config->limits);
  gnio_timeouts_default(&config->timeouts);
  config->allocator = NULL;
}

#define PRESSURE_DEFAULT 875

static bool limits_valid(const GNIO_Limits * l) {
  return l->hold_bytes > 0 && l->hold_bytes <= SIZE_MAX
      && l->max_output_bytes > 0 && l->max_output_bytes <= SIZE_MAX
      && l->budget_pressure_permille <= 1000;
}

/* The timeouts a server reads are the listener's two. A PROXY header's zero
 * time would refuse every connection the moment it was accepted; a zero
 * handshake time selects the default. */
static bool timeouts_valid(const GNIO_Timeouts * t) {
  return t->proxy_header_ms > 0;
}

/* The pressure share in effect: 0 selects the default. */
static uint64_t pressure_of(const GNIO_Limits * l) {
  return l->budget_pressure_permille ? l->budget_pressure_permille
                                     : PRESSURE_DEFAULT;
}

GNIO_Result gnio_server_create(const GNIO_ServerConfig * config,
    GNIO_Server ** out_server) {
  GNIO_ServerConfig defaults;
  if (!config) {
    gnio_server_config_default(&defaults);
    config = &defaults;
  }
  if (!out_server || !limits_valid(&config->limits)
      || !timeouts_valid(&config->timeouts)) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * base =
      config->allocator ? config->allocator : gnio_allocator_default();
  GNIO_Server * s = base->malloc_fn(base->ctx, sizeof *s);
  if (!s) {
    return GNIO_ERR_OOM;
  }
  memset(s, 0, sizeof *s);
  s->config = *config;
  s->base = base;
  GNIO_Result r = gnio_budget_create(base, config->limits.budget_bytes,
      &s->budget);
  if (r != GNIO_OK) {
    base->free_fn(base->ctx, s);
    return r;
  }
  (void)gnio_budget_set_pressure(s->budget,
      pressure_of(&config->limits)); // validated above
  s->alloc = gnio_budget_allocator(s->budget);
  s->own.ctx = s;
  s->own.malloc_fn = own_malloc;
  s->own.calloc_fn = own_calloc;
  s->own.realloc_fn = own_realloc;
  s->own.free_fn = own_free;
  gcu_atomic_size_store(&s->own_bytes, 0);
  s->limits = config->limits;
  s->timeouts = config->timeouts;
  gnio_cap_table_init(&s->by_address, &s->own);
  gnio_cap_table_init(&s->by_proxy, &s->own);
  s->timer_start = gcu_loop_timer_start;
  s->close_post = gcu_loop_post;
  s->accept_start = gcu_loop_accept;
  s->shed_close = gnio_server_shed_close;
  GCU_MUTEX_CREATE(s->lock);
  GCU_MUTEX_CREATE(s->thread_lock);
  *out_server = s;
  return GNIO_OK;
}

// How many on_closed calls this thread is inside. One may come in the middle
// of the server's work on a loop, which must not be detached, and so freed,
// under it.
static _Thread_local unsigned in_on_closed;

static bool listener_open(const GNIO_Listener * l) {
  // Closed and yet to be told of is the loop's work still.
  return !l->closed || l->close_posted;
}

/* Whether @p l holds a destroy off by itself: open, or closed with nothing of
 * it left to count but its on_closed, waiting or running. While a link of its
 * is left, the link's memory holds the destroy off. (lock) */
static bool listener_outstanding(const GNIO_Listener * l) {
  return !l->finished && (listener_open(l) || l->links == 0);
}

static void free_listener(GNIO_Server * s, GNIO_Listener * l);

/* Take a finished listener out of the server's list and free it. The last use
 * of it, and of the server's memory: under the lock, so that a destroy, which
 * takes it, comes after. (lock) */
static void listener_forget(GNIO_Listener * l) {
  GNIO_Server * s = l->server;
  GNIO_Listener ** at = &s->listeners;
  while (*at != l) {
    at = &(*at)->next;
  }
  *at = l->next;
  s->listener_count--;
  free_listener(s, l);
}

void gnio_server_listener_hold(GNIO_Listener * l) {
  lock(l->server);
  l->refs++;
  unlock(l->server);
}

void gnio_server_listener_unref(GNIO_Listener * l, bool link) {
  GNIO_Server * s = l->server;
  lock(s);
  l->links -= link ? 1 : 0;
  bool last = --l->refs == 0;
  unlock(s);
  // Reached once: an open listener holds a reference of its own, and a closed
  // one accepts nothing that could take another.
  if (!last) {
    return;
  }
  if (l->on_closed) {
    in_on_closed++;
    l->on_closed(l->ctx, l);
    in_on_closed--;
  }
  lock(s);
  l->finished = true;
  if (l->given_back) {
    listener_forget(l);
  }
  unlock(s);
}

/* What gnio_server_destroy() would wait on. (lock) */
static size_t outstanding_locked(GNIO_Server * s) {
  size_t outstanding = (size_t)READ_FIELD(s, connections) + s->loop_count
      + s->loops_releasing + s->threads_unjoined;
  for (GNIO_Listener * l = s->listeners; l; l = l->next) {
    if (listener_outstanding(l)) {
      outstanding++;
    }
  }
  return outstanding;
}

size_t gnio_server_outstanding(GNIO_Server * s) {
  if (!s) {
    return 0;
  }
  lock(s);
  size_t outstanding = outstanding_locked(s);
  unlock(s);
  if (outstanding == 0 && foreign_bytes(s) > 0) {
    outstanding = 1; // memory from the server's budget is held elsewhere
  }
  return outstanding;
}

GCU_Loop * gnio_loop_cutil(const GNIO_Loop * loop) {
  return loop ? loop->gcu : NULL;
}

GNIO_Result gnio_server_destroy(GNIO_Server * s, size_t * out_outstanding) {
  if (!s) {
    return GNIO_OK;
  }
  // Everything that can refuse is decided before anything is freed, so a
  // refused destroy leaves the server whole, and a later one can succeed.
  lock(s);
  size_t outstanding = outstanding_locked(s);
  unlock(s);
  // While anything else is held, the memory it holds is its own business;
  // once nothing is, any memory the budget still holds is someone else's.
  if (outstanding == 0 && foreign_bytes(s) > 0) {
    outstanding = 1; // memory from the server's budget is held elsewhere
  }
  if (out_outstanding) {
    *out_outstanding = outstanding;
  }
  if (outstanding > 0) {
    return GNIO_ERR_REFUSED;
  }
  GNIO_Listener * l = s->listeners;
  while (l) {
    GNIO_Listener * next = l->next;
    free_listener(s, l);
    l = next;
  }
  s->listeners = NULL;
  gnio_server_settings_unref(s, s->settings); // the last: no link is left
  s->settings = NULL;
  s_free(s, s->threads);
  s->threads = NULL;
  s->thread_count = 0;
  gnio_cap_table_clear(&s->by_address);
  gnio_cap_table_clear(&s->by_proxy);
  if (gnio_budget_destroy(s->budget) != GNIO_OK) {
    // The server's own count said it held everything left, and freeing it
    // left something: a bug here, not the caller's. What was freed is no
    // longer reachable, so nothing is freed twice.
    return GNIO_ERR_INTERNAL;
  }
  GCU_MUTEX_DESTROY(s->lock);
  GCU_MUTEX_DESTROY(s->thread_lock);
  const GNIO_Allocator * base = s->base;
  base->free_fn(base->ctx, s);
  return GNIO_OK;
}

GNIO_Budget * gnio_server_budget(GNIO_Server * s) {
  return s ? s->budget : NULL;
}

void gnio_server_settings_unref(GNIO_Server * s, GNIO_Settings * settings) {
  if (!settings) {
    return;
  }
  lock(s);
  bool last = --settings->refs == 0;
  unlock(s);
  if (last) {
    if (settings->given.release) {
      settings->given.release(settings->given.data);
    }
    s_free(s, settings);
  }
}

GNIO_Result gnio_server_reconfigure(GNIO_Server * s,
    const GNIO_Limits * limits, const GNIO_Timeouts * timeouts,
    const GNIO_SettingsData * settings) {
  if (!s || (limits && !limits_valid(limits))
      || (timeouts && !timeouts_valid(timeouts))
      || (settings && !settings->data)) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Settings * held = NULL;
  if (settings) {
    held = s_alloc(s, sizeof *held);
    if (!held) {
      return GNIO_ERR_OOM;
    }
    held->given = *settings;
    held->refs = 1;
  }
  // The structs and the budget's two settings change under the one lock an
  // accept holds, so no accept sees part of a change, and two callers cannot
  // leave the budget with one's figures and the server with the other's.
  lock(s);
  if (limits) {
    s->limits = *limits;
    gnio_budget_set_limit(s->budget, limits->budget_bytes);
    (void)gnio_budget_set_pressure(s->budget,
        pressure_of(limits)); // validated above
  }
  if (timeouts) {
    s->timeouts = *timeouts;
  }
  GNIO_Settings * replaced = NULL;
  if (held) {
    replaced = s->settings;
    s->settings = held;
  }
  unlock(s);
  gnio_server_settings_unref(s, replaced);
  return GNIO_OK;
}

GNIO_Result gnio_server_set_limits(GNIO_Server * s, const GNIO_Limits * limits) {
  if (!limits) {
    return GNIO_ERR_INVALID;
  }
  return gnio_server_reconfigure(s, limits, NULL, NULL);
}

GNIO_Result gnio_server_limits(GNIO_Server * s, GNIO_Limits * out) {
  if (!s || !out) {
    return GNIO_ERR_INVALID;
  }
  lock(s);
  *out = s->limits;
  unlock(s);
  return GNIO_OK;
}

GNIO_Result gnio_server_timeouts(GNIO_Server * s, GNIO_Timeouts * out) {
  if (!s || !out) {
    return GNIO_ERR_INVALID;
  }
  lock(s);
  *out = s->timeouts;
  unlock(s);
  return GNIO_OK;
}

GNIO_Result gnio_server_stats(GNIO_Server * s, GNIO_ServerStats * out) {
  if (!s || !out) {
    return GNIO_ERR_INVALID;
  }
  // Under the lock the gauges change under, so that the connections and the
  // hand-offs among them agree.
  lock(s);
#define GNIO_SERVER_COUNT_COPY(name) out->name = READ_FIELD(s, name);
  GNIO_SERVER_COUNTS(GNIO_SERVER_COUNT_COPY)
#undef GNIO_SERVER_COUNT_COPY
  const GNIO_ConnCounters * conns = &s->counts.conns;
  out->handshakes_started = gnio_counter_read(&conns->handshakes_started);
  out->handshakes_completed = gnio_counter_read(&conns->handshakes_completed);
  out->handshakes_failed = gnio_counter_read(&conns->handshakes_failed);
  out->handshakes_timed_out = gnio_counter_read(&conns->handshakes_timed_out);
  for (size_t i = 0; i < GNIO_END_COUNT; i++) {
    out->ends[i] = gnio_counter_read(&conns->ends[i]);
  }
  out->bytes_in = gnio_counter_read(&conns->bytes_in);
  out->bytes_out = gnio_counter_read(&conns->bytes_out);
  unlock(s);
  return GNIO_OK;
}

const GNIO_ConnInfo * gnio_conn_info(const GNIO_Conn * conn) {
  const GNIO_ConnDriver * d = gnio_conn_driver(conn);
  return d && d->info ? (const GNIO_ConnInfo *)d->info
                      : gnio_conn_observed_info(conn);
}

/* ---- Loops ---------------------------------------------------------------- */

static void stop_done(GCU_Loop_Op * op, void * ud);
static void drain_done(GCU_Loop_Op * op, void * ud);
static void watch_done(GCU_Loop_Op * op, void * ud);

// The watch timer's delay: longer than cutil keeps (it shortens it to about
// 73 years), so that it never fires in practice and only its cancellation,
// by the loop's destroy or by a detach, completes it.
#define WATCH_MS UINT64_MAX

static GNIO_Result counter_begin(void * ctx) {
  return gnio_loop_handshake_begin(ctx);
}

static void counter_end(void * ctx) {
  gnio_loop_handshake_end(ctx);
}

GNIO_Result gnio_server_attach_loop(GNIO_Server * s, GCU_Loop * gcu,
    GNIO_Loop ** out_loop) {
  if (!s || !gcu || !out_loop) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Loop * loop = s_alloc(s, sizeof *loop);
  if (!loop) {
    return GNIO_ERR_OOM;
  }
  memset(loop, 0, sizeof *loop);
  loop->server = s;
  loop->gcu = gcu;
  loop->counter.begin = counter_begin;
  loop->counter.end = counter_end;
  loop->counter.ctx = loop;
  gcu_loop_op_init(&loop->stop_op, stop_done, loop);
  gcu_loop_op_init(&loop->drain_op, drain_done, loop);
  gcu_loop_op_init(&loop->watch_op, watch_done, loop);
  // Started here, on the loop's thread, so that a loop the server cannot
  // watch is never attached: refused from another thread, and for want of
  // memory.
  GCU_Loop_Result w = gcu_loop_timer_start(gcu, &loop->watch_op, WATCH_MS);
  if (w != GCU_LOOP_OK) {
    s_free(s, loop);
    return w == GCU_LOOP_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_INVALID;
  }
  lock(s);
  if (s->stopping) {
    // The watch is in flight: its completion frees the loop.
    loop->detached = true;
    s->loops_releasing++;
    unlock(s);
    (void)gcu_loop_timer_cancel(gcu, &loop->watch_op);
    return GNIO_ERR_INVALID;
  }
  loop->index = s->next_index++;
  GNIO_Loop ** tail = &s->loops;
  while (*tail) {
    tail = &(*tail)->next;
  }
  *tail = loop;
  s->loop_count++;
  s->loops_running++;
  unlock(s);
  *out_loop = loop;
  return GNIO_OK;
}

static bool loop_has_open_listener(const GNIO_Server * s, const GNIO_Loop * loop) {
  for (const GNIO_Listener * l = s->listeners; l; l = l->next) {
    if (l->loop == loop && listener_open(l)) {
      return true;
    }
  }
  return false;
}

/* Free a loop no longer in the server's list. The count is given back last:
 * from then on another thread may destroy the server. */
static void loop_release(GNIO_Loop * loop) {
  GNIO_Server * s = loop->server;
  s_free(s, loop);
  lock(s);
  s->loops_releasing--;
  unlock(s);
}

GNIO_Result gnio_server_detach_loop(GNIO_Loop * loop) {
  if (!loop) {
    return GNIO_OK;
  }
  if (in_on_closed > 0) {
    return GNIO_ERR_REFUSED;
  }
  GNIO_Server * s = loop->server;
  lock(s);
  if (loop->links > 0 || loop->incoming > 0 || loop->own_ops > 0
      || loop_has_open_listener(s, loop)) {
    unlock(s);
    return GNIO_ERR_REFUSED;
  }
  GNIO_Loop ** at = &s->loops;
  while (*at && *at != loop) {
    at = &(*at)->next;
  }
  if (*at) {
    *at = loop->next;
  }
  s->loop_count--;
  bool report = false;
  if (!loop->drained) {
    loop->drained = true;
    s->loops_running--;
    if (s->stopping && s->loops_running == 0 && !s->stopped_reported) {
      s->stopped_reported = true;
      report = true;
    }
  }
  // After the cutil loop's destroy the watch has completed and the loop can
  // go now. Before it the watch is the loop's still: cancel it (on the
  // loop's thread; from another, refused and harmless) and let its
  // completion free the loop.
  bool free_now = loop->gone;
  loop->detached = !free_now;
  // Counted until the loop is freed: a destroy on another thread waits for it.
  s->loops_releasing++;
  unlock(s);
  if (!free_now) {
    (void)gcu_loop_timer_cancel(loop->gcu, &loop->watch_op);
  }
  if (report && s->config.on_stopped) {
    s->config.on_stopped(s->config.ctx);
  }
  if (free_now) {
    loop_release(loop);
  }
  return GNIO_OK;
}

/*
 * The watch completed. Cancelled by the loop's destroy: the loop is gone,
 * nothing more is posted to it, and once what was on it is delivered (which
 * the destroy does before it returns) it is drained. Cancelled by a detach:
 * free the loop. Fired (after decades): start it again.
 */
static void watch_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Loop * loop = ud;
  GNIO_Server * s = loop->server;
  lock(s);
  if (loop->detached) {
    unlock(s);
    loop_release(loop);
    return;
  }
  unlock(s);
  if (op->result.status == GCU_LOOP_OK
      && gcu_loop_timer_start(loop->gcu, &loop->watch_op, WATCH_MS)
          == GCU_LOOP_OK) {
    return;
  }
  lock(s);
  loop->gone = true;
  unlock(s);
  loop->stopping = true; // drains as soon as nothing is left on it
  gnio_loop_check_drained(loop);
}

void gnio_server_link_taken(GNIO_Loop * loop) {
  GNIO_Server * s = loop->server;
  lock(s);
  loop->incoming--;
  loop->links++;
  UNCOUNT_FIELD(s, handoffs);
  unlock(s);
}

void gnio_server_link_gone(GNIO_Server * s, GNIO_Loop * loop,
    GNIO_CapTable * table, const GNIO_ClientKey * key, bool taken,
    bool counted) {
  lock(s);
  if (table) {
    gnio_cap_table_give(table, key);
  }
  if (counted) {
    UNCOUNT_FIELD(s, connections);
  }
  if (taken) {
    loop->links--;
  } else {
    loop->incoming--;
    UNCOUNT_FIELD(s, handoffs);
  }
  loop->load--;
  unlock(s);
}

/* ---- Sockets that linger --------------------------------------------------- */

/*
 * A socket that outlives its connection by a moment has its place in the
 * limits, so that sockets never number more than they allow. But it does
 * nobody any good who is still to be served, so it is never why a connection
 * is refused: one that would be past a cap takes the place of the oldest such
 * socket, here, under the lock and at once, and that socket's loop is told to
 * close it. For the few microseconds until it does there is one descriptor
 * more.
 *
 * All with the lock held.
 */

static void linger_unlist(GNIO_Server * s, GNIO_Lingering * p) {
  *(p->prev ? &p->prev->next : &s->linger_oldest) = p->next;
  *(p->next ? &p->next->prev : &s->linger_newest) = p->prev;
  p->listed = false;
  s->lingering--;
  if (p->table) {
    gnio_cap_table_give(p->table, &p->key);
  }
  UNCOUNT_FIELD(s, connections);
}

/* Take the place of @p p, and have its loop close it. A loop that takes no
 * more is being destroyed, and closes it by itself. */
static void linger_evict(GNIO_Server * s, GNIO_Lingering * p) {
  linger_unlist(s, p);
  p->told = !p->loop->gone
      && gcu_loop_post(p->loop->gcu, &p->op) == GCU_LOOP_OK;
}

static void linger_evict_all(GNIO_Server * s) {
  while (s->linger_oldest) {
    linger_evict(s, s->linger_oldest);
  }
}

/* Whether the server is full of connections that have not ended. */
static bool full(GNIO_Server * s) {
  uint64_t open = READ_FIELD(s, connections);
  return open - s->lingering >= s->limits.max_connections;
}

/* Count one more of @p key's, in the place of its oldest if need be. */
static GNIO_Result take_place(GNIO_Server * s, GNIO_CapTable * table,
    const GNIO_ClientKey * key, uint64_t limit) {
  uint64_t have = gnio_cap_table_count(table, key);
  if (have >= limit) {
    uint64_t lingering = 0;
    for (GNIO_Lingering * p = s->linger_oldest; p; p = p->next) {
      lingering += p->table == table && memcmp(&p->key, key, sizeof *key) == 0;
    }
    if (have - lingering >= limit) {
      return GNIO_ERR_LIMIT;
    }
    for (GNIO_Lingering *p = s->linger_oldest, *next; have >= limit; p = next) {
      next = p->next;
      if (p->table == table && memcmp(&p->key, key, sizeof *key) == 0) {
        linger_evict(s, p);
        have--;
      }
    }
  }
  return gnio_cap_table_take(table, key, limit);
}

/* Make the room that a connection about to be counted needs, which full() and
 * gnio_budget_pressed() have said there is. */
static void make_room(GNIO_Server * s) {
  while (s->linger_oldest
      && READ_FIELD(s, connections) >= s->limits.max_connections) {
    linger_evict(s, s->linger_oldest);
  }
  size_t excess = s->linger_oldest ? gnio_budget_excess(s->budget) : 0;
  while (excess > 0 && s->linger_oldest) {
    size_t bytes = s->linger_oldest->bytes;
    linger_evict(s, s->linger_oldest);
    excess = excess > bytes ? excess - bytes : 0;
  }
}

void gnio_server_linger_begin(GNIO_Server * s, GNIO_Lingering * p) {
  lock(s);
  if (s->lingering >= GNIO_LINGER_MOST) {
    linger_evict(s, s->linger_oldest);
  }
  p->prev = s->linger_newest;
  p->next = NULL;
  *(p->prev ? &p->prev->next : &s->linger_oldest) = p;
  s->linger_newest = p;
  p->listed = true;
  s->lingering++;
  unlock(s);
}

void gnio_server_linger_shed(GNIO_Server * s) {
  lock(s);
  if (s->linger_oldest) {
    linger_evict(s, s->linger_oldest);
  }
  unlock(s);
}

bool gnio_server_linger_end(GNIO_Server * s, GNIO_Lingering * p) {
  lock(s);
  if (p->listed) {
    linger_unlist(s, p);
  }
  bool done = !p->told;
  unlock(s);
  return done;
}

void gnio_server_linger_told(GNIO_Server * s, GNIO_Lingering * p) {
  lock(s);
  p->told = false;
  unlock(s);
}

GNIO_Result gnio_server_take_client(GNIO_Server * s, const GNIO_ClientKey * key,
    bool by_proxy) {
  lock(s);
  GNIO_Result r = by_proxy
      ? take_place(s, &s->by_proxy, key, s->limits.max_connections_per_proxy)
      : take_place(
            s, &s->by_address, key, s->limits.max_connections_per_address);
  if (r == GNIO_ERR_LIMIT) {
    if (by_proxy) {
      COUNT_FIELD(s, refused_proxy);
    } else {
      COUNT_FIELD(s, refused_address);
    }
  } else if (r != GNIO_OK) {
    COUNT_FIELD(s, refused_memory);
  }
  unlock(s);
  return r;
}

GNIO_Result gnio_loop_handshake_begin(GNIO_Loop * loop) {
  GNIO_Server * s = loop->server;
  lock(s);
  GNIO_Result r = GNIO_OK;
  if (loop->handshakes >= s->limits.max_handshakes_per_loop) {
    r = GNIO_ERR_LIMIT;
    COUNT_FIELD(s, refused_handshakes);
  } else {
    loop->handshakes++;
    COUNT_FIELD(s, handshakes);
  }
  unlock(s);
  return r;
}

void gnio_loop_handshake_end(GNIO_Loop * loop) {
  GNIO_Server * s = loop->server;
  lock(s);
  if (loop->handshakes > 0) {
    loop->handshakes--;
    UNCOUNT_FIELD(s, handshakes);
  }
  unlock(s);
}

/* ---- Listeners ------------------------------------------------------------ */

static void start_done(GCU_Loop_Op * op, void * ud);
static void accept_done(GCU_Loop_Op * op, void * ud);
static void backoff_done(GCU_Loop_Op * op, void * ud);
static void close_done(GCU_Loop_Op * op, void * ud);

static char * copy_name(GNIO_Server * s, const char * name) {
  if (!name) {
    name = "";
  }
  size_t n = strlen(name) + 1;
  char * c = s_alloc(s, n);
  if (c) {
    memcpy(c, name, n);
  }
  return c;
}

static GNIO_AddressPrefix * copy_prefixes(GNIO_Server * s,
    const GNIO_AddressPrefix * list, size_t count, bool * ok) {
  *ok = true;
  if (count == 0) {
    return NULL;
  }
  GNIO_AddressPrefix * c = s_alloc(s, count * sizeof *c);
  if (!c) {
    *ok = false;
    return NULL;
  }
  memcpy(c, list, count * sizeof *c);
  return c;
}

static bool listener_config_valid(const GNIO_ListenerConfig * c) {
  if (!c || !c->on_accept) {
    return false;
  }
  if (c->proxy_protocol && c->proxy_source_count == 0) {
    return false; // no proxy could ever be heard
  }
  return prefixes_valid(c->proxy_sources, c->proxy_source_count)
      && prefixes_valid(c->forwarding_proxies, c->forwarding_proxy_count)
      && c->proxy_source_count <= SIZE_MAX / sizeof(GNIO_AddressPrefix)
      && c->forwarding_proxy_count <= SIZE_MAX / sizeof(GNIO_AddressPrefix)
      // A listener serves; a client's endpoint is for dialing.
      && (!c->tls || gnio_tls_endpoint_role(c->tls) == GTLS_ROLE_SERVER);
}

static void free_listener(GNIO_Server * s, GNIO_Listener * l) {
  if (l->tls) {
    gnio_tls_endpoint_unhold(l->tls);
  }
  s_free(s, l->name);
  s_free(s, l->sources);
  s_free(s, l->forwarders);
  s_free(s, l);
}

/* A listener's memory and its copy of the configuration. */
static GNIO_Result listener_prepare(GNIO_Server * s,
    const GNIO_ListenerConfig * c, GNIO_Listener ** out) {
  GNIO_Listener * l = s_alloc(s, sizeof *l);
  if (!l) {
    return GNIO_ERR_OOM;
  }
  memset(l, 0, sizeof *l);
  bool ok_sources = true;
  bool ok_forwarders = true;
  l->server = s;
  l->name = copy_name(s, c->name);
  l->sources = copy_prefixes(s, c->proxy_sources, c->proxy_source_count,
      &ok_sources);
  l->forwarders = copy_prefixes(s, c->forwarding_proxies,
      c->forwarding_proxy_count, &ok_forwarders);
  if (!l->name || !ok_sources || !ok_forwarders) {
    free_listener(s, l);
    return GNIO_ERR_OOM;
  }
  l->source_count = c->proxy_source_count;
  l->forwarder_count = c->forwarding_proxy_count;
  l->on_accept = c->on_accept;
  l->ctx = c->ctx;
  l->on_closed = c->on_closed;
  l->refs = 1;
  l->proxy = c->proxy_protocol;
  // The endpoint cannot be destroyed while the listener can serve it.
  l->tls = c->tls;
  if (l->tls) {
    gnio_tls_endpoint_hold(l->tls);
  }
  gcu_loop_op_init(&l->start_op, start_done, l);
  gcu_loop_op_init(&l->accept_op, accept_done, l);
  gcu_loop_op_init(&l->backoff_op, backoff_done, l);
  gcu_loop_op_init(&l->close_op, close_done, l);
  *out = l;
  return GNIO_OK;
}

static void close_native(GCU_Socket_Native native) {
#ifdef _WIN32
  (void)closesocket(native);
#else
  (void)close(native);
#endif
}

/*
 * Give a prepared listener its socket, already listening, and start
 * accepting on the first loop that can. @p replaced, when not NULL, is the
 * caller's handle to the same socket, closed once nothing can fail. On
 * failure the listener is freed and the socket is the caller's still.
 */
static GNIO_Result listener_start(GNIO_Server * s, GNIO_Listener * l,
    GCU_Socket * sock, const GCU_Socket_Native * replaced,
    GNIO_Listener ** out) {
  l->sock = sock;
  (void)gcu_socket_local_address(sock, &l->address);
  lock(s);
  // The first loop attached that takes the start accepts. A loop being
  // destroyed refuses it before the server has learned that it is going, so
  // the next is tried. Posted under the lock, so that a stop, which also takes
  // it, either sees this listener in the list or finds the server already
  // stopping here.
  GNIO_Result r = GNIO_ERR_INVALID; // no loop to try
  for (GNIO_Loop * loop = s->stopping ? NULL : s->loops; loop;
      loop = loop->next) {
    if (loop->gone) {
      continue;
    }
    l->loop = loop;
    if (gcu_loop_post(loop->gcu, &l->start_op) == GCU_LOOP_OK) {
      r = GNIO_OK;
      break;
    }
    r = GNIO_ERR_IO;
  }
  if (r != GNIO_OK) {
    unlock(s);
    free_listener(s, l);
    return r;
  }
  GNIO_Listener ** tail = &s->listeners;
  while (*tail) {
    tail = &(*tail)->next;
  }
  *tail = l;
  s->listener_count++;
  // Both before the lock is let go, which closing the listener takes: its
  // on_closed finds them done, however soon it comes.
  if (out) {
    *out = l;
  }
  if (replaced) {
    close_native(*replaced);
  }
  unlock(s);
  if (s->listen_returning) {
    s->listen_returning(s);
  }
  return GNIO_OK;
}

static GNIO_Result socket_result(GCU_Socket_Result r) {
  switch (r) {
  case GCU_SOCKET_OK:
    return GNIO_OK;
  case GCU_SOCKET_ERR_INVALID:
  case GCU_SOCKET_ERR_STATE:
    return GNIO_ERR_INVALID;
  case GCU_SOCKET_ERR_OOM:
    return GNIO_ERR_OOM;
  case GCU_SOCKET_ERR_UNSUPPORTED:
    return GNIO_ERR_UNSUPPORTED;
  default:
    return GNIO_ERR_IO;
  }
}

GNIO_Result gnio_server_listen(GNIO_Server * s,
    const GCU_Socket_Address * address, const GNIO_ListenerConfig * c,
    GNIO_Listener ** out) {
  if (!s || !address || !listener_config_valid(c)) {
    return GNIO_ERR_INVALID;
  }
  GCU_Socket * sock = NULL;
  GNIO_Result r = socket_result(gcu_socket_create(&sock, address->family,
      GCU_SOCKET_STREAM, s->alloc));
  if (r != GNIO_OK) {
    return r;
  }
#ifndef _WIN32
  // TODO(windows): SO_REUSEADDR on Windows lets another socket take over a
  // bound port; there the matching guard is SO_EXCLUSIVEADDRUSE, which cutil
  // does not offer yet. Left unset on Windows.
  r = socket_result(gcu_socket_set_option(sock, GCU_SOCKET_OPT_REUSE_ADDRESS, 1));
#endif
  if (r == GNIO_OK && address->family == GCU_SOCKET_IPV6 && c->dual_stack) {
    r = socket_result(gcu_socket_set_option(sock, GCU_SOCKET_OPT_IPV6_ONLY, 0));
  }
  if (r == GNIO_OK) {
    r = socket_result(gcu_socket_bind(sock, address));
  }
  if (r == GNIO_OK) {
    r = socket_result(gcu_socket_listen(sock, c->backlog));
  }
  GNIO_Listener * l = NULL;
  if (r == GNIO_OK) {
    r = listener_prepare(s, c, &l);
  }
  if (r == GNIO_OK) {
    r = listener_start(s, l, sock, NULL, out);
  }
  if (r != GNIO_OK) {
    (void)gcu_socket_close(sock);
  }
  return r;
}

/* The family of a native socket, read before it is adopted, so that a
 * socket of the wrong family is refused while it is still the caller's. */
static int native_family(GCU_Socket_Native native) {
  // A union, not a cast, so that the storage is read as the sockaddr the
  // call wrote without breaking the aliasing rules.
  union {
    struct sockaddr sa;
    struct sockaddr_storage ss;
  } u;
  memset(&u, 0, sizeof u);
#ifdef _WIN32
  int len = (int)sizeof u;
#else
  socklen_t len = (socklen_t)sizeof u;
#endif
  if (getsockname(native, &u.sa, &len) != 0) {
    return -1;
  }
  if (u.ss.ss_family == AF_INET) {
    return GCU_SOCKET_IPV4;
  }
  if (u.ss.ss_family == AF_INET6) {
    return GCU_SOCKET_IPV6;
  }
  return 0;
}

/*
 * A second handle for the same socket, not inherited by children. The
 * server adopts this one, so that nothing done to it, closing included,
 * touches the caller's handle until everything has succeeded: cutil cannot
 * give an adopted socket back without closing it, and the post that starts
 * the listener can still fail after the adoption.
 */
static GNIO_Result duplicate_native(GCU_Socket_Native native,
    GCU_Socket_Native * out) {
#ifdef _WIN32
  // TODO(windows): run under wine only. The same process may be named as
  // the target of WSADuplicateSocketW; the copy is a socket in its own
  // right, overlapped, and closing either leaves the other open.
  WSAPROTOCOL_INFOW info;
  if (WSADuplicateSocketW(native, GetCurrentProcessId(), &info) != 0) {
    return WSAGetLastError() == WSAENOTSOCK ? GNIO_ERR_INVALID : GNIO_ERR_IO;
  }
  SOCKET d = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
      FROM_PROTOCOL_INFO, &info, 0,
      WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
  if (d == INVALID_SOCKET) {
    return GNIO_ERR_IO;
  }
  *out = d;
#else
  int d = fcntl(native, F_DUPFD_CLOEXEC, 0);
  if (d < 0) {
    return errno == EBADF ? GNIO_ERR_INVALID : GNIO_ERR_IO;
  }
  *out = d;
#endif
  return GNIO_OK;
}

GNIO_Result gnio_server_adopt_listener(GNIO_Server * s,
    GCU_Socket_Native native, GCU_Socket_Family family,
    const GNIO_ListenerConfig * c, GNIO_Listener ** out) {
  if (!s || !listener_config_valid(c)
      || (family != 0 && family != GCU_SOCKET_IPV4
          && family != GCU_SOCKET_IPV6)) {
    return GNIO_ERR_INVALID;
  }
  if (family != 0) {
    int have = native_family(native);
    if (have < 0) {
      return GNIO_ERR_INVALID; // not an open socket
    }
    if (have != (int)family) {
      return have == 0 ? GNIO_ERR_UNSUPPORTED : GNIO_ERR_INVALID;
    }
  }
  // The caller's handle is not touched until everything has succeeded: a
  // copy of it is adopted, and closed on any failure.
  GNIO_Listener * l = NULL;
  GNIO_Result r = listener_prepare(s, c, &l);
  if (r != GNIO_OK) {
    return r;
  }
  GCU_Socket_Native copy;
  r = duplicate_native(native, &copy);
  if (r != GNIO_OK) {
    free_listener(s, l);
    return r;
  }
  GCU_Socket * sock = NULL;
  r = socket_result(
      gcu_socket_adopt(&sock, copy, GCU_SOCKET_ADOPT_LISTENER, s->alloc));
  if (r != GNIO_OK) {
    close_native(copy);
    free_listener(s, l);
    return r;
  }
  // The caller's handle goes with the start: the socket is the server's then,
  // through its copy.
  r = listener_start(s, l, sock, &native, out);
  if (r != GNIO_OK) {
    (void)gcu_socket_close(sock); // the copy
  }
  return r;
}

GNIO_Result gnio_server_adopt_shared_listener(GNIO_Server * s,
    const GCU_Socket_Shared * shared, GCU_Socket_Family family,
    const GNIO_ListenerConfig * c, GNIO_Listener ** out) {
  if (!s || !shared || !listener_config_valid(c)
      || (family != 0 && family != GCU_SOCKET_IPV4
          && family != GCU_SOCKET_IPV6)) {
    return GNIO_ERR_INVALID;
  }
  // Nobody else has this handle, so there is none to leave alone.
  GCU_Socket * sock = NULL;
  GNIO_Result r = socket_result(gcu_socket_adopt_shared(
      &sock, shared, GCU_SOCKET_ADOPT_LISTENER, s->alloc));
  if (r != GNIO_OK) {
    return r;
  }
  if (family != 0 && gcu_socket_family(sock) != family) {
    r = GNIO_ERR_INVALID;
  }
  GNIO_Listener * l = NULL;
  if (r == GNIO_OK) {
    r = listener_prepare(s, c, &l);
  }
  if (r == GNIO_OK) {
    r = listener_start(s, l, sock, NULL, out);
  }
  if (r != GNIO_OK) {
    (void)gcu_socket_close(sock);
  }
  return r;
}

GNIO_Result gnio_listener_address(const GNIO_Listener * l,
    GCU_Socket_Address * out) {
  if (!l || !out) {
    return GNIO_ERR_INVALID;
  }
  *out = l->address;
  return GNIO_OK;
}

/* Close a listener once nothing of it is in flight: its socket is closed, and
 * it stays in the server's list (its name is still read by connections) until
 * it has been given back and is finished with, or the server is destroyed. Its
 * hold on the endpoint ends here, since each
 * connection it accepted holds the endpoint itself: a stopped server's
 * endpoint can then be destroyed before the server, as one allocated from the
 * server's budget must be. On the accepting loop's thread. */
static void listener_maybe_close(GNIO_Listener * l) {
  if (!l->closing || gcu_loop_op_is_pending(&l->accept_op)
      || gcu_loop_op_is_pending(&l->backoff_op)
      || gcu_loop_op_is_pending(&l->start_op) || l->ended) {
    return;
  }
  GNIO_Server * s = l->server;
  lock(s);
  // Closed and known to be closed as one step, for a gnio_listener_close() on
  // another thread. Now, whatever is still to come: a caller of
  // listener_close() may be about to say that nothing listens here.
  if (l->sock) {
    (void)gcu_socket_close(l->sock);
    l->sock = NULL;
    l->closed = true;
  }
  if (l->close_posted) {
    unlock(s); // close_done() is on its way, and comes here
    return;
  }
  l->ended = true;
  bool told = l->given_back;
  unlock(s);
  if (l->tls) {
    gnio_tls_endpoint_unhold(l->tls);
    l->tls = NULL;
  }
  if (told) {
    event(s, GNIO_SERVER_EVENT_LISTENER_CLOSED, l, 0, 0);
  }
  GNIO_Loop * loop = l->loop;
  gnio_server_listener_unref(l, false); // the open listener's
  gnio_loop_check_drained(loop);
}

static void listener_close(GNIO_Listener * l) {
  if (l->closing) {
    listener_maybe_close(l); // one of its operations has completed
    return;
  }
  l->closing = true;
  if (gcu_loop_op_is_pending(&l->accept_op)) {
    (void)gcu_loop_cancel(l->loop->gcu, &l->accept_op);
  }
  if (gcu_loop_op_is_pending(&l->backoff_op)) {
    (void)gcu_loop_timer_cancel(l->loop->gcu, &l->backoff_op);
  }
  listener_maybe_close(l);
}

static void close_done(GCU_Loop_Op * op, void * ud) {
  (void)op; // cancelled by the loop's destroy, it closes the listener too
  GNIO_Listener * l = ud;
  lock(l->server);
  l->close_posted = false;
  unlock(l->server);
  listener_close(l);
}

GNIO_Result gnio_listener_close(GNIO_Listener * l) {
  if (!l) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Server * s = l->server;
  lock(s);
  if (l->given_back) {
    unlock(s); // a second call, which would post the record again
    return GNIO_ERR_REFUSED;
  }
  if (!l->closed) {
    // The accepting loop is still attached: it cannot be detached while it has
    // an open listener. One being destroyed refuses the post, and closes the
    // listener as it cancels what the listener has in flight.
    const GCU_Loop_Result r = l->loop->gone
        ? GCU_LOOP_ERR_STATE
        : s->close_post(l->loop->gcu, &l->close_op);
    if (r == GCU_LOOP_ERR_OS) {
      unlock(s); // not posted, and nothing else would close it
      return GNIO_ERR_IO;
    }
    l->given_back = true;
    l->close_posted = r == GCU_LOOP_OK;
    unlock(s);
    return GNIO_OK;
  }
  unlock(s);
  // Closed by a stop, a failure or its loop's destroy. It is given back after
  // the event, which names it.
  event(s, GNIO_SERVER_EVENT_LISTENER_CLOSED, l, 0, 0);
  lock(s);
  l->given_back = true;
  if (l->finished) {
    listener_forget(l);
  }
  unlock(s);
  return GNIO_OK;
}

static void arm_accept(GNIO_Listener * l);

/* Close @p l, and when @p report, report it failed with @p os_error. The
 * event comes after the close: nothing of the listener's is pending here, so
 * its socket is closed by then, and a client that connects after the event
 * is refused by the system. */
static void listener_fail(GNIO_Listener * l, bool report, int os_error) {
  // Held, so that on_closed comes after the event.
  gnio_server_listener_hold(l);
  listener_close(l);
  if (report) {
    event(l->server, GNIO_SERVER_EVENT_LISTENER_FAILED, l, os_error, 0);
  }
  gnio_server_listener_unref(l, false);
}

/* Pause the listener after a failed accept. @p shed says the accept failed
 * for its socket's memory and the backlog was shed: an accept started again
 * at once then waits for a new connection rather than failing again at once.
 * It is false when the accept could not even start, and for every other
 * failure (descriptors short, say), which leaves the backlog as it was. */
static void backoff(GNIO_Listener * l, int os_error, bool shed) {
  GNIO_Server * s = l->server;
  l->backoff_ms = l->backoff_ms == 0 ? BACKOFF_FIRST_MS
      : l->backoff_ms >= BACKOFF_MAX_MS / 2 ? BACKOFF_MAX_MS
                                            : l->backoff_ms * 2;
  lock(s);
  COUNT_FIELD(s, backoffs);
  // Descriptors or memory are short: these have some of each.
  linger_evict_all(s);
  unlock(s);
  event(s, GNIO_SERVER_EVENT_ACCEPT_BACKOFF, l, os_error, l->backoff_ms);
  GCU_Loop_Result r =
      s->timer_start(l->loop->gcu, &l->backoff_op, l->backoff_ms);
  if (r == GCU_LOOP_OK) {
    return;
  }
  if (r == GCU_LOOP_ERR_OOM && shed) {
    // No memory for the pause's timer (the loop's timer queue could not
    // grow). The loop is not going away, so the listener stays: it accepts
    // again at once instead of pausing. The backlog was just shed, so that
    // accept waits for the next connection (and sheds it in turn) rather
    // than failing again at once: no spin.
    arm_accept(l);
    return;
  }
  // No pause can be timed (or the loop is going away), and an accept again
  // at once would fail the same way (it could not start, or the backlog
  // that failed it is still there): it would spin, or nothing would wake
  // the listener again. So it fails, and says so; the caller may listen
  // again.
  listener_fail(l, r == GCU_LOOP_ERR_OOM, os_error);
}

static GNIO_AcceptError classify(GCU_Loop_Result status, int e);

/* One waiting connection is about to be reset for want of memory. */
static void shed_one(GNIO_Server * s) {
  // Counted before the reset, so an operator sees it no later than the
  // client does.
  lock(s);
  COUNT_FIELD(s, refused_memory);
  unlock(s);
}

void gnio_server_shed_close(GNIO_Server * s, intptr_t handle) {
  (void)s;
  // A reset rather than a FIN, as for any refused connection.
  struct linger lg = {1, 0};
#ifdef _WIN32
  SOCKET c = (SOCKET)handle;
  (void)setsockopt(c, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
  (void)closesocket(c);
#else
  int c = (int)handle;
  (void)setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
  (void)close(c);
#endif
}

/* The accept op takes the memory for the new socket before it takes a
 * connection, so when memory is short the connection stays in the backlog:
 * its client has completed its handshake and would wait, unanswered, for as
 * long as memory stays short. Take each waiting connection here instead, by
 * the listening socket's own handle and with no allocation, and reset it at
 * once, as any refused connection is (up to SHED_MAX attempts). The listening
 * socket is non-blocking, so an empty backlog ends this. On the listener's
 * loop thread, which is the only one accepting on it. */
static void shed_backlog(GNIO_Listener * l) {
  GNIO_Server * s = l->server;
#ifdef _WIN32
  // TODO(windows): written from Winsock's documented accept and SO_LINGER;
  // no test here makes the loop's AcceptEx allocation fail under wine.
  // (Winsock sockets are not inherited by a child unless asked to be.)
  SOCKET ls = (SOCKET)gcu_socket_native(l->sock);
  for (size_t i = 0; i < SHED_MAX; i++) {
    SOCKET c = accept(ls, NULL, NULL);
    if (c == INVALID_SOCKET) {
      break;
    }
    shed_one(s);
    s->shed_close(s, (intptr_t)c);
  }
#else
  int ls = (int)gcu_socket_native(l->sock);
  for (size_t i = 0; i < SHED_MAX; i++) {
    int saved = errno;
#ifdef __linux__
    int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
#else
    int c = accept(ls, NULL, NULL);
#endif
    if (c < 0) {
      int e = errno;
      errno = saved;
      if (e == EINTR || e == ECONNABORTED) {
        continue; // that one is gone; the next may be there (still bounded)
      }
      break; // the backlog is empty, or descriptors are short as well
    }
#ifndef __linux__
    // Without accept4 the descriptor is open to a fork and exec in another
    // thread until this; held for a moment only, but set as at once as can
    // be. TODO(portability): runs on no platform tested here.
    (void)fcntl(c, F_SETFD, FD_CLOEXEC);
#endif
    shed_one(s);
    s->shed_close(s, (intptr_t)c);
    errno = saved;
  }
#endif
}

static void arm_accept(GNIO_Listener * l) {
  if (l->closing) {
    listener_maybe_close(l);
    return;
  }
  GNIO_Server * s = l->server;
  GCU_Loop_Result r = s->accept_start(l->loop->gcu, &l->accept_op, l->sock);
  if (r == GCU_LOOP_OK) {
    return;
  }
  if (r != GCU_LOOP_ERR_OS && r != GCU_LOOP_ERR_OOM) {
    listener_close(l); // the loop is going away, or the socket is unusable
    return;
  }
  // The accept could not start: cutil delivers every accept's own result,
  // even one decided at once, through its completion, so this is the
  // system refusing to watch the socket (or memory for it). Counted and
  // classified as a failed accept is; a new connection's own error means
  // nothing here, so that class pauses rather than retrying at once.
  int e = r == GCU_LOOP_ERR_OS ? gcu_error_last() : 0;
  lock(s);
  COUNT_FIELD(s, accept_errors);
  unlock(s);
  if (r == GCU_LOOP_ERR_OOM) {
    shed_backlog(l);
  }
  if (classify(r, e) == GNIO_ACCEPT_FATAL) {
    listener_fail(l, true, e);
  } else {
    backoff(l, e, false);
  }
}

static void start_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Listener * l = ud;
  bool stopping;
  lock(l->server);
  stopping = l->server->stopping;
  unlock(l->server);
  if (op->result.status != GCU_LOOP_OK || stopping) {
    listener_close(l);
    return;
  }
  arm_accept(l);
}

static void backoff_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Listener * l = ud;
  if (op->result.status != GCU_LOOP_OK || l->closing) {
    listener_close(l);
    return;
  }
  arm_accept(l);
}

/*
 * What a failed accept means. A resource ran out (descriptors, buffers,
 * memory): pause and try again, since accepting at once would fail the
 * same way and spin. The new connection's own error (it was aborted, or a
 * network error pending on it, which Linux reports from accept): it is
 * gone, take the next at once. The listening socket is unusable: close the
 * listener. Anything else: pause, which is never a spin and never gives a
 * listener up.
 */
GNIO_AcceptError gnio_accept_classify_winsock(int e) {
  // TODO(windows): classified from Winsock's documented codes, and from what
  // wine's AcceptEx reports; the table is tested on every platform.
  switch (e) {
  case 10024: // WSAEMFILE
  case 10055: // WSAENOBUFS
  case 8:     // ERROR_NOT_ENOUGH_MEMORY
  case 14:    // ERROR_OUTOFMEMORY
    return GNIO_ACCEPT_BACKOFF;
  case 10054: // WSAECONNRESET: the peer left before it was accepted
  case 10053: // WSAECONNABORTED
  case 64:    // ERROR_NETNAME_DELETED: the same, as AcceptEx reports it
  case 1236:  // ERROR_CONNECTION_ABORTED
  case 10057: // WSAENOTCONN: the same, as wine's AcceptEx reports it
    return GNIO_ACCEPT_RETRY;
  case 10038: // WSAENOTSOCK
  case 10022: // WSAEINVAL: not listening
  case 10009: // WSAEBADF
  case 6:     // ERROR_INVALID_HANDLE
  case 87:    // ERROR_INVALID_PARAMETER: it is another completion port's
    return GNIO_ACCEPT_FATAL;
  default:
    return GNIO_ACCEPT_BACKOFF;
  }
}

GNIO_AcceptError gnio_accept_classify_posix(int e) {
#ifdef _WIN32
  (void)e;
  return GNIO_ACCEPT_BACKOFF; // no POSIX accept here
#else
  switch (e) {
  case EMFILE:
  case ENFILE:
  case ENOBUFS:
  case ENOMEM:
    return GNIO_ACCEPT_BACKOFF;
  case ECONNABORTED:
  case EINTR:
  case EPROTO:
  case EPERM: // a firewall rule refused this connection
#ifdef ENETDOWN
  case ENETDOWN:
#endif
#ifdef ENOPROTOOPT
  case ENOPROTOOPT:
#endif
#ifdef EHOSTDOWN
  case EHOSTDOWN:
#endif
#ifdef ENONET
  case ENONET:
#endif
#ifdef EHOSTUNREACH
  case EHOSTUNREACH:
#endif
#ifdef EOPNOTSUPP
  case EOPNOTSUPP:
#endif
#ifdef ENETUNREACH
  case ENETUNREACH:
#endif
#ifdef ETIMEDOUT
  case ETIMEDOUT:
#endif
    return GNIO_ACCEPT_RETRY;
  case EBADF:
  case ENOTSOCK:
  case EINVAL:
  case EFAULT:
    return GNIO_ACCEPT_FATAL;
  default:
    return GNIO_ACCEPT_BACKOFF;
  }
#endif
}

static GNIO_AcceptError classify(GCU_Loop_Result status, int e) {
  if (status == GCU_LOOP_ERR_OOM) {
    return GNIO_ACCEPT_BACKOFF; // cutil could not allocate the socket
  }
#ifdef _WIN32
  return gnio_accept_classify_winsock(e);
#else
  return gnio_accept_classify_posix(e);
#endif
}

/* The least-loaded loop not gone, the lowest index on a tie; NULL when
 * every loop is gone. (lock) */
static GNIO_Loop * pick_loop(GNIO_Server * s) {
  GNIO_Loop * best = NULL;
  for (GNIO_Loop * loop = s->loops; loop; loop = loop->next) {
    if (loop->gone) {
      continue;
    }
    if (!best || loop->load < best->load) {
      best = loop;
    }
  }
  return best;
}

/*
 * One accepted socket: check its source and the caps, and hand it to a
 * loop, or close it at once. Returns whether it was handed off. On the
 * accepting loop's thread; the socket is not used here, so that the loop it
 * is handed to is the first to use it.
 */
static bool accept_one(GNIO_Listener * l, GCU_Socket * sock,
    const GCU_Socket_Address * peer) {
  GNIO_Server * s = l->server;
  GNIO_LinkStart st;
  memset(&st, 0, sizeof st);
  st.listener = l;
  st.sock = sock;
  st.peer = *peer;

  lock(s);
  bool refused = true;
  st.loop = pick_loop(s);
  if (s->stopping || !st.loop) {
    // No loop left to take it (every one is being destroyed) is a server
    // that is going away, as far as this connection is concerned.
    COUNT_FIELD(s, refused_stopping);
  } else if (l->proxy && !gnio_prefix_match(l->sources, l->source_count, peer)) {
    COUNT_FIELD(s, refused_source);
  } else if (gnio_budget_pressed(s->budget)) {
    // What memory is left goes to the connections already admitted:
    // finishing them is what frees it.
    COUNT_FIELD(s, refused_pressure);
  } else if (full(s)) {
    COUNT_FIELD(s, refused_total);
  } else {
    refused = false;
    if (!l->proxy) {
      // A PROXY listener counts the client once the header names it.
      bool forwarder =
          gnio_prefix_match(l->forwarders, l->forwarder_count, peer);
      st.table = forwarder ? &s->by_proxy : &s->by_address;
      uint64_t limit = forwarder ? s->limits.max_connections_per_proxy
                                 : s->limits.max_connections_per_address;
      gnio_client_key(peer, &st.key);
      GNIO_Result r = take_place(s, st.table, &st.key, limit);
      if (r == GNIO_ERR_LIMIT) {
        refused = true;
        if (forwarder) {
          COUNT_FIELD(s, refused_proxy);
        } else {
          COUNT_FIELD(s, refused_address);
        }
      } else if (r != GNIO_OK) {
        refused = true;
        COUNT_FIELD(s, refused_memory);
      }
    }
  }
  if (refused) {
    unlock(s);
    gnio_server_reset_socket(sock);
    return false;
  }
  make_room(s);
  st.hold_bytes = (size_t)s->limits.hold_bytes;
  st.max_output_bytes = (size_t)s->limits.max_output_bytes;
  st.max_unsent_bytes = s->limits.max_unsent_bytes;
  st.max_unread_bytes = s->limits.max_unread_bytes;
  st.proxy_header_ms = s->timeouts.proxy_header_ms;
  st.handshake_ms = s->timeouts.handshake_ms;
  // Made and posted under the lock: a loop's destroy marks it gone under the
  // same lock before the loop is freed, so the loop chosen here is still
  // there to post to.
  GNIO_Link * link = gnio_link_create(s, &st);
  if (link && gnio_link_post(link) == GCU_LOOP_OK) {
    COUNT_FIELD(s, connections);
    COUNT_FIELD(s, handoffs);
    st.loop->incoming++;
    st.loop->load++;
    COUNT_FIELD(s, accepted);
    unlock(s);
    return true;
  }
  // Not handed off: give back the cap, and close the socket.
  if (st.table) {
    gnio_cap_table_give(st.table, &st.key);
  }
  if (link) {
    COUNT_FIELD(s, refused_stopping); // the loop is being destroyed
  } else {
    COUNT_FIELD(s, refused_memory);
  }
  unlock(s);
  gnio_link_discard(link);
  gnio_server_reset_socket(sock);
  return false;
}

static void accept_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Listener * l = ud;
  GNIO_Server * s = l->server;
  GCU_Loop_Completion * r = &op->result;
  if (r->status == GCU_LOOP_OK) {
    // Taken before a close reached the accept: a connection like any other,
    // which accept_one() refuses when it is the server that is stopping.
    l->backoff_ms = 0;
    accept_one(l, r->accepted, &r->peer);
    arm_accept(l);
    return;
  }
  if (r->status == GCU_LOOP_CANCELLED || l->closing) {
    listener_close(l);
    return;
  }
  int e = r->status == GCU_LOOP_ERR_OS ? r->os_error : 0;
  lock(s);
  COUNT_FIELD(s, accept_errors);
  unlock(s);
  if (r->status == GCU_LOOP_ERR_OOM) {
    shed_backlog(l);
  }
  switch (classify(r->status, e)) {
  case GNIO_ACCEPT_RETRY:
    arm_accept(l);
    break;
  case GNIO_ACCEPT_BACKOFF:
    backoff(l, e, r->status == GCU_LOOP_ERR_OOM);
    break;
  case GNIO_ACCEPT_FATAL:
    listener_fail(l, true, e);
    break;
  }
}

/* ---- Stop ------------------------------------------------------------------ */

GNIO_Result gnio_server_stop(GNIO_Server * s, uint64_t drain_ms) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  lock(s);
  if (s->stopping) {
    unlock(s);
    return GNIO_OK;
  }
  s->stopping = true;
  s->drain_until = sat_add(now_ms(), drain_ms);
  for (GNIO_Loop * loop = s->loops; loop; loop = loop->next) {
    if (loop->gone) {
      continue; // its destroy drains it
    }
    loop->own_ops++;
    if (gcu_loop_post(loop->gcu, &loop->stop_op) != GCU_LOOP_OK) {
      // The loop is being destroyed, which cancels everything on it.
      loop->own_ops--;
      if (!loop->drained) {
        loop->drained = true;
        s->loops_running--;
      }
    }
  }
  bool report = s->loops_running == 0 && !s->stopped_reported;
  if (report) {
    s->stopped_reported = true;
  }
  // The server is not touched once the lock is let go: with its loops
  // draining, or with none, another thread may destroy it from then on.
  void (*on_stopped)(void * ctx) = report ? s->config.on_stopped : NULL;
  void * ctx = s->config.ctx;
  unlock(s);
  if (on_stopped) {
    on_stopped(ctx);
  }
  return GNIO_OK;
}

GNIO_Result gnio_server_post(GNIO_Server * s, GCU_Loop_Op * op) {
  if (!s || !op) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Result r = GNIO_ERR_REFUSED; // no loop to take it
  lock(s);
  // Under the lock, as every post to a loop is: a loop that is not gone stays
  // in being for as long as it is held. One being destroyed may refuse before
  // the server has learned that it is going, so the next is tried.
  for (GNIO_Loop * loop = s->loops; loop; loop = loop->next) {
    if (loop->gone) {
      continue;
    }
    if (gcu_loop_post(loop->gcu, op) == GCU_LOOP_OK) {
      r = GNIO_OK;
      break;
    }
  }
  unlock(s);
  return r;
}

static void loop_drained(GNIO_Loop * loop) {
  GNIO_Server * s = loop->server;
  lock(s);
  bool report = false;
  if (!loop->drained) {
    loop->drained = true;
    s->loops_running--;
    if (s->stopping && s->loops_running == 0 && !s->stopped_reported) {
      s->stopped_reported = true;
      report = true;
    }
  }
  unlock(s);
  if (loop->drain_armed && gcu_loop_op_is_pending(&loop->drain_op)) {
    (void)gcu_loop_timer_cancel(loop->gcu, &loop->drain_op);
  }
  if (loop->helper) {
    (void)gcu_loop_stop(loop->gcu); // it returns after this iteration
  }
  // Last: on_stopped may detach the loop, and so free it.
  if (report && s->config.on_stopped) {
    s->config.on_stopped(s->config.ctx);
  }
}

void gnio_loop_check_drained(GNIO_Loop * loop) {
  if (!loop->stopping) {
    return;
  }
  GNIO_Server * s = loop->server;
  lock(s);
  bool busy = loop->drained || loop->links > 0 || loop->incoming > 0
      || loop_has_open_listener(s, loop);
  unlock(s);
  if (!busy) {
    loop_drained(loop);
  }
}

/* End every connection on the loop now, as the drain time's end does. */
static void end_links(GNIO_Loop * loop) {
  GNIO_Link * link = loop->link_list;
  while (link) {
    GNIO_Link * next = gnio_link_next(link);
    gnio_link_end(link);
    link = next;
  }
}

static void stop_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Loop * loop = ud;
  GNIO_Server * s = loop->server;
  lock(s);
  loop->own_ops--;
  uint64_t until = s->drain_until;
  unlock(s);
  loop->stopping = true;
  if (op->result.status != GCU_LOOP_OK) {
    // The loop is being destroyed: everything on it is cancelled with it.
    loop_drained(loop);
    return;
  }
  // One at a time, since another thread may take a finished listener out of
  // the list. One of this loop's that is not closing is open, so it stays.
  for (;;) {
    GNIO_Listener * l;
    lock(s);
    for (l = s->listeners; l && (l->loop != loop || l->closing); l = l->next) {
    }
    unlock(s);
    if (!l) {
      break;
    }
    listener_close(l);
  }
  GNIO_Link * link = loop->link_list;
  while (link) {
    GNIO_Link * next = gnio_link_next(link);
    gnio_link_stop(link);
    link = next;
  }
  lock(s);
  bool drained = loop->drained;
  if (!drained) {
    loop->own_ops++;
  }
  unlock(s);
  if (!drained) {
    if (s->timer_start(loop->gcu, &loop->drain_op,
            gcu_clock_ms_until((int64_t)(until > INT64_MAX ? INT64_MAX : until)))
        == GCU_LOOP_OK) {
      loop->drain_armed = true;
    } else {
      lock(s);
      loop->own_ops--;
      unlock(s);
      // Without the timer nothing would end what is still open, and a stop
      // must finish: end it now, as the drain time's end would.
      end_links(loop);
    }
  }
  gnio_loop_check_drained(loop);
}

static void drain_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Loop * loop = ud;
  GNIO_Server * s = loop->server;
  lock(s);
  loop->own_ops--;
  unlock(s);
  loop->drain_armed = false;
  if (op->result.status == GCU_LOOP_OK) {
    end_links(loop);
  }
  gnio_loop_check_drained(loop);
}

/* ---- Threads ----------------------------------------------------------------- */

typedef struct {
  GNIO_Server * server;
  GCU_Semaphore ready;
  GNIO_Result result;
} ThreadStart;

static GCU_THREAD_FUNC_RETURN_T GCU_THREAD_FUNC_CALLING_CONVENTION
thread_main(GCU_THREAD_FUNC_ARG_T arg) {
  ThreadStart * ts = arg;
  GNIO_Server * s = ts->server;
  GCU_Loop * gcu = NULL;
  if (gcu_loop_create(&gcu, s->alloc) != GCU_LOOP_OK) {
    ts->result = GNIO_ERR_IO;
    gcu_semaphore_signal(&ts->ready);
    return 0;
  }
  GNIO_Loop * loop = NULL;
  GNIO_Result r = gnio_server_attach_loop(s, gcu, &loop);
  if (r != GNIO_OK) {
    (void)gcu_loop_destroy(gcu);
    ts->result = r;
    gcu_semaphore_signal(&ts->ready);
    return 0;
  }
  loop->helper = true;
  ts->result = GNIO_OK;
  gcu_semaphore_signal(&ts->ready); // ts is the caller's again from here
  (void)gcu_loop_run(gcu);
  (void)gcu_loop_destroy(gcu);
  (void)gnio_server_detach_loop(loop);
  return 0;
}

static GNIO_Result run_threads_locked(GNIO_Server * s, size_t count);

GNIO_Result gnio_server_run_threads(GNIO_Server * s, size_t count) {
  if (!s || count == 0) {
    return GNIO_ERR_INVALID;
  }
  GCU_MUTEX_LOCK(s->thread_lock);
  GNIO_Result r = run_threads_locked(s, count);
  GCU_MUTEX_UNLOCK(s->thread_lock);
  return r;
}

/* gnio_server_run_threads(), one call at a time. */
static GNIO_Result run_threads_locked(GNIO_Server * s, size_t count) {
  lock(s);
  size_t have = s->thread_count;
  unlock(s);
  if (count > SIZE_MAX / sizeof(GCU_Thread) - have) {
    return GNIO_ERR_INVALID;
  }
  GCU_Thread * grown = s_alloc(s, (have + count) * sizeof *grown);
  if (!grown) {
    return GNIO_ERR_OOM;
  }
  lock(s);
  if (have) {
    memcpy(grown, s->threads, have * sizeof *grown);
  }
  GCU_Thread * old = s->threads;
  s->threads = grown;
  unlock(s);
  s_free(s, old);

  for (size_t i = 0; i < count; i++) {
    ThreadStart ts;
    ts.server = s;
    ts.result = GNIO_ERR_IO;
    if (gcu_semaphore_create(&ts.ready, 0) != 0) {
      return GNIO_ERR_IO;
    }
    GCU_Thread t;
    if (gcu_thread_create(&t, thread_main, &ts) != 0) {
      gcu_semaphore_destroy(&ts.ready);
      return GNIO_ERR_IO;
    }
    gcu_semaphore_wait(&ts.ready);
    gcu_semaphore_destroy(&ts.ready);
    lock(s);
    s->threads[s->thread_count++] = t;
    s->threads_unjoined++;
    unlock(s);
    if (ts.result != GNIO_OK) {
      return ts.result; // its thread has finished; join collects it
    }
  }
  return GNIO_OK;
}

GNIO_Result gnio_server_join(GNIO_Server * s) {
  if (!s) {
    return GNIO_ERR_INVALID;
  }
  for (;;) {
    lock(s);
    if (s->threads_unjoined == 0) {
      unlock(s);
      return GNIO_OK;
    }
    GCU_Thread t = s->threads[s->thread_count - s->threads_unjoined];
    unlock(s);
    gcu_thread_join(t);
    lock(s);
    s->threads_unjoined--;
    unlock(s);
  }
}
