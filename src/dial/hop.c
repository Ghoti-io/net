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
 * A hop: the connection to a proxy (`in`), and what is over it.
 *
 * First the proxy is asked for the next place. Once it says that what follows is that
 * place's, the hop is a transport: the connection over it (`out`) reads what `in`
 * delivers and writes into `in`, and the hop drives it as a socket's link does
 * (../server/link.c), its timer included. `in` is driven by whatever is under it: a
 * socket's link, or the hop before.
 *
 * What is held is bounded: `in` takes one write at a time, of at most `hold_bytes`, and is
 * paused as soon as `out` does not take all of what it delivered.
 *
 * Everything runs on the dial's loop. A hop is freed when the outermost of its own
 * callbacks returns, once `in` has told its end and its timer is not in flight.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/security/secret.h>

#include "../conn/conn_internal.h"
#include "../memory/budget_internal.h"
#include "../server/dialed.h"
#include "hop_internal.h"

#include <string.h>

// How long `in` goes on once `out` has let go of it, to have its last octets arrive, and
// how often it is looked whether the budget has run short meanwhile: as long as a socket
// goes on after a TLS failure, for the same reason (documentation/design.md, "Failure").
#define CLOSE_MS 2000
#define LOOK_MS 100

typedef enum {
  ASKING = 0, // the proxy is asked, its TLS handshake first
  OPEN,       // what follows is the next place's; nothing is over it yet
  FAILED,     // the proxy said no, or nothing that can be used
  CARRYING,   // `out` is over it
  CLOSING,    // `out` is gone; `in` is closing
  DONE        // `in` is gone too
} Phase;

struct GNIO_HopLink {
  const GNIO_Allocator * alloc;
  GNIO_Clock clock;
  GNIO_Budget * budget;
  GCU_Loop * loop; // NULL for a test's, which nothing drives
  uint64_t close_bytes; // the most to read and discard while closing
  size_t chunk;         // the most `in` is given at once
  const GNIO_Route * route; // while asking
  const GNIO_RouteHop * hop;
  const char * host;
  uint16_t port;
  void (*changed)(void * ctx);
  void * ctx;

  Phase phase;
  unsigned depth; // the hop's own callbacks running
  GNIO_HopReport report;
  GNIO_Socks socks;
  bool ends;    // the exchange is to be ended
  bool calling; // it is running

  GNIO_Conn * in;
  bool in_over; // it has told its end, which may be after it was let go
  GNIO_Conn * out;
  // What `in` has delivered and `out` has not read: the octets of the delivery that is
  // running, or those kept from one.
  const uint8_t * given;
  size_t given_len;
  uint8_t * kept;
  size_t kept_len;
  size_t kept_pos;
  GNIO_IoStatus rx_status; // GNIO_IO_OK until `in` says no more
  GNIO_IoStatus tx_status;
  size_t sending; // of the write that `in` has not passed on

  bool told;           // it closes with the alert that `out` had still to send
  size_t linger_bytes; // told to the budget as lingering
  GNIO_EndReason end_as;
  uint64_t timer_at;
  GCU_Loop_Op timer;
  GCU_Loop_Op post;
};

static uint32_t live;

size_t gnio_hop_count(void) {
  return gcu_atomic_load_u32(&live);
}

static uint64_t now_ms(const GNIO_HopLink * h) {
  return gnio_clock_monotonic_ms(&h->clock);
}

static void enter(GNIO_HopLink * h) {
  h->depth++;
}

// Freed at the outermost, when nothing of it is left.
static void leave(GNIO_HopLink * h) {
  if (--h->depth > 0 || h->phase != DONE || h->in != NULL || !h->in_over
      || gcu_loop_op_is_pending(&h->timer)
      || gcu_loop_op_is_pending(&h->post)) {
    return;
  }
  const GNIO_Allocator * a = h->alloc;
  if (h->kept) {
    a->free_fn(a->ctx, h->kept);
  }
  gnio_budget_linger_end(h->budget, h->linger_bytes);
  (void)gsec_wipe(&h->socks, sizeof h->socks);
  gnio_route_release(h->route);
  a->free_fn(a->ctx, h);
  (void)gcu_atomic_fetch_sub_u32(&live, 1);
}

static void done(GNIO_HopLink * h) {
  h->phase = DONE;
  if (gcu_loop_op_is_pending(&h->timer)) {
    (void)gcu_loop_timer_cancel(h->loop, &h->timer);
  }
}

// Let go of `in`, which closes now unless it has. It may be running, and then tells its
// end when it is not.
static void drop_in(GNIO_HopLink * h) {
  GNIO_Conn * in = h->in;
  h->in = NULL;
  gnio_conn_destroy(in);
}

// Not from inside one of its own functions: exchanged() comes after those.
static void end_exchange(GNIO_HopLink * h) {
  if (h->ends && !h->calling) {
    h->ends = false;
    h->hop->exchange.end(h->report.state);
    h->report.state = NULL;
  }
}

// ---- Asking -------------------------------------------------------------------------

static void tell(GNIO_HopLink * h) {
  if (h->changed) {
    h->changed(h->ctx);
  }
}

static void failed(
    GNIO_HopLink * h, GNIO_HopStep step, GNIO_DialFailure failure) {
  if (h->phase != ASKING) {
    return;
  }
  h->phase = FAILED;
  h->report.step = step;
  h->report.failure = failure;
  tell(h);
}

static bool keep(GNIO_HopLink * h, const uint8_t * data, size_t len) {
  if (len > 0) {
    h->kept = h->alloc->malloc_fn(h->alloc->ctx, len);
    if (!h->kept) {
      return false;
    }
    memcpy(h->kept, data, len);
    h->kept_len = len;
    h->kept_pos = 0;
  }
  (void)gnio_conn_pause_read(h->in);
  return true;
}

// What the exchange came to. `rest` is the next place's, when it is open.
static void take_step(GNIO_HopLink * h, GNIO_HopStep step, const uint8_t * rest,
    size_t len) {
  if (h->phase != ASKING) {
    return; // It ended from within.
  }
  switch (step) {
  case GNIO_HOP_MORE:
    return;
  case GNIO_HOP_OPEN:
    if (!keep(h, rest, len)) {
      failed(h, GNIO_HOP_OOM, GNIO_DIAL_NONE);
      return;
    }
    (void)gnio_conn_set_deadline(h->in, GNIO_NEVER);
    end_exchange(h);
    h->phase = OPEN;
    h->report.step = GNIO_HOP_OPEN;
    tell(h);
    return;
  case GNIO_HOP_REFUSED:
    failed(h, step, GNIO_DIAL_HOP_REFUSED);
    return;
  case GNIO_HOP_AUTH:
    failed(h, step, GNIO_DIAL_HOP_AUTH);
    return;
  case GNIO_HOP_OOM:
    failed(h, step, GNIO_DIAL_NONE);
    return;
  case GNIO_HOP_BROKEN:
    break;
  }
  failed(h, GNIO_HOP_BROKEN, GNIO_DIAL_HOP_FAILED);
}

static void socks_say(GNIO_HopLink * h) {
  GNIO_Socks * s = &h->socks;
  const GNIO_Result r = gnio_conn_write(h->in, s->say, s->say_len);
  (void)gsec_wipe(s->say, s->say_len); // It may be the password.
  s->say_len = 0;
  if (r != GNIO_OK) {
    take_step(h, r == GNIO_ERR_OOM ? GNIO_HOP_OOM : GNIO_HOP_BROKEN, NULL, 0);
  }
}

// One of the exchange's functions has returned. The dial may have been canceled in it.
static void exchanged(GNIO_HopLink * h) {
  h->calling = false;
  if (h->phase == DONE) {
    end_exchange(h);
  }
}

static void ask(GNIO_HopLink * h) {
  if (h->hop->kind == GNIO_HOP_SOCKS5) {
    gnio_socks_begin(&h->socks, h->hop, h->host, h->port);
    socks_say(h);
    return;
  }
  h->calling = true;
  const GNIO_HopStep step = h->hop->exchange.begin(h->hop->exchange.ctx, h->in,
      h->host, h->port, &h->report.state);
  h->ends = h->report.state != NULL;
  exchanged(h);
  take_step(h, step, NULL, 0);
}

static void answered(GNIO_HopLink * h, const uint8_t * data, size_t len) {
  if (h->hop->kind == GNIO_HOP_EXCHANGE) {
    size_t used = 0;
    h->calling = true;
    GNIO_HopStep step =
        h->hop->exchange.feed(h->report.state, h->in, data, len, &used);
    exchanged(h);
    if (len == 0 && step == GNIO_HOP_MORE) {
      step = GNIO_HOP_BROKEN;
    }
    if (used > len) {
      used = len;
    }
    take_step(h, step, len > 0 ? data + used : NULL, len - used);
    return;
  }
  if (len == 0) {
    take_step(h, GNIO_HOP_BROKEN, NULL, 0);
  }
  while (len > 0 && h->phase == ASKING) {
    size_t used = 0;
    const GNIO_HopStep step = gnio_socks_feed(&h->socks, data, len, &used);
    data += used;
    len -= used;
    h->report.reply = h->socks.reply;
    if (step != GNIO_HOP_MORE) {
      take_step(h, step, data, len);
      return;
    }
    if (h->socks.say_len > 0) {
      socks_say(h);
    }
  }
}

// ---- `in`'s callbacks ---------------------------------------------------------------

static void in_open(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GNIO_HopLink * h = ctx;
  enter(h);
  ask(h);
  leave(h);
}

// There is no memory: `out` is told so, and not that its transport failed.
static void out_of_memory(GNIO_HopLink * h) {
  h->rx_status = GNIO_IO_ERROR;
  h->tx_status = GNIO_IO_ERROR;
  if (h->phase == CARRYING) {
    (void)gnio_conn_close(h->out, GNIO_END_OOM);
  }
}

static void in_data(
    GNIO_Conn * conn, void * ctx, const uint8_t * data, size_t len) {
  (void)conn;
  GNIO_HopLink * h = ctx;
  enter(h);
  if (h->phase == ASKING) {
    answered(h, data, len);
  } else if (h->phase == CARRYING) {
    h->given = data;
    h->given_len = len;
    (void)gnio_conn_readable(h->out);
    data = h->given;
    len = h->given_len;
    h->given = NULL;
    h->given_len = 0;
    if (len > 0 && h->phase == CARRYING && !keep(h, data, len)) {
      out_of_memory(h);
    }
  }
  leave(h);
}

static void in_eof(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GNIO_HopLink * h = ctx;
  enter(h);
  if (h->rx_status == GNIO_IO_OK) {
    h->rx_status = GNIO_IO_EOF;
  }
  if (h->phase == ASKING) {
    answered(h, NULL, 0);
  } else if (h->phase == CARRYING) {
    (void)gnio_conn_readable(h->out);
  }
  leave(h);
}

static void in_drain(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GNIO_HopLink * h = ctx;
  enter(h);
  h->sending = 0;
  if (h->phase == CARRYING) {
    (void)gnio_conn_writable(h->out);
  }
  leave(h);
}

static void in_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  GNIO_HopLink * h = ctx;
  enter(h);
  h->in_over = true;
  const GNIO_IoStatus how =
      reason == GNIO_END_RESET ? GNIO_IO_RESET : GNIO_IO_ERROR;
  if (h->rx_status == GNIO_IO_OK) {
    h->rx_status = how;
  }
  h->tx_status = how;
  h->sending = 0;
  if (h->phase == ASKING) {
    h->report.tls_failure = gnio_conn_tls_failure(conn);
    h->report.tls_alert = gnio_conn_tls_alert(conn);
    h->report.tls_peer_alert = gnio_conn_tls_peer_alert(conn);
    switch (reason) {
    case GNIO_END_OOM:
      failed(h, GNIO_HOP_OOM, GNIO_DIAL_NONE);
      break;
    case GNIO_END_DEADLINE:
    case GNIO_END_HANDSHAKE_DEADLINE:
      failed(h, GNIO_HOP_BROKEN, GNIO_DIAL_HOP_DEADLINE);
      break;
    case GNIO_END_TLS_FAILED:
      failed(h, GNIO_HOP_BROKEN, GNIO_DIAL_HOP_TLS);
      break;
    default:
      failed(h, GNIO_HOP_BROKEN, GNIO_DIAL_HOP_FAILED);
      break;
    }
  } else if (h->phase == CARRYING) {
    if (reason == GNIO_END_OOM) {
      out_of_memory(h);
    } else {
      // Read before written: what came before the end is read, and says more.
      (void)gnio_conn_readable(h->out);
      if (h->phase == CARRYING) {
        (void)gnio_conn_writable(h->out);
      }
    }
  } else if (h->phase == CLOSING) {
    drop_in(h);
    done(h);
  }
  leave(h);
}

// ---- The timer ----------------------------------------------------------------------

/*
 * As a socket's link does, a hop that carries a connection always has a timer in flight,
 * at the connection's next wakeup or at a time that never comes: the loop's destroy
 * cancels it, and that is how a connection which reads and writes nothing is reached.
 */

static GCU_Loop_Result start_timer(GNIO_HopLink * h, uint64_t at) {
  const uint64_t now = now_ms(h);
  const GCU_Loop_Result r =
      gcu_loop_timer_start(h->loop, &h->timer, at > now ? at - now : 0);
  h->timer_at = r == GCU_LOOP_OK ? at : GNIO_NEVER;
  return r;
}

static void sync_timer(GNIO_HopLink * h) {
  if (!h->loop || h->phase != CARRYING) {
    return;
  }
  const uint64_t want = gnio_conn_next_wakeup(h->out);
  if (gcu_loop_op_is_pending(&h->timer)) {
    if (want < h->timer_at) {
      (void)gcu_loop_timer_cancel(h->loop, &h->timer);
    }
    return;
  }
  const GCU_Loop_Result r = start_timer(h, want);
  if (r == GCU_LOOP_OK) {
    return;
  }
  // A connection that cannot be timed ends. This is inside a call into it, whose caller
  // goes on using it, so it ends from a record of its own where one can be posted.
  h->end_as = r == GCU_LOOP_ERR_OOM ? GNIO_END_OOM : GNIO_END_IO;
  if (!gcu_loop_op_is_pending(&h->post)
      && gcu_loop_post(h->loop, &h->post) != GCU_LOOP_OK) {
    (void)gnio_conn_close(h->out, h->end_as);
  }
}

static void wakeup_changed(void * ctx) {
  GNIO_HopLink * h = ctx;
  enter(h);
  sync_timer(h);
  leave(h);
}

static void posted(GCU_Loop_Op * op, void * ud) {
  (void)op; // Canceled by the loop's destroy, it ends all the same.
  GNIO_HopLink * h = ud;
  enter(h);
  if (h->phase == CARRYING) {
    (void)gnio_conn_close(h->out, h->end_as);
  }
  leave(h);
}

// `in` is closing without `out`. Give it up when there is no time, or no memory.
static void look(GNIO_HopLink * h) {
  if (gnio_budget_pressed(h->budget)
      || start_timer(h, now_ms(h) + LOOK_MS) != GCU_LOOP_OK) {
    drop_in(h);
    done(h);
  }
}

static void timer_done(GCU_Loop_Op * op, void * ud) {
  GNIO_HopLink * h = ud;
  enter(h);
  h->timer_at = GNIO_NEVER;
  if (h->phase == CARRYING) {
    if (op->result.status == GCU_LOOP_OK) {
      (void)gnio_conn_tick(h->out);
    }
    if (!gcu_loop_op_is_pending(&h->timer)) {
      sync_timer(h);
    }
  } else if (h->phase == CLOSING) {
    look(h);
  }
  leave(h);
}

// ---- The transport ------------------------------------------------------------------

static GNIO_IoStatus t_read(
    void * ctx, uint8_t * buf, size_t cap, size_t * out_n) {
  GNIO_HopLink * h = ctx;
  enter(h);
  if (h->given_len == 0 && h->kept_len == 0 && h->rx_status == GNIO_IO_OK
      && gnio_conn_is_paused(h->in)) {
    // What this brings is kept, since `out` is inside this call.
    (void)gnio_conn_resume_read(h->in);
  }
  GNIO_IoStatus status = GNIO_IO_OK;
  if (h->given_len > 0) {
    const size_t n = h->given_len < cap ? h->given_len : cap;
    memcpy(buf, h->given, n);
    h->given += n;
    h->given_len -= n;
    *out_n = n;
  } else if (h->kept_len > 0) {
    const size_t left = h->kept_len - h->kept_pos;
    const size_t n = left < cap ? left : cap;
    memcpy(buf, h->kept + h->kept_pos, n);
    h->kept_pos += n;
    if (n == left) {
      h->alloc->free_fn(h->alloc->ctx, h->kept);
      h->kept = NULL;
      h->kept_len = 0;
      h->kept_pos = 0;
    }
    *out_n = n;
  } else {
    status = h->rx_status == GNIO_IO_OK ? GNIO_IO_WOULD_BLOCK : h->rx_status;
  }
  leave(h);
  return status;
}

static GNIO_IoStatus t_write(
    void * ctx, const uint8_t * data, size_t len, size_t * out_n) {
  GNIO_HopLink * h = ctx;
  if (h->tx_status != GNIO_IO_OK) {
    return h->tx_status;
  }
  if (h->sending > 0) {
    return GNIO_IO_WOULD_BLOCK;
  }
  enter(h);
  size_t n = len < h->chunk ? len : h->chunk;
  const size_t room = gnio_conn_output_room(h->in); // less, with a TLS message to go
  if (room > 0 && n > room) {
    n = room;
  }
  h->sending = n; // until in_drain(), which may come from inside
  const GNIO_Result r = gnio_conn_write(h->in, data, n);
  GNIO_IoStatus status = GNIO_IO_OK;
  if (r == GNIO_OK) {
    *out_n = n;
  } else {
    h->sending = 0;
    if (r == GNIO_ERR_OOM) {
      out_of_memory(h);
    }
    status = h->tx_status != GNIO_IO_OK ? h->tx_status : GNIO_IO_ERROR;
    h->tx_status = status;
  }
  leave(h);
  return status;
}

static GNIO_IoStatus t_shutdown_write(void * ctx) {
  GNIO_HopLink * h = ctx;
  if (h->tx_status != GNIO_IO_OK) {
    return h->tx_status;
  }
  // At once: `out` may be over with this, and t_close() asks whether it has gone.
  enter(h);
  gnio_conn_finish_now(h->in);
  leave(h);
  return GNIO_IO_OK;
}

static size_t t_unsent(void * ctx) {
  return ((GNIO_HopLink *)ctx)->sending;
}

static size_t t_unacked(void * ctx) {
  return gnio_conn_unacked(((GNIO_HopLink *)ctx)->in);
}

// Whether `in` may stay for a moment without `out`.
static bool linger(GNIO_HopLink * h) {
  if (h->linger_bytes > 0) {
    return true;
  }
  if (!h->loop || gnio_budget_pressed(h->budget)) {
    return false;
  }
  const size_t bytes = sizeof *h + 4 * h->chunk + gnio_conn_output_buffered(h->in);
  if (!gnio_budget_linger_begin(h->budget, bytes)) {
    return false;
  }
  h->linger_bytes = bytes;
  return true;
}

// `out`'s TLS failed: its alert goes to `in`, which then closes in stages.
static bool tell_failure(void * ctx, const uint8_t * rest, size_t len) {
  GNIO_HopLink * h = ctx;
  if (h->tx_status != GNIO_IO_OK || !linger(h)) {
    return false;
  }
  enter(h);
  h->told = gnio_conn_write(h->in, rest, len) == GNIO_OK;
  leave(h);
  return h->told;
}

static void t_close(void * ctx, bool abortive) {
  GNIO_HopLink * h = ctx;
  enter(h);
  if (h->out) {
    // It is the caller's, and may be freed at any time from now on.
    gnio_conn_clear_driver(h->out);
    h->out = NULL;
  }
  h->phase = CLOSING;
  h->given = NULL;
  h->given_len = 0;
  const bool ended = gnio_conn_end_reason(h->in) != GNIO_END_OPEN;
  if (!ended && !h->told && abortive) {
    // Something was cut short, and the proxy is to see it so and say so onward.
    (void)gnio_conn_close(h->in, GNIO_END_IO);
  } else if (!ended
      && (h->told
          || ((!gnio_conn_fin_sent(h->in) || h->rx_status == GNIO_IO_OK)
              && linger(h)))) {
    // Its last octets are not known to have gone, or the proxy has still to say that it
    // is done, with TLS in octets of its own: a close now could be a reset. The end may
    // come from inside.
    if (gcu_loop_op_is_pending(&h->timer)) {
      (void)gcu_loop_timer_cancel(h->loop, &h->timer); // it was `out`'s
    } else {
      look(h);
    }
    if (h->phase == CLOSING) {
      (void)gnio_conn_close_staged(h->in, CLOSE_MS, h->close_bytes);
    }
    leave(h);
    return;
  }
  if (h->phase == CLOSING) {
    drop_in(h);
    done(h);
  }
  leave(h);
}

// ---- For the dialer -----------------------------------------------------------------

GNIO_Result gnio_hop_begin(const GNIO_HopConfig * c,
    const GNIO_Transport * transport, GNIO_HopLink ** out_hop) {
  *out_hop = NULL;
  const GNIO_Allocator * a = c->alloc;
  GNIO_HopLink * h = a->malloc_fn(a->ctx, sizeof *h);
  if (!h) {
    transport->close(transport->ctx, false);
    return GNIO_ERR_OOM;
  }
  memset(h, 0, sizeof *h);
  h->alloc = a;
  h->clock = *c->clock;
  h->budget = c->budget;
  h->loop = c->loop;
  h->close_bytes = c->limits->max_unread_bytes;
  h->chunk = (size_t)(c->limits->hold_bytes < c->limits->max_output_bytes
          ? c->limits->hold_bytes
          : c->limits->max_output_bytes);
  h->route = c->route;
  h->hop = c->hop;
  h->host = c->host;
  h->port = c->port;
  h->changed = c->changed;
  h->ctx = c->ctx;
  h->timer_at = GNIO_NEVER;
  gcu_loop_op_init(&h->timer, timer_done, h);
  gcu_loop_op_init(&h->post, posted, h);
  GNIO_ConnHandler handler;
  memset(&handler, 0, sizeof handler);
  handler.on_open = in_open;
  handler.on_data = in_data;
  handler.on_read_eof = in_eof;
  handler.on_drain = in_drain;
  handler.on_end = in_end;
  GNIO_Result r = gnio_conn_create(
      a, c->limits, transport, c->clock, &handler, h, &h->in);
  if (r != GNIO_OK) {
    transport->close(transport->ctx, false);
    a->free_fn(a->ctx, h);
    return r;
  }
  // A password said at this hop or a later one is written through this
  // connection, and so is wiped from it.
  for (size_t i = (size_t)(c->hop - c->route->hops); i < c->route->count; i++) {
    if (c->route->hops[i].username_len) {
      gnio_conn_set_secret_output(h->in);
      break;
    }
  }
  r = gnio_link_attach(
      transport, h->in, c->limits, c->hop_ms, c->clock, c->budget);
  if (r != GNIO_OK) {
    gnio_conn_destroy(h->in); // Never started, it tells nobody.
    a->free_fn(a->ctx, h);
    return r;
  }
  (void)gcu_atomic_fetch_add_u32(&live, 1);
  gnio_route_retain(h->route);
  gnio_hop_attach(transport, h->in, c->hop_ms);
  gnio_conn_set_keeps(h->in);
  const uint64_t now = now_ms(h);
  (void)gnio_conn_set_deadline(h->in,
      c->hop_ms > GNIO_NEVER - 1 - now ? GNIO_NEVER - 1 : now + c->hop_ms);
  enter(h);
  if (c->hop->tls) {
    GNIO_TlsStart start;
    memset(&start, 0, sizeof start);
    start.host = c->hop->tls_host;
    start.host_len = c->hop->tls_host_len;
    start.handshake_ms = c->hop_ms;
    // One that cannot begin is the connection's end, which was told.
    (void)gnio_conn_start_tls(h->in, c->hop->tls, &start);
  } else {
    (void)gnio_conn_start(h->in);
  }
  *out_hop = h;
  leave(h);
  return GNIO_OK;
}

void gnio_hop_report(const GNIO_HopLink * h, GNIO_HopReport * out) {
  *out = h->report;
}

uint64_t gnio_hop_next_wakeup(const GNIO_HopLink * h) {
  return h->phase == ASKING ? gnio_conn_next_wakeup(h->in) : GNIO_NEVER;
}

void gnio_hop_tick(GNIO_HopLink * h) {
  if (h->phase == ASKING) {
    enter(h);
    (void)gnio_conn_tick(h->in);
    leave(h);
  }
}

void gnio_hop_take(GNIO_HopLink * h, GNIO_Transport * t) {
  h->changed = NULL;
  gnio_route_release(h->route); // and with it what it has of passwords
  h->route = NULL;
  h->hop = NULL;
  h->host = NULL;
  (void)gsec_wipe(&h->socks, sizeof h->socks);
  memset(t, 0, sizeof *t);
  t->ctx = h;
  t->read = t_read;
  t->write = t_write;
  t->shutdown_write = t_shutdown_write;
  t->close = t_close;
  t->unsent = t_unsent;
  t->unacked = t_unacked;
}

void gnio_hop_drop(GNIO_HopLink * h) {
  if (!h) {
    return;
  }
  h->changed = NULL;
  enter(h);
  end_exchange(h);
  h->phase = CLOSING;
  if (h->in) {
    drop_in(h);
  }
  done(h);
  leave(h);
}

void gnio_hop_attach(const GNIO_Transport * transport, GNIO_Conn * conn,
    uint64_t handshake_ms) {
  if (transport->close != t_close) {
    return;
  }
  GNIO_HopLink * h = transport->ctx;
  h->out = conn;
  h->phase = CARRYING;
  GNIO_ConnDriver d;
  memset(&d, 0, sizeof d);
  d.wakeup_changed = wakeup_changed;
  d.ctx = h;
  d.loop = h->loop;
  d.handshake_ms = handshake_ms;
  d.caller_owns = true;
  d.tell_failure = tell_failure;
  gnio_conn_set_driver(conn, &d);
}
