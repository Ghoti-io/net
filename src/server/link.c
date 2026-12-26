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
 * A link: one socket on its loop, as a connection's transport. An accepted
 * socket's link is the server's and owns its connection; a dialed socket's
 * link (dialed.h) has no server, and its connection is the caller's.
 *
 * An accepted link reads the PROXY header first on a listener that
 * takes one, asks the listener's `on_accept` for the protocol, and then
 * moves bytes between the socket and the connection, keeps one timer for the
 * connection's next wakeup, and frees everything once the connection has
 * ended and nothing of the socket is in flight.
 *
 * Everything here runs on the link's loop, from the moment the posted record
 * that carried it there is run. A link is freed when the outermost of its
 * own completions (or the server's stop work on it) returns, once it is
 * closed and nothing of it is in flight; a link closed from outside those
 * frees itself from a timer or a posted record of its own. A link whose
 * connection runs keeps a timer in flight, which is how its loop's destroy
 * reaches it whatever else it has there. A link with nothing left to
 * complete, on a loop that starts nothing more, is freed at once (its
 * connection is then freed when the call into it returns, which reports
 * ::GNIO_ERR_CANCELLED).
 *
 * A connection that TLS failed ends at once like any other, and its link goes
 * on alone for a moment to tell the peer why (PHASE_TELLING, below).
 */

#ifdef __linux__
#define _DEFAULT_SOURCE // SO_BUF_LOCK, which the C library keeps from strict C
#endif

#include <ghoti.io/security/secret.h>
#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/clock.h>
#include <ghoti.io/net/proxy.h>
#include <ghoti.io/net/server.h>

#include "../conn/conn_internal.h"
#include "../memory/budget_internal.h"
#include "../tls/tls_internal.h"
#include "dialed.h"
#include "server_internal.h"

#include <stddef.h>
#include <string.h>

#ifdef __linux__
#include <linux/socket.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#endif

#define RX_MIN 128 // a whole version 1 PROXY header (107) fits

// How long a link goes on after TLS failed, and how often it looks whether its
// budget has run short meanwhile. The reasons are in
// documentation/design.md, "Failure".
#define TELL_MS 2000
#define TELL_LOOK_MS 100

typedef enum {
  PHASE_POSTED = 0, // on its way to the loop
  PHASE_PROXY,      // reading the PROXY header
  PHASE_RUNNING,    // a connection runs over it
  PHASE_TELLING,    // the connection has ended; the peer is being told why
  PHASE_CLOSING,    // released; waiting for its operations to complete
  PHASE_FREEING,    // being freed
} Phase;

struct GNIO_Link {
  const GNIO_Allocator * alloc; // the server's, or the dialer's
  GCU_Loop * gcu;               // the loop the socket is used with
  const GNIO_Clock * clock;     // the connection's
  bool dialed;                  // no server: the fields up to sock are unused
  GNIO_Server * server;
  GNIO_Loop * loop;
  GNIO_Listener * listener;
  // The listener's endpoint, held from the accept until the link is freed:
  // the listener lets go of its own hold when it closes, which may come
  // before this connection starts TLS.
  GNIO_TlsEndpoint * tls;
  GCU_Socket * sock;
  GNIO_Link * prev;
  GNIO_Link * next;
  GNIO_CapTable * table; // the table its cap is counted in, or NULL
  GNIO_ClientKey key;
  GNIO_ConnInfo info;
  GNIO_Settings * settings; // as at the accept, until the protocol is asked
  GNIO_Conn * conn;
  GNIO_ConnHandler handler; // the protocol's, for on_stop
  void * conn_ctx;
  Phase phase;
  unsigned depth; // the link's own callbacks running
  bool stop_told;
  GNIO_EndReason end_as; // a dialed link's, when its timer could not start
  size_t hold_bytes;
  size_t max_output_bytes;
  uint64_t max_unsent_bytes;
  uint64_t max_unread_bytes; // 0 once there is nothing left to bound
  bool unread_kept; // the receive buffer's size is kept while nothing reads
  uint64_t proxy_until; // monotonic ms
  uint64_t accepted_ms;  // monotonic ms: the TLS handshake's time runs from here
  uint64_t handshake_ms;
  // Receiving: bytes read and not yet given to the connection.
  uint8_t * rx;
  size_t rx_cap;
  size_t rx_len;
  size_t rx_pos;
  GNIO_IoStatus rx_status; // GNIO_IO_OK until an end, reset or error
  // Sending: the bytes of the write in flight.
  uint8_t * tx;
  size_t tx_cap;
  size_t tx_len;
  GNIO_IoStatus tx_status;
  uint64_t timer_at; // when the timer in flight fires, or GNIO_NEVER
  // Telling the peer that TLS failed.
  GNIO_Budget * budget; // what counts its memory, or NULL
  bool tell;                  // the transport's close begins it
  bool fin;                   // the sending side is shut
  // What tx holds is wiped once it is sent: the connection's output is secret.
  bool secret_tx;
  uint8_t * rest;             // what tls had still to send
  size_t rest_len;
  size_t rest_pos;
  uint64_t tell_until;     // monotonic ms
  uint64_t tell_most;      // octets to discard
  uint64_t discarded;
  size_t linger_bytes;     // told to the budget as lingering
  bool lingers;            // an accepted link: `place` has its counts
  GNIO_Lingering place;
  GCU_Loop_Op post_op;
  GCU_Loop_Op read_op;
  GCU_Loop_Op write_op;
  GCU_Loop_Op timer_op;
};

static void post_done(GCU_Loop_Op * op, void * ud);
static void read_done(GCU_Loop_Op * op, void * ud);
static void write_done(GCU_Loop_Op * op, void * ud);
static void timer_done(GCU_Loop_Op * op, void * ud);
static void deferred_done(GCU_Loop_Op * op, void * ud);
static void link_close(GNIO_Link * link, bool abortive);
static void link_free(GNIO_Link * link);
static void evicted_done(GCU_Loop_Op * op, void * ud);
static bool tell_failure(void * ctx, const uint8_t * rest, size_t len);
static void tell_begin(GNIO_Link * link);
static void tell_step(GNIO_Link * link);

static uint64_t now_ms(void) {
  int64_t t = gcu_clock_monotonic_ms();
  return t < 0 ? 0 : (uint64_t)t;
}

static void * l_alloc(GNIO_Link * link, size_t n) {
  return link->alloc->malloc_fn(link->alloc->ctx, n);
}

static void l_free(const GNIO_Allocator * a, void * p) {
  if (p) {
    a->free_fn(a->ctx, p);
  }
}

static void connection_gone(void * listener) {
  gnio_server_listener_unref(listener, false);
}

/* The protocol has been asked, or never will be: the application's settings
 * the link was accepted under are done with. */
static void settings_done(GNIO_Link * link) {
  GNIO_Settings * settings = link->settings;
  link->info.settings = NULL;
  link->settings = NULL;
  gnio_server_settings_unref(link->server, settings);
}

static void tx_free(GNIO_Link * link) {
  if (link->secret_tx && link->tx) {
    (void)gsec_wipe(link->tx, link->tx_cap);
  }
  l_free(link->alloc, link->tx);
}

/* Free the link itself, letting go of its hold on the endpoint. */
static void l_free_link(GNIO_Link * link) {
  if (link->tls) {
    gnio_tls_endpoint_unhold(link->tls);
  }
  settings_done(link);
  // Before the link's memory goes, which holds a destroy off meanwhile.
  if (link->listener) {
    gnio_server_listener_unref(link->listener, true);
  }
  l_free(link->alloc, link);
}

/* ---- What the system holds unread ----------------------------------------- */

#ifdef __linux__
/* Keep the receive buffer at the size it has, or let the system size it again.
 * The send buffer's size may be kept too, by whoever made the listener, and is
 * not this library's to let go. Linux 5.14. */
static bool keep_receive_buffer(int fd, bool keep) {
#ifdef SO_BUF_LOCK
  int which = 0;
  socklen_t len = sizeof which;
  if (getsockopt(fd, SOL_SOCKET, SO_BUF_LOCK, &which, &len) != 0) {
    return false;
  }
  which = keep ? which | SOCK_RCVBUF_LOCK : which & ~SOCK_RCVBUF_LOCK;
  return setsockopt(fd, SOL_SOCKET, SO_BUF_LOCK, &which, sizeof which) == 0;
#else
  (void)fd;
  (void)keep;
  return false;
#endif
}
#endif

/*
 * Bound what the system holds of the connection's input unread. Linux sizes a
 * TCP socket's receive buffer by how fast its owner has read (tcp_rmem, to
 * megabytes), and one that then stops reading leaves it all for the peer to
 * fill, outside the budget. The system sizes it here too, for as long as it is
 * well under the bound: an SO_RCVBUF from the start would give a buffer of the
 * bound to a peer that nobody reads. Past half the bound the size is kept, and
 * past the bound it is set back to it.
 *
 * The buffer grows while its owner reads, so this is looked at after each read,
 * and the last read before a pause has been looked at when the pause begins.
 *
 * SO_RCVBUF is given half of what it is to be, since the system doubles it for
 * its own overhead, and may give less (net.core.rmem_max). That is why a size
 * within the bound is kept and not set.
 */
static void bound_unread(GNIO_Link * link) {
#ifdef __linux__
  const uint64_t most = link->max_unread_bytes;
  if (most == 0) {
    return;
  }
  const int fd = (int)gcu_socket_native(link->sock);
  int size = 0;
  socklen_t len = sizeof size;
  if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, &len) != 0
      || (uint64_t)size <= most / 2) {
    return;
  }
  if ((uint64_t)size > most || !keep_receive_buffer(fd, true)) {
    int half = (int)(most / 2);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &half, sizeof half);
  }
  link->max_unread_bytes = 0; // the system no longer changes it
#else
  (void)link;
#endif
}

/* Whether the receive buffer has a size already that the system keeps: one an
 * adopted listener was given with SO_RCVBUF, which its connections inherit. */
static bool receive_buffer_kept(int fd) {
#if defined(__linux__) && defined(SO_BUF_LOCK)
  int which = 0;
  socklen_t len = sizeof which;
  return getsockopt(fd, SOL_SOCKET, SO_BUF_LOCK, &which, &len) == 0
      && (which & SOCK_RCVBUF_LOCK) != 0;
#else
  (void)fd;
  return false;
#endif
}

/* The same as the connection begins: a bound under the size a buffer starts
 * with holds from there. A size that is kept already is somebody's choice, and
 * does not grow: it is left as it is. */
static void bound_unread_start(GNIO_Link * link) {
  GNIO_Limits defaults;
  gnio_limits_default(&defaults);
  if (link->max_unread_bytes == 0) {
    link->max_unread_bytes = defaults.max_unread_bytes;
  }
  link->tell_most = link->max_unread_bytes;
  if (link->max_unread_bytes > INT32_MAX) {
    link->max_unread_bytes = 0;
    link->tell_most = defaults.max_unread_bytes;
  }
  if (receive_buffer_kept((int)gcu_socket_native(link->sock))) {
    link->max_unread_bytes = 0;
  }
  bound_unread(link);
}

GNIO_Link * gnio_link_create(GNIO_Server * s, const GNIO_LinkStart * st) {
  const GNIO_Allocator * a = s->alloc;
  GNIO_Link * link = a->malloc_fn(a->ctx, sizeof *link);
  if (!link) {
    return NULL;
  }
  memset(link, 0, sizeof *link);
  link->alloc = a;
  link->gcu = st->loop->gcu;
  link->clock = gnio_clock_system();
  link->server = s;
  link->loop = st->loop;
  link->listener = st->listener;
  st->listener->refs++; // (lock) held by the caller
  st->listener->links++;
  link->settings = s->settings; // (lock)
  if (link->settings) {
    link->settings->refs++;
  }
  link->tls = st->listener->tls;
  if (link->tls) {
    gnio_tls_endpoint_hold(link->tls);
  }
  link->sock = st->sock;
  link->budget = s->budget;
  link->table = st->table;
  link->key = st->key;
  link->hold_bytes = st->hold_bytes;
  link->max_output_bytes = st->max_output_bytes;
  link->max_unsent_bytes = st->max_unsent_bytes;
  link->max_unread_bytes = st->max_unread_bytes;
  link->proxy_until = GNIO_NEVER;
  link->timer_at = GNIO_NEVER;
  link->accepted_ms = now_ms();
  link->handshake_ms = st->handshake_ms;
  link->info.peer = st->peer;
  link->info.socket_peer = st->peer;
  link->info.listener_name = st->listener->name;
  link->info.loop = st->loop;
  if (st->listener->proxy) {
    uint64_t now = now_ms();
    link->proxy_until = st->proxy_header_ms > GNIO_NEVER - 1 - now
        ? GNIO_NEVER - 1
        : now + st->proxy_header_ms;
  }
  gcu_loop_op_init(&link->post_op, post_done, link);
  gcu_loop_op_init(&link->read_op, read_done, link);
  gcu_loop_op_init(&link->write_op, write_done, link);
  gcu_loop_op_init(&link->timer_op, timer_done, link);
  return link;
}

void gnio_link_discard(GNIO_Link * link) {
  if (link) {
    l_free_link(link);
  }
}

GCU_Loop_Result gnio_link_post(GNIO_Link * link) {
  return gcu_loop_post(link->gcu, &link->post_op);
}

GNIO_Link * gnio_link_next(const GNIO_Link * link) {
  return link->next;
}

static bool busy(const GNIO_Link * link) {
  return gcu_loop_op_is_pending(&link->read_op)
      || gcu_loop_op_is_pending(&link->write_op)
      || gcu_loop_op_is_pending(&link->timer_op)
      || gcu_loop_op_is_pending(&link->post_op);
}

/* Run the link's posted record, once it has done its hand-off, for a close
 * or a free that cannot happen where it was asked for. */
static bool post_deferred(GNIO_Link * link) {
  gcu_loop_op_init(&link->post_op, deferred_done, link);
  return gcu_loop_post(link->gcu, &link->post_op) == GCU_LOOP_OK;
}

static void link_enter(GNIO_Link * link) {
  link->depth++;
}

static void sync_timer(GNIO_Link * link, bool in_call);

/* Leaving the link's own callback: at the outermost, keep the timer current,
 * and free a closed link once nothing of it is in flight. */
static void link_exit(GNIO_Link * link) {
  if (link->depth == 1
      && (link->phase == PHASE_PROXY || link->phase == PHASE_RUNNING)) {
    sync_timer(link, false);
  }
  link->depth--;
  if (link->depth == 0 && link->phase == PHASE_CLOSING && !busy(link)) {
    link_free(link);
  }
}

/* ---- The timer ----------------------------------------------------------- */

/*
 * A link whose connection runs always has a timer in flight, at the
 * connection's next wakeup or, when there is none, at a time that never
 * comes. A loop's destroy says nothing of itself; it cancels what is in
 * flight, and this timer is what it can be relied on to find: a connection
 * may have no read or write in flight, and the completion of one that does
 * need not tell the connection anything, in whatever order the loop delivers
 * them. The timer's completion finds that no timer can be started, and ends
 * the connection.
 */

/*
 * A timer could not be started. Without one the connection's deadlines could
 * never fire and its loop's destroy could pass it by, so it ends rather than
 * outlive either. @p in_call says this may be inside a call into the
 * connection whose caller goes on using it.
 *
 * A connection that runs is ended through the connection, which tells its
 * protocol and closes the transport: a dialed one is the caller's, and
 * closing the link alone would leave it open over a transport that had let go
 * of it; a server's link closes as its transport is, and releases the
 * connection as it is freed.
 */
static void timer_failed(GNIO_Link * link, GCU_Loop_Result why,
    bool in_call) {
  if (link->phase == PHASE_PROXY) {
    if (link->depth > 0) {
      link_close(link, true);
    } else if (!gcu_loop_op_is_pending(&link->post_op)) {
      (void)post_deferred(link);
    }
    return;
  }
  link->end_as = why == GCU_LOOP_ERR_OOM ? GNIO_END_OOM : GNIO_END_IO;
  if (in_call
      && (gcu_loop_op_is_pending(&link->post_op) || post_deferred(link))) {
    return;
  }
  // Last: the link may be freed inside.
  (void)gnio_conn_close(link->conn, link->end_as);
}

/* Keep the timer in flight, and at the next time the link needs to act: the
 * PROXY header's deadline, or the connection's next wakeup. A timer set later
 * than needed is cancelled, and its completion sets it again. */
static void sync_timer(GNIO_Link * link, bool in_call) {
  uint64_t want = GNIO_NEVER;
  if (link->phase == PHASE_PROXY) {
    want = link->proxy_until;
  } else if (link->phase == PHASE_RUNNING) {
    want = gnio_conn_next_wakeup(link->conn);
  } else {
    return; // closing: the timer is the link's own
  }
  if (gcu_loop_op_is_pending(&link->timer_op)) {
    if (want < link->timer_at) {
      (void)gcu_loop_timer_cancel(link->gcu, &link->timer_op);
    }
    return;
  }
  uint64_t now = link->phase == PHASE_RUNNING
      ? gnio_clock_monotonic_ms(link->clock)
      : now_ms();
  uint64_t delay = want > now ? want - now : 0;
  GCU_Loop_Result started =
      gcu_loop_timer_start(link->gcu, &link->timer_op, delay);
  if (started == GCU_LOOP_OK) {
    link->timer_at = want;
    return;
  }
  timer_failed(link, started, in_call);
}

static void wakeup_changed(void * ctx) {
  sync_timer(ctx, true);
}

/* ---- The transport -------------------------------------------------------- */

static GNIO_IoStatus io_status(const GCU_Loop_Op * op) {
  if (op->result.status == GCU_LOOP_ERR_OS) {
    switch (gcu_socket_error_kind(op->result.os_error)) {
    case GCU_SOCKET_ERROR_RESET:
    case GCU_SOCKET_ERROR_BROKEN_PIPE:
    case GCU_SOCKET_ERROR_ABORTED:
      return GNIO_IO_RESET;
    default:
      return GNIO_IO_ERROR;
    }
  }
  return GNIO_IO_ERROR;
}

/*
 * Nothing reads the connection until it asks again. The system enlarges the
 * buffer without a reader too, when a peer sends an octet at a time and each
 * is charged as a whole segment, so the size is kept for as long.
 */
static void unread_stopped(GNIO_Link * link) {
#ifdef __linux__
  if (link->max_unread_bytes != 0 && !link->unread_kept) {
    link->unread_kept =
        keep_receive_buffer((int)gcu_socket_native(link->sock), true);
  }
#else
  (void)link;
#endif
}

static bool start_read(GNIO_Link * link) {
#ifdef __linux__
  if (link->unread_kept) {
    link->unread_kept = false;
    (void)keep_receive_buffer((int)gcu_socket_native(link->sock), false);
  }
#endif
  return gcu_loop_read(link->gcu, &link->read_op, link->sock,
             link->rx + link->rx_len, link->rx_cap - link->rx_len)
      == GCU_LOOP_OK;
}

static GNIO_IoStatus t_read(void * ctx, uint8_t * buf, size_t cap,
    size_t * out_n) {
  GNIO_Link * link = ctx;
  if (link->rx_pos < link->rx_len) {
    size_t n = link->rx_len - link->rx_pos;
    if (n > cap) {
      n = cap;
    }
    memcpy(buf, link->rx + link->rx_pos, n);
    link->rx_pos += n;
    if (link->rx_pos == link->rx_len) {
      link->rx_pos = 0;
      link->rx_len = 0;
    }
    *out_n = n;
    return GNIO_IO_OK;
  }
  if (link->rx_status != GNIO_IO_OK) {
    return link->rx_status;
  }
  if (gcu_loop_op_is_pending(&link->read_op)) {
    return GNIO_IO_WOULD_BLOCK;
  }
  if (link->phase != PHASE_RUNNING || !start_read(link)) {
    link->rx_status = GNIO_IO_ERROR;
    return GNIO_IO_ERROR;
  }
  return GNIO_IO_WOULD_BLOCK;
}

static GNIO_IoStatus t_write(void * ctx, const uint8_t * data, size_t len,
    size_t * out_n) {
  GNIO_Link * link = ctx;
  if (link->tx_status != GNIO_IO_OK) {
    return link->tx_status;
  }
  if (gcu_loop_op_is_pending(&link->write_op)) {
    return GNIO_IO_WOULD_BLOCK;
  }
  size_t n = len < link->tx_cap ? len : link->tx_cap;
  if (link->conn && gnio_conn_output_is_secret(link->conn)) {
    link->secret_tx = true; // sticky: the connection may be gone at the free
  }
  memcpy(link->tx, data, n);
  if (link->phase != PHASE_RUNNING
      || gcu_loop_write(link->gcu, &link->write_op, link->sock, link->tx,
             n) != GCU_LOOP_OK) {
    link->tx_status = GNIO_IO_ERROR;
    return GNIO_IO_ERROR;
  }
  link->tx_len = n;
  *out_n = n;
  return GNIO_IO_OK;
}

static GNIO_IoStatus t_shutdown_write(void * ctx) {
  GNIO_Link * link = ctx;
  link->fin = true;
  return gcu_socket_shutdown(link->sock, GCU_SOCKET_SHUTDOWN_WRITE)
          == GCU_SOCKET_OK
      ? GNIO_IO_OK
      : GNIO_IO_ERROR;
}

static size_t t_unsent(void * ctx) {
  GNIO_Link * link = ctx;
  return gcu_loop_op_is_pending(&link->write_op) ? link->tx_len : 0;
}

#ifdef __linux__
/*
 * What the peer has not acknowledged: on Linux a TCP socket's send queue
 * holds every byte (and the FIN) until it is acknowledged, and SIOCOUTQ
 * reports its length. Other platforms give the transport no `unacked`, and a
 * staged close's time bound runs from the FIN there.
 */
static size_t t_unacked(void * ctx) {
  GNIO_Link * link = ctx;
  int n = 0;
  if (ioctl((int)gcu_socket_native(link->sock), SIOCOUTQ, &n) != 0 || n < 0) {
    return 0; // cannot tell: the bound starts now
  }
  return (size_t)n;
}
#endif

static void t_close(void * ctx, bool abortive) {
  GNIO_Link * link = ctx;
  if (link->tell && link->phase == PHASE_RUNNING) {
    tell_begin(link);
    return;
  }
  link_close(link, abortive);
}

/* ---- Closing and freeing -------------------------------------------------- */

static void link_close(GNIO_Link * link, bool abortive) {
  if (link->phase == PHASE_CLOSING || link->phase == PHASE_FREEING) {
    return;
  }
  link->phase = PHASE_CLOSING;
  bool attached = link->conn != NULL;
  if (link->dialed && attached) {
    // The connection is the caller's, and may be destroyed at any time from
    // now on; it calls its transport no more.
    gnio_conn_clear_driver(link->conn);
    link->conn = NULL;
  }
  if (abortive) {
    // A reset: the peer must not take a stream cut short for a whole one.
    (void)gcu_socket_set_option(link->sock, GCU_SOCKET_OPT_LINGER, 0);
  }
  GCU_Loop * gcu = link->gcu;
  if (gcu_loop_op_is_pending(&link->read_op)) {
    (void)gcu_loop_cancel(gcu, &link->read_op);
  }
  if (gcu_loop_op_is_pending(&link->write_op)) {
    (void)gcu_loop_cancel(gcu, &link->write_op);
  }
  if (gcu_loop_op_is_pending(&link->timer_op)) {
    (void)gcu_loop_timer_cancel(gcu, &link->timer_op);
  }
  if (link->depth > 0 || busy(link)) {
    return; // the outermost callback, or a completion, frees it
  }
  if (link->dialed && !attached) {
    // Never given to a connection, or its connection has ended and let go of
    // it: nothing calls into it.
    link_free(link);
    return;
  }
  // Nothing of the link will complete to free it, and this is inside a call
  // into its connection: free it from a timer, or a posted record, of its
  // own.
  if (gcu_loop_timer_start(gcu, &link->timer_op, 0) == GCU_LOOP_OK
      || post_deferred(link)) {
    return;
  }
  // The loop is being destroyed and starts nothing more: free it now. Its
  // connection, inside a call, is freed when that call returns.
  link_free(link);
}

/* ---- Telling the peer that TLS failed ------------------------------------ */

/*
 * TLS failed the connection, which has ended: its protocol has been told, and
 * hears no more. The peer has not: the alert that says why is in the socket or
 * still to go there, and closing now, with octets from the peer unread or on
 * their way, resets the connection. The reset discards what the socket has not
 * sent, or not had acknowledged, and a peer that has the alert may discard it
 * too (RFC 9293, sections 3.6.1 and 3.10.7.4). So the link stays for a moment
 * without its connection, as a staged close does with one: it sends what is
 * left and the FIN, and discards what comes, until the peer closes, or for
 * TELL_MS, or up to `max_unread_bytes` octets, whichever is first.
 *
 * The connection still counts against every limit it was accepted under, until
 * a new one needs its place: then that one has it, and this is closed
 * (evicted_done()). It gives way at once to a stop too (gnio_link_stop()), and
 * at its next look to a budget that is pressed without it.
 */

static bool tell_failure(void * ctx, const uint8_t * rest, size_t len) {
  GNIO_Link * link = ctx;
  if (link->phase != PHASE_RUNNING || link->tx_status != GNIO_IO_OK
      || (link->server && link->loop->stopping)
      || gnio_budget_pressed(link->budget)) {
    return false;
  }
  if (len > 0) {
    link->rest = l_alloc(link, len);
    if (!link->rest) {
      return false;
    }
    memcpy(link->rest, rest, len);
    link->rest_len = len;
  }
  size_t bytes = sizeof *link + link->rx_cap + link->tx_cap + len;
  if (!gnio_budget_linger_begin(link->budget, bytes)) {
    // Enough others are being told. The next finds the oldest gone.
    if (!link->dialed) {
      gnio_server_linger_shed(link->server);
    }
    return false;
  }
  link->linger_bytes = bytes;
  if (!link->dialed) {
    link->lingers = true;
    link->place.table = link->table;
    link->table = NULL;
    link->place.key = link->key;
    link->place.loop = link->loop;
    link->place.bytes = bytes;
    gcu_loop_op_init(&link->place.op, evicted_done, link);
    gnio_server_linger_begin(link->server, &link->place);
  }
  link->tell = true;
  return true;
}

static void tell_begin(GNIO_Link * link) {
  link->phase = PHASE_TELLING;
  if (link->dialed && link->conn) {
    // The connection is the caller's, as in link_close().
    gnio_conn_clear_driver(link->conn);
    link->conn = NULL;
  }
  link->tell_until = now_ms() + TELL_MS;
  if (gcu_loop_op_is_pending(&link->timer_op)) {
    // It is the connection's; its completion sets this phase's own.
    (void)gcu_loop_timer_cancel(link->gcu, &link->timer_op);
  }
  tell_step(link);
}

/* Go on, after whatever has completed: send, read, and keep the timer in
 * flight, which is also how the loop's destroy reaches the link. */
static void tell_step(GNIO_Link * link) {
  if (!gcu_loop_op_is_pending(&link->write_op)) {
    if (link->secret_tx && link->tx) {
      (void)gsec_wipe(link->tx, link->tx_cap);
    }
    if (link->tx_status == GNIO_IO_OK && link->rest_pos < link->rest_len) {
      size_t n = link->rest_len - link->rest_pos;
      if (n > link->tx_cap) {
        n = link->tx_cap;
      }
      memcpy(link->tx, link->rest + link->rest_pos, n);
      link->rest_pos += n;
      if (gcu_loop_write(link->gcu, &link->write_op, link->sock, link->tx, n)
          != GCU_LOOP_OK) {
        link->tx_status = GNIO_IO_ERROR;
      }
    } else if (link->tx_status == GNIO_IO_OK && !link->fin) {
      link->tx_status = t_shutdown_write(link);
    }
    if (link->tx_status != GNIO_IO_OK) {
      link_close(link, true); // the peer can be told nothing more
      return;
    }
  }
  uint64_t now = now_ms();
  if (link->discarded > link->tell_most) {
    link_close(link, true);
    return;
  }
  if (now >= link->tell_until || gnio_budget_pressed(link->budget)) {
    link_close(link, !link->fin);
    return;
  }
  if (link->rx_status != GNIO_IO_OK) {
    if (link->fin || link->rx_status != GNIO_IO_EOF) {
      link_close(link, link->rx_status != GNIO_IO_EOF);
      return;
    }
    // The peer sends no more, and is still to be sent the rest.
  } else if (!gcu_loop_op_is_pending(&link->read_op)) {
    link->rx_pos = 0;
    link->rx_len = 0;
    if (!start_read(link)) {
      link_close(link, true);
      return;
    }
  }
  if (!gcu_loop_op_is_pending(&link->timer_op)) {
    uint64_t wait = link->tell_until - now;
    if (gcu_loop_timer_start(link->gcu, &link->timer_op,
            wait < TELL_LOOK_MS ? wait : TELL_LOOK_MS)
        != GCU_LOOP_OK) {
      link_close(link, !link->fin);
    }
  }
}

static void unlist(GNIO_Link * link) {
  if (link->prev) {
    link->prev->next = link->next;
  } else if (link->loop->link_list == link) {
    link->loop->link_list = link->next;
  }
  if (link->next) {
    link->next->prev = link->prev;
  }
  link->prev = NULL;
  link->next = NULL;
}

/* The server has given this link's place to a new connection. */
static void evicted_done(GCU_Loop_Op * op, void * ud) {
  (void)op; // cancelled by the loop's destroy, which closes it too
  GNIO_Link * link = ud;
  link_enter(link);
  gnio_server_linger_told(link->server, &link->place);
  link_close(link, !link->fin); // or it is closing already
  link_exit(link);
}

static void link_free(GNIO_Link * link) {
  if (link->dialed) {
    link->phase = PHASE_FREEING;
    (void)gcu_socket_close(link->sock);
    l_free(link->alloc, link->rest);
    l_free(link->alloc, link->rx);
    tx_free(link);
    gnio_budget_linger_end(link->budget, link->linger_bytes);
    l_free_link(link); // last: its budget may be destroyed from here on
    return;
  }
  if (link->lingers && !gnio_server_linger_end(link->server, &link->place)) {
    return; // evicted_done() is on its way, and comes here
  }
  GNIO_Server * s = link->server;
  GNIO_Loop * loop = link->loop;
  link->phase = PHASE_FREEING;
  if (link->conn) {
    // Its transport is closed already, or, for a connection never started,
    // closes now into this link, which is freeing and ignores it.
    gnio_conn_release(link->conn);
    link->conn = NULL;
  }
  (void)gcu_socket_close(link->sock);
  unlist(link);
  gnio_server_link_gone(
      s, loop, link->table, &link->key, true, !link->lingers);
  l_free(link->alloc, link->rest);
  l_free(link->alloc, link->rx);
  tx_free(link);
  gnio_budget_linger_end(link->budget, link->linger_bytes);
  l_free_link(link);
  gnio_loop_check_drained(loop);
}

/* The transport's functions over @p link, accepted or dialed.
 *
 * The socket sends what it is given at once. A connection gathers what its
 * protocol writes in one callback, so a small write is the last there is to
 * say for now; held back until the peer has acknowledged the one before
 * (Nagle's algorithm, RFC 9293 section 3.7.4), it would wait for the peer's
 * delayed acknowledgment, tens of milliseconds. A socket that refuses the
 * option is only slower. */
static void link_transport(GNIO_Link * link, GNIO_Transport * t) {
  (void)gcu_socket_set_option(link->sock, GCU_SOCKET_OPT_NO_DELAY, 1);
  memset(t, 0, sizeof *t);
  t->ctx = link;
  t->read = t_read;
  t->write = t_write;
  t->shutdown_write = t_shutdown_write;
  t->close = t_close;
  t->unsent = t_unsent;
#ifdef __linux__
  t->unacked = t_unacked;
#endif
}

/*
 * Bound what the system holds of the connection's output unsent. Without it a
 * TCP socket's send buffer grows for as long as its owner writes (tcp_wmem, 4
 * MiB for a socket by default), and a peer that stops reading leaves all of it
 * there, outside the budget. The loop's write is a send() that takes what fits
 * and waits for room for the rest, and Linux applies the bound to both, so
 * what does not fit stays in this link and the connection, which the budget
 * counts. SO_SNDBUF would bound it too, and with it what is in flight, which
 * is what a long path's throughput is made of.
 *
 * A socket that refuses the option keeps the system's own limits.
 */
static void bound_unsent(const GNIO_Link * link) {
#ifdef __linux__
  uint64_t most = link->max_unsent_bytes;
  if (most == 0) {
    GNIO_Limits defaults;
    gnio_limits_default(&defaults);
    most = defaults.max_unsent_bytes;
  }
  if (most <= INT32_MAX) {
    int value = (int)most;
    (void)setsockopt((int)gcu_socket_native(link->sock), IPPROTO_TCP,
        TCP_NOTSENT_LOWAT, &value, sizeof value);
  }
#else
  (void)link;
#endif
}

/* ---- A dialed socket ------------------------------------------------------ */

bool gnio_link_dialed(const GNIO_Allocator * allocator, GCU_Loop * loop,
    GCU_Socket * socket, GNIO_Transport * out_transport) {
  GNIO_Link * link = allocator->malloc_fn(allocator->ctx, sizeof *link);
  if (!link) {
    return false;
  }
  memset(link, 0, sizeof *link);
  link->alloc = allocator;
  link->gcu = loop;
  link->dialed = true;
  link->sock = socket;
  link->phase = PHASE_RUNNING;
  link->proxy_until = GNIO_NEVER;
  link->timer_at = GNIO_NEVER;
  gcu_loop_op_init(&link->post_op, deferred_done, link);
  gcu_loop_op_init(&link->read_op, read_done, link);
  gcu_loop_op_init(&link->write_op, write_done, link);
  gcu_loop_op_init(&link->timer_op, timer_done, link);
  link_transport(link, out_transport);
  return true;
}

GNIO_Result gnio_link_attach(const GNIO_Transport * transport,
    GNIO_Conn * conn, const GNIO_Limits * limits, uint64_t handshake_ms,
    const GNIO_Clock * clock, GNIO_Budget * budget) {
  if (transport->close != t_close) {
    return GNIO_OK;
  }
  GNIO_Link * link = transport->ctx;
  link->hold_bytes = (size_t)limits->hold_bytes;
  link->max_output_bytes = (size_t)limits->max_output_bytes;
  link->rx_cap = link->hold_bytes;
  link->tx_cap = link->max_output_bytes < link->hold_bytes
      ? link->max_output_bytes
      : link->hold_bytes;
  link->rx = l_alloc(link, link->rx_cap);
  link->tx = l_alloc(link, link->tx_cap);
  if (!link->rx || !link->tx) {
    return GNIO_ERR_OOM;
  }
  link->max_unsent_bytes = limits->max_unsent_bytes;
  bound_unsent(link);
  link->max_unread_bytes = limits->max_unread_bytes;
  bound_unread_start(link);
  link->clock = clock;
  link->budget = budget;
  link->conn = conn;
  GNIO_ConnDriver d;
  memset(&d, 0, sizeof d);
  d.wakeup_changed = wakeup_changed;
  d.ctx = link;
  d.loop = link->gcu;
  d.handshake_ms = handshake_ms;
  d.caller_owns = true;
  d.tell_failure = tell_failure;
  gnio_conn_set_driver(conn, &d);
  return GNIO_OK;
}

/* ---- The protocol --------------------------------------------------------- */

static void no_data(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  (void)conn;
  (void)ctx;
  (void)data;
  (void)len;
}

/* Ask the listener for the protocol and start the connection. */
static void begin_protocol(GNIO_Link * link) {
  GNIO_Server * s = link->server;
  link->tx_cap = link->max_output_bytes < link->hold_bytes
      ? link->max_output_bytes
      : link->hold_bytes;
  link->tx = l_alloc(link, link->tx_cap);
  GNIO_Transport t;
  link_transport(link, &t);
  bound_unsent(link);
  GNIO_Limits limits;
  gnio_limits_default(&limits);
  limits.hold_bytes = link->hold_bytes;
  limits.max_output_bytes = link->max_output_bytes;
  GNIO_ConnHandler placeholder;
  memset(&placeholder, 0, sizeof placeholder);
  placeholder.on_data = no_data;
  // The connection is made before the protocol is asked, so that a protocol
  // that said yes is never left with a connection that could not be made.
  if (!link->tx
      || gnio_conn_create(s->alloc, &limits, &t, gnio_clock_system(),
             &placeholder, NULL, &link->conn)
          != GNIO_OK) {
    gnio_server_count(s,
        &s->counts.refused_memory);
    link_close(link, true);
    return;
  }
  link->phase = PHASE_RUNNING;
  GNIO_ConnDriver d;
  memset(&d, 0, sizeof d);
  d.wakeup_changed = wakeup_changed;
  d.ctx = link;
  d.loop = link->gcu;
  d.info = &link->info;
  d.handshakes = &link->loop->counter;
  d.handshake_ms = link->handshake_ms;
  d.tell_failure = tell_failure;
  GNIO_ConnObserver o;
  memset(&o, 0, sizeof o);
  o.counters = &s->counts.conns;
  o.hook = s->config.end_hook;
  o.since_ms = link->accepted_ms;
  o.info = link->info;
  // The connection's own reference: a link may be freed while a callback of
  // its connection runs (its loop destroyed from inside one), and on_closed
  // waits for the callback to return.
  gnio_server_listener_hold(link->listener);
  o.release = connection_gone;
  o.owner = link->listener;
  gnio_conn_set_driver(link->conn, &d);
  gnio_conn_set_observer(link->conn, &o);

  GNIO_ConnHandler h;
  memset(&h, 0, sizeof h);
  void * conn_ctx = NULL;
  link->info.settings = link->settings ? link->settings->given.data : NULL;
  GNIO_Result r = link->listener->on_accept(link->listener->ctx, &link->info,
      &h, &conn_ctx);
  settings_done(link);
  if (r != GNIO_OK || !h.on_data) {
    gnio_server_count(s,
        &s->counts.refused_by_protocol);
    link_close(link, true);
    return;
  }
  link->handler = h;
  link->conn_ctx = conn_ctx;
  gnio_conn_set_handler(link->conn, &h, conn_ctx);
  if (link->tls) {
    // TLS from the start: the handshake's time runs from the accept.
    GNIO_TlsStart start;
    memset(&start, 0, sizeof start);
    start.start_ms = link->accepted_ms ? link->accepted_ms : 1;
    (void)gnio_conn_start_tls(link->conn, link->tls, &start);
  } else {
    (void)gnio_conn_start(link->conn);
  }
}

/* ---- The PROXY header ---------------------------------------------------- */

static const uint8_t V2_SIGNATURE[12] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
    0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};

static void refuse_header(GNIO_Link * link) {
  gnio_server_count(link->server,
        &link->server->counts.refused_header);
  link_close(link, true);
}

/* Bytes have arrived while the header is read: parse what is there. */
static void proxy_bytes(GNIO_Link * link) {
  GNIO_ProxyHeader hdr;
  size_t used = 0;
  GNIO_Result r = gnio_proxy_parse(link->rx, link->rx_len, &hdr, &used);
  if (r != GNIO_OK) {
    refuse_header(link);
    return;
  }
  if (used == 0) {
    // Not complete. A version 2 header says its length in its first 16
    // bytes: make room for all of it. A version 1 header always fits.
    if (link->rx_len == link->rx_cap) {
      size_t need = 0;
      if (link->rx_len >= 16 && memcmp(link->rx, V2_SIGNATURE, 12) == 0) {
        need = 16 + (((size_t)link->rx[14] << 8) | link->rx[15]);
      }
      if (need <= link->rx_cap) {
        refuse_header(link); // cannot happen with a valid parser
        return;
      }
      uint8_t * grown = l_alloc(link, need);
      if (!grown) {
        gnio_server_count(link->server,
        &link->server->counts.refused_memory);
        link_close(link, true);
        return;
      }
      memcpy(grown, link->rx, link->rx_len);
      l_free(link->alloc, link->rx);
      link->rx = grown;
      link->rx_cap = need;
    }
    if (!start_read(link)) {
      link_close(link, true);
    }
    return;
  }
  // The header is complete: the client it names is the connection's, and is
  // counted against the per-address cap. A header that names no client
  // (LOCAL, UNKNOWN, an UNSPEC, UDP or Unix-socket address) leaves the
  // connection with the proxy's own address, which carries every such
  // connection the proxy makes for any number of clients: it is counted
  // against the proxy, under max_connections_per_proxy, as a forwarding
  // proxy is.
  if (!hdr.local) {
    link->info.peer = hdr.source;
    link->info.local = hdr.destination;
    link->info.proxied = true;
  }
  bool by_proxy = hdr.local;
  GNIO_ClientKey key;
  gnio_client_key(&link->info.peer, &key);
  if (gnio_server_take_client(link->server, &key, by_proxy) != GNIO_OK) {
    link_close(link, true); // counted by the take
    return;
  }
  link->table = by_proxy ? &link->server->by_proxy : &link->server->by_address;
  link->key = key;
  link->rx_pos = used; // what follows the header is the protocol's
  if (link->rx_pos == link->rx_len) {
    link->rx_pos = 0;
    link->rx_len = 0;
  }
  link->proxy_until = GNIO_NEVER;
  begin_protocol(link);
}

/* ---- Completions ------------------------------------------------------------ */

static void deferred_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Link * link = ud;
  link_enter(link);
  if (link->phase == PHASE_RUNNING) {
    (void)gnio_conn_close(link->conn, link->end_as);
  } else if (op->result.status == GCU_LOOP_OK
      || link->phase != PHASE_CLOSING) {
    link_close(link, true);
  }
  link_exit(link);
}

static void post_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Link * link = ud;
  GNIO_Server * s = link->server;
  if (op->result.status != GCU_LOOP_OK) {
    // The loop was destroyed before it took the socket: close it, and give
    // back what it was counted for.
    GNIO_Loop * loop = link->loop;
    gnio_server_reset_socket(link->sock);
    gnio_server_link_gone(s, loop, link->table, &link->key, false, true);
    l_free_link(link);
    gnio_loop_check_drained(loop);
    return;
  }
  gnio_server_link_taken(link->loop);
  link_enter(link);
  link->next = link->loop->link_list;
  if (link->next) {
    link->next->prev = link;
  }
  link->loop->link_list = link;
  (void)gcu_socket_local_address(link->sock, &link->info.socket_local);
  link->info.local = link->info.socket_local;

  bool stopping = link->loop->stopping;
  if (!stopping) {
    GCU_MUTEX_LOCK(s->lock);
    stopping = s->stopping;
    GCU_MUTEX_UNLOCK(s->lock);
  }
  size_t cap = link->hold_bytes;
  if (link->listener->proxy && cap < RX_MIN) {
    cap = RX_MIN;
  }
  link->rx = stopping ? NULL : l_alloc(link, cap);
  link->rx_cap = cap;
  bound_unread_start(link);
  if (stopping) {
    gnio_server_count(s,
        &s->counts.refused_stopping);
    link_close(link, true);
  } else if (!link->rx) {
    gnio_server_count(s,
        &s->counts.refused_memory);
    link_close(link, true);
  } else if (link->listener->proxy) {
    link->phase = PHASE_PROXY;
    if (!start_read(link)) {
      link_close(link, true);
    }
  } else {
    begin_protocol(link);
  }
  link_exit(link);
}

static void read_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Link * link = ud;
  link_enter(link);
  GCU_Loop_Result st = op->result.status;
  if (st == GCU_LOOP_OK && op->result.bytes > 0) {
    bound_unread(link);
    link->rx_len += op->result.bytes;
  } else if (st == GCU_LOOP_OK) {
    link->rx_status = GNIO_IO_EOF;
  } else if (st != GCU_LOOP_CANCELLED) {
    link->rx_status = io_status(op);
  }
  if (link->phase == PHASE_PROXY) {
    if (link->rx_status != GNIO_IO_OK) {
      refuse_header(link); // the connection ended before its header did
    } else if (st == GCU_LOOP_OK) {
      proxy_bytes(link);
    }
  } else if (link->phase == PHASE_RUNNING) {
    if (st == GCU_LOOP_CANCELLED && link->rx_status == GNIO_IO_OK) {
      link->rx_status = GNIO_IO_ERROR; // cancelled by the loop's destroy
    }
    (void)gnio_conn_readable(link->conn);
    if (link->phase == PHASE_RUNNING
        && !gcu_loop_op_is_pending(&link->read_op)) {
      unread_stopped(link);
    }
  } else if (link->phase == PHASE_TELLING) {
    if (st == GCU_LOOP_OK) {
      link->discarded += op->result.bytes;
    } else if (st == GCU_LOOP_CANCELLED) {
      link->rx_status = GNIO_IO_ERROR; // by the loop's destroy
    }
    tell_step(link);
  }
  link_exit(link);
}

static void write_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Link * link = ud;
  link_enter(link);
  GCU_Loop_Result st = op->result.status;
  link->tx_len = 0;
  if (st != GCU_LOOP_OK) {
    link->tx_status = st == GCU_LOOP_CANCELLED ? GNIO_IO_ERROR : io_status(op);
  }
  if (link->phase == PHASE_RUNNING) {
    (void)gnio_conn_writable(link->conn);
  } else if (link->phase == PHASE_TELLING) {
    tell_step(link);
  }
  link_exit(link);
}

static void timer_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Link * link = ud;
  link_enter(link);
  link->timer_at = GNIO_NEVER;
  if (op->result.status == GCU_LOOP_OK) {
    if (link->phase == PHASE_PROXY && now_ms() >= link->proxy_until) {
      refuse_header(link); // no complete header in time
    } else if (link->phase == PHASE_RUNNING) {
      (void)gnio_conn_tick(link->conn);
    }
  }
  if (link->phase == PHASE_TELLING) {
    tell_step(link);
  }
  link_exit(link);
}

/* ---- Stop ------------------------------------------------------------------- */

void gnio_link_stop(GNIO_Link * link) {
  link_enter(link);
  if (link->phase == PHASE_PROXY) {
    gnio_server_count(link->server,
        &link->server->counts.refused_stopping);
    link_close(link, true);
  } else if (link->phase == PHASE_RUNNING && !link->stop_told) {
    link->stop_told = true;
    if (gnio_conn_tls_handshaking(link->conn)) {
      // Nothing is in hand to finish: a handshake, or a revocation
      // suspension, is cut short at once.
      (void)gnio_conn_close(link->conn, GNIO_END_STOPPED);
    } else if (link->handler.on_stop
        && gnio_conn_end_reason(link->conn) == GNIO_END_OPEN) {
      link->handler.on_stop(link->conn, link->conn_ctx);
    }
  } else if (link->phase == PHASE_TELLING) {
    link_close(link, !link->fin);
  }
  link_exit(link);
}

void gnio_link_end(GNIO_Link * link) {
  link_enter(link);
  if (link->phase == PHASE_RUNNING) {
    gnio_server_count(link->server,
        &link->server->counts.stopped_at_deadline);
    (void)gnio_conn_close(link->conn, GNIO_END_STOPPED);
  } else if (link->phase == PHASE_PROXY) {
    link_close(link, true);
  }
  link_exit(link);
}
