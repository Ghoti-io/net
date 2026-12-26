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

#include <ghoti.io/security/secret.h>
#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/server.h>

#include "conn_internal.h"
#include "../tls/tls_internal.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/tls/tls.h>
#include <stddef.h>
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
  bool secret_out; // gnio_conn_set_secret_output()
  size_t out_start;
  size_t out_len;

  bool started;
  bool ended;        // no more I/O; buffers emptied, transport closed
  bool keeps;        // what is held outlives both sides' close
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
  // A staged close that sends no close_notify (gnio_conn_close_truncated()),
  // and the time by which its FIN must be out.
  bool truncating;
  uint64_t send_until;

  uint64_t deadline; // monotonic ms, or GNIO_NEVER
  unsigned fired;    // timers fired in this outermost call (1 << GNIO_Timeout)
  Tracker rd;
  Tracker wr;

  unsigned depth;    // calls into this connection in progress
  bool destroy_pending;
  // A protocol of net's own that buffers says whether it holds bytes.
  bool (*buffered)(const void * ctx);
  const void * buffered_ctx;

  // Set by the driver that owns the connection (a listener's): told when
  // the next wakeup may have moved, and gnio_conn_destroy() is a close.
  GNIO_ConnDriver driver;
  bool driven;
  // The driver's loop, kept when the driver lets go: a dialed connection's
  // does at its transport's close, before the connection's end is told.
  GCU_Loop * loop;

  // TLS (gnio_conn_start_tls()). In TLS mode `hold` holds ciphertext read
  // from the transport and not yet taken by tls (cin bytes), `pbuf` receives
  // the plaintext tls gives back, and `out` holds plaintext the protocol
  // wrote that tls has not yet sealed, after the first raw_len bytes, which
  // were queued before an upgrade and go out as they are, ahead of every TLS
  // byte. `held` and `phold` are plaintext: what was drained from tls when
  // the peer closed while the protocol had paused reading.
  GNIO_TlsCtx * tls_ctx; // the context held, released at the end
  GTLS_Conn * tls;
  bool tls_on;           // gnio_conn_start_tls() took the connection
  bool tls_implicit;     // started at gnio_conn_start_tls(): on_open waits
  bool tls_ready;        // the handshake completed and was reported
  bool tls_failed;       // tls failed the connection
  size_t raw_len;
  size_t cin;
  uint8_t * pbuf;
  uint8_t * phold;
  size_t phold_cap;
  bool t_eof;            // the transport reported the end of its stream
  bool t_eof_done;       // ... and tls was told (gtls_conn_stream_eof())
  bool truncated;        // ... without a close_notify
  bool hangup_told;      // on_hangup made for the drained plaintext
  bool notify_sent;      // gtls_conn_close() accepted the close_notify
  bool suspended;        // a revocation suspension is open
  bool susp_connected;   // ... begun after the handshake (a post-handshake
                         // authentication's check): the connection is
                         // connected, and only its identity waits
  bool pha_pending;      // gnio_conn_tls_request_client_auth() was accepted
                         // and the outcome has not been told
  size_t sessions_seen;  // tls's count of sessions, as far as told
  uint32_t renegotiations; // tls's count of attempts, as last seen
  GNIO_TlsFetcher fetcher;
  bool has_fetcher;
  GNIO_HandshakeCounter counter;
  bool hs_counted;       // counter.begin() succeeded, end() not yet called
  uint64_t hs_deadline;  // monotonic ms; GNIO_NEVER once the handshake ends
  bool hs_armed_now;     // armed in this outermost call: not due before the next

  // Whose counts and end hook, and who it is with: copied here, since the
  // connection may end after its server or dialer has let go.
  GNIO_ConnObserver observer;
  uint64_t bytes_in;
  uint64_t bytes_out;
  uint64_t ended_ms; // when the end was finalized, for the age
  bool hs_pending;       // a handshake counted as started and not yet settled
  bool in_timer;         // on_timeout, or the default end, is running
  GNIO_Timeout timer;    // the timer of `in_timer` or `timed_out`
  bool timed_out;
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
  case GNIO_END_TLS_FAILED:
    return "TLS failed";
  case GNIO_END_TLS_TRUNCATED:
    return "TLS stream truncated";
  case GNIO_END_TLS_INJECTED:
    return "plaintext past the TLS upgrade";
  case GNIO_END_HANDSHAKE_DEADLINE:
    return "TLS handshake deadline passed";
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

/* Count one of the observer's counts, when there is one keeping them. */
static void count(GNIO_Conn * c, size_t offset, uint64_t n) {
  if (c->observer.counters) {
    gnio_counter_add(
        (GNIO_Counter *)(void *)((char *)c->observer.counters + offset), n);
  }
}

#define COUNT(c, field, n) count((c), offsetof(GNIO_ConnCounters, field), (n))

/* The transport's read and write, counting the bytes that move. */
static GNIO_IoStatus read_bytes(GNIO_Conn * c, uint8_t * buf, size_t cap,
    size_t * n) {
  GNIO_IoStatus st = c->transport.read(c->transport.ctx, buf, cap, n);
  if (st == GNIO_IO_OK && *n <= cap) {
    c->bytes_in += *n;
    COUNT(c, bytes_in, *n);
  }
  return st;
}

static GNIO_IoStatus write_bytes(GNIO_Conn * c, const uint8_t * data,
    size_t len, size_t * n) {
  GNIO_IoStatus st = c->transport.write(c->transport.ctx, data, len, n);
  if (st == GNIO_IO_OK && *n <= len) {
    c->bytes_out += *n;
    COUNT(c, bytes_out, *n);
  }
  return st;
}

/* Bytes the transport took and has not passed on yet. */
static size_t unsent(const GNIO_Conn * c) {
  // An ended connection has closed its transport and asks it nothing more.
  return !c->ended && c->transport.unsent
      ? c->transport.unsent(c->transport.ctx)
      : 0;
}

/* Bytes (and the FIN) the transport passed on that the peer has not yet
 * acknowledged; 0 when it has acknowledged all, or the transport cannot
 * tell. */
static size_t unacked(const GNIO_Conn * c) {
  return !c->ended && c->transport.unacked
      ? c->transport.unacked(c->transport.ctx)
      : 0;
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

/* The ciphertext tls holds that the transport has not taken. */
static size_t tls_out(const GNIO_Conn * c) {
  if (!c->tls) {
    return 0;
  }
  const unsigned char * p = NULL;
  size_t n = 0;
  // Only reads the output: gtls_conn_stream_output() turns queued handshake
  // messages into records, which changes no count the caller sees. That can
  // allocate, and fail; tls then fails the connection, and the next flush
  // ends it (tls_failed_quietly), since a read of a count is not the place
  // to call the protocol back.
  if (gtls_conn_stream_output(c->tls, &p, &n) != GTLS_OK) {
    return 0;
  }
  return n;
}

static bool output_waiting(const GNIO_Conn * c) {
  return c->out_len > 0 || tls_out(c) > 0 || unsent(c) > 0;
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

/* The output buffer, whole: what was drained from it may still be in it. */
static void out_free(GNIO_Conn * c) {
  if (c->secret_out && c->out) {
    (void)gsec_wipe(c->out, c->out_alloc);
  }
  conn_free(c, c->out);
}

/* The transport or tls has taken @p n bytes from the front of the queue. */
static void out_taken(GNIO_Conn * c, size_t n) {
  if (c->secret_out) {
    (void)gsec_wipe(c->out + c->out_start, n);
  }
  c->out_start += n;
  c->out_len -= n;
}

/* The handshake is over, however it ended: give its place back. */
static void hs_release(GNIO_Conn * c) {
  c->hs_deadline = GNIO_NEVER;
  if (c->hs_counted) {
    c->hs_counted = false;
    if (c->counter.end) {
      c->counter.end(c->counter.ctx);
    }
  }
}

/* End the connection; @p handshake_cut says a TLS handshake is cut short,
 * which closes with a FIN and no alert when no plaintext is left unsent. */
static void end_conn_as(GNIO_Conn * c, GNIO_EndReason reason,
    bool handshake_cut);

static void end_conn(GNIO_Conn * c, GNIO_EndReason reason) {
  end_conn_as(c, reason, reason == GNIO_END_HANDSHAKE_DEADLINE);
}

/* Early data tls holds and the protocol has not had: the peer's bytes, so
 * they count as held and keep a close from being orderly. A staged close
 * discards them, as it does what is held here. */
static size_t early_unread(const GNIO_Conn * c) {
  return c->tls && !c->lingering ? gtls_conn_early_pending(c->tls) : 0;
}

static void end_conn_as(GNIO_Conn * c, GNIO_EndReason reason,
    bool handshake_cut) {
  if (c->ended) {
    return;
  }
  // Orderly only when the peer was told the stream is complete and it is:
  // the FIN went out after every queued byte, and no byte the peer sent is
  // being thrown away unread. Anything else is an abort, so that a peer never
  // takes a truncated stream for a whole one (RFC 9293, sections 3.6 and
  // 3.6.1).
  bool orderly = c->write_shut && c->out_len == 0 && c->held == 0
      && early_unread(c) == 0 && reason != GNIO_END_RESET && reason != GNIO_END_IO
      && reason != GNIO_END_LINGER_LIMIT && reason != GNIO_END_STOPPED
      && reason != GNIO_END_TLS_INJECTED;
  // A handshake cut short (its deadline, or a staged close during it)
  // closes with a FIN and no alert: there is no reliable record to send,
  // and nothing the peer could take for complete data was cut short (no
  // plaintext has crossed under TLS yet). Plaintext queued before an
  // upgrade and not yet sent would be: that is an abort.
  if (handshake_cut && c->raw_len == 0) {
    orderly = true;
  }
  if (c->in_timer
      || (reason >= GNIO_END_DEADLINE && reason <= GNIO_END_WRITE_RATE)) {
    if (!c->in_timer) {
      c->timer = (GNIO_Timeout)(reason - GNIO_END_DEADLINE);
    }
    c->timed_out = true;
  }
  if (c->started) {
    COUNT(c, ends[reason], 1);
  }
  if (c->hs_pending) {
    // Ended before the handshake did.
    c->hs_pending = false;
    if (reason == GNIO_END_HANDSHAKE_DEADLINE) {
      COUNT(c, handshakes_timed_out, 1);
    } else {
      COUNT(c, handshakes_failed, 1);
    }
  }
  hs_release(c);
  c->ended = true;
  c->reason = reason;
  c->held = 0;
  c->out_len = 0;
  c->out_start = 0;
  c->transport.close(c->transport.ctx, !orderly);
}

static void tls_free(GNIO_Conn * c) {
  if (c->tls) {
    gtls_conn_free(c->tls);
    c->tls = NULL;
  }
  if (c->tls_ctx) {
    GNIO_TlsCtx * t = c->tls_ctx;
    c->tls_ctx = NULL;
    gnio_tls_ctx_release(t);
  }
}

/* What the end hook is told: nothing that was carried. */
static void end_report(const GNIO_Conn * c, GNIO_EndReport * r) {
  memset(r, 0, sizeof *r);
  r->reason = c->reason;
  r->timed_out = c->timed_out;
  r->timer = c->timer;
  r->tls_failure = c->tls ? gtls_conn_failure(c->tls) : GTLS_OK;
  r->tls_alert = c->tls ? gtls_conn_alert(c->tls) : 0;
  r->bytes_in = c->bytes_in;
  r->bytes_out = c->bytes_out;
  r->duration_ms = gnio_conn_age_ms(c);
  r->peer = c->observer.info.peer;
  r->local = c->observer.info.local;
  r->dialed = c->observer.dialed;
  r->listener = c->observer.info.listener_name;
}

static void finalize(GNIO_Conn * c) {
  if (!c->ended || c->end_reported) {
    return;
  }
  c->end_reported = true;
  // Stamped before anything is told of the end, so that the age read inside
  // on_end, or after it, is the report's.
  c->ended_ms = now_ms(c);
  conn_free(c, c->hold);
  c->hold = NULL;
  out_free(c);
  c->out = NULL;
  c->out_alloc = 0;
  conn_free(c, c->pbuf);
  c->pbuf = NULL;
  conn_free(c, c->phold);
  c->phold = NULL;
  c->phold_cap = 0;
  // A fetcher still working on a suspension is told before the protocol
  // learns of the end, once; after it returns it touches neither object.
  if (c->suspended) {
    c->suspended = false;
    if (c->fetcher.cancel) {
      c->fetcher.cancel(c->fetcher.ctx, c, c->tls);
    }
  }
  // The report is made before on_end, while the tls connection is there.
  bool report_it = c->started && c->observer.hook.fn;
  GNIO_EndReport report;
  if (report_it) {
    end_report(c, &report);
  }
  // A connection never started has told the protocol nothing, so it is not
  // told of the end either: destroying or closing it only releases it.
  if (c->started && c->h.on_end) {
    c->h.on_end(c, c->ctx, c->reason);
  }
  if (report_it) {
    c->observer.hook.fn(c->observer.hook.user, &report);
  }
  // The accessors' pointers are into the tls connection, valid until on_end
  // returns; the context goes back after the connection that used it.
  tls_free(c);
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
          || (c->eof_pending && ((c->paused && !c->keeps) || c->lingering)))) {
    end_conn(c, GNIO_END_CLOSED);
  }
}

/* A timer fired: the protocol decides, or with no on_timeout the connection
 * ends with the matching reason. */
static void fire(GNIO_Conn * c, GNIO_Timeout which) {
  c->in_timer = true;
  c->timer = which;
  if (c->h.on_timeout) {
    c->h.on_timeout(c, c->ctx, which);
  } else {
    end_conn(c, (GNIO_EndReason)(GNIO_END_DEADLINE + (int)which));
  }
  c->in_timer = false;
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
  // The handshake's bound is the connection's own too, and runs through a
  // revocation suspension. One armed in this outermost call is due at the
  // next, never inside the call that armed it.
  if (c->tls && !c->tls_ready && !c->hs_armed_now && now >= c->hs_deadline) {
    end_conn(c, GNIO_END_HANDSHAKE_DEADLINE);
    return true;
  }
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
  // So is the truncated close's bound on the sending, which holds whatever
  // the protocol armed, or did not.
  if (c->truncating && !c->write_shut && now >= c->send_until) {
    end_conn(c, GNIO_END_DEADLINE);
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

static int64_t unix_now(const GNIO_Conn * c) {
  return c->clock.unix_s(c->clock.ctx);
}

/*
 * What `tls` forbids while a revocation suspension is open is counted if it
 * is ever called, so that a harness can show that it never is.
 */
static GCU_Atomic_Size forbidden_calls;

size_t gnio_conn_tls_forbidden_calls(void) {
  return gcu_atomic_size_load(&forbidden_calls);
}

/*
 * A handshake held for revocation evidence: what tls forbids is forbidden
 * only then. A suspension begun after the handshake leaves the connection
 * connected: records are read and processed, application data flows, and
 * the connection may be closed, so nothing is forbidden.
 */
static bool hs_suspended(const GNIO_Conn * c) {
  return c->suspended && !c->susp_connected;
}

static GTLS_Result tls_close(GNIO_Conn * c) {
  if (hs_suspended(c)) {
    gcu_atomic_size_fetch_add(&forbidden_calls, 1);
  }
  return gtls_conn_close(c->tls);
}

static GTLS_Result tls_stream_eof(GNIO_Conn * c) {
  if (hs_suspended(c)) {
    gcu_atomic_size_fetch_add(&forbidden_calls, 1);
  }
  return gtls_conn_stream_eof(c->tls);
}

/*
 * A post-handshake authentication asked for through
 * gnio_conn_tls_request_client_auth() whose outcome tls now reports is told
 * to the protocol, once. Returns the status told, or
 * GTLS_CLIENT_AUTH_PENDING when nothing was (none asked for, not decided,
 * or the connection has ended).
 */
static GTLS_ClientAuthStatus pha_notify(GNIO_Conn * c) {
  if (!c->pha_pending || !c->tls || c->ended) {
    return GTLS_CLIENT_AUTH_PENDING;
  }
  GTLS_ClientAuthStatus st = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  if (gtls_conn_client_auth(c->tls, &st, NULL) != GTLS_OK
      || st == GTLS_CLIENT_AUTH_PENDING) {
    return GTLS_CLIENT_AUTH_PENDING;
  }
  c->pha_pending = false;
  if (c->h.on_tls_client_auth) {
    c->h.on_tls_client_auth(c, c->ctx, st);
  }
  return st;
}

/*
 * tls failed the connection. It ends here and now for the protocol; a driver
 * with a socket goes on without it, to send the alert and the FIN and to
 * discard what the peer still sends, so that no reset destroys them on their
 * way. Any other transport is given the alert if it takes it now, and then
 * the FIN. Plaintext not yet sealed is dropped: the alert tells the peer the
 * stream did not end cleanly.
 */
static void tls_fail(GNIO_Conn * c, GTLS_Result r) {
  if (c->ended) {
    return;
  }
  // A refusal of the certificate a post-handshake request asked for is told
  // before the connection ends, which is the last thing the protocol hears.
  if (c->pha_pending) {
    (void)pha_notify(c);
    if (c->ended) {
      return;
    }
  }
  // GTLS_ERR_FAILED is a later call on a connection tls had already failed:
  // the reason is the one that failed it.
  if (r == GTLS_ERR_FAILED && gtls_conn_failure(c->tls) != GTLS_OK) {
    r = gtls_conn_failure(c->tls);
  }
  c->tls_failed = true;
  hs_release(c);
  c->out_len = c->raw_len;
  const unsigned char * p = NULL;
  size_t len = 0;
  bool sent = c->raw_len == 0;
  while (sent && c->may_write) {
    if (gtls_conn_stream_output(c->tls, &p, &len) != GTLS_OK) {
      len = 0; // nothing more to take
    }
    if (len == 0) {
      break;
    }
    size_t n = 0;
    GNIO_IoStatus st = write_bytes(c, p, len, &n);
    if (st != GNIO_IO_OK || n == 0 || n > len) {
      sent = false;
      break;
    }
    (void)gtls_conn_stream_consume(c->tls, n);
  }
  if (gtls_conn_stream_output(c->tls, &p, &len) != GTLS_OK) {
    len = 0;
  }
  // Only where there is an alert: a peer that failed TLS itself, and said so
  // with its own, is told nothing. Not for want of memory, which going on
  // would hold, nor with plaintext from before an upgrade unsent, which the
  // alert cannot follow.
  const size_t rest = c->write_shut ? 0 : len; // nothing follows a FIN
  if (gtls_conn_alert(c->tls) != GTLS_ALERT_NONE && c->raw_len == 0
      && r != GTLS_ERR_OOM && c->driven && c->driver.tell_failure
      && c->driver.tell_failure(c->driver.ctx, p, rest)) {
    c->bytes_out += rest;
    COUNT(c, bytes_out, rest);
  } else if (sent && len == 0 && !c->write_shut
      && c->transport.shutdown_write(c->transport.ctx) == GNIO_IO_OK) {
    c->write_shut = true;
    c->out_len = 0;
  }
  // tls's own allocation failing is the connection's want of memory.
  end_conn(c, r == GTLS_ERR_OOM ? GNIO_END_OOM : GNIO_END_TLS_FAILED);
}

/*
 * Seal the protocol's plaintext into records, and once it is all sealed and
 * the protocol has asked to close, queue the close_notify (RFC 8446 section
 * 6.1). Not while a suspension is open, when tls refuses the close.
 *
 * Plaintext is sealed only once the transport has taken every record before
 * it: while the peer is slow, writes gather here, counted byte for byte
 * against the output bound, and go out as full records, rather than each
 * small write becoming a record of its own whose overhead the bound would
 * count as if it were data.
 */
static bool tls_seal(GNIO_Conn * c) {
  if (c->tls_failed || !c->tls_ready) {
    return false;
  }
  bool progressed = false;
  if (c->out_len > 0 && !c->notify_sent && tls_out(c) == 0) {
    size_t w = 0;
    GTLS_Result r = gtls_conn_write(c->tls, c->out + c->out_start, c->out_len,
        &w);
    if (w > c->out_len) {
      w = c->out_len;
    }
    if (w > 0) {
      out_taken(c, w);
      if (c->out_len == 0) {
        c->out_start = 0;
      }
      progressed = true;
    }
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
  }
  // A suspension of the handshake (tls_ready is false through it) makes a
  // shutdown asked for then wait for the guard above, not here; one begun
  // after the handshake leaves the connection connected, and tls takes the
  // close.
  if (c->shut_requested && c->out_len == 0 && !c->notify_sent
      && !c->truncating) {
    GTLS_Result r = tls_close(c);
    if (r == GTLS_OK) {
      c->notify_sent = true;
      progressed = true;
    } else if (r != GTLS_ERR_LIMIT) {
      tls_fail(c, r);
      return true;
    }
    // GTLS_ERR_LIMIT: no room for the alert yet. It is asked for again once
    // the transport has taken output, never dropped.
  }
  return progressed;
}

/*
 * tls failed the connection in a call whose result was not the place to act
 * on it (a read of its output length, which may turn queued handshake
 * messages into records and so allocate): end it now, rather than leave it
 * to a deadline.
 */
static bool tls_failed_quietly(GNIO_Conn * c) {
  if (c->tls && !c->tls_failed && !c->ended && gtls_conn_is_failed(c->tls)) {
    tls_fail(c, gtls_conn_failure(c->tls));
    return true;
  }
  return false;
}

static bool flush(GNIO_Conn * c) {
  bool progressed = false;
  for (;;) {
    if (c->ended || tls_failed_quietly(c)) {
      return true;
    }
    if (c->tls && c->raw_len == 0 && tls_seal(c)) {
      progressed = true;
      if (c->ended) {
        return true;
      }
    }
    if (!c->may_write) {
      break;
    }
    const uint8_t * p;
    size_t len = 0;
    bool from_tls = c->tls && c->raw_len == 0;
    if (from_tls) {
      const unsigned char * q = NULL;
      GTLS_Result r = gtls_conn_stream_output(c->tls, &q, &len);
      if (r != GTLS_OK) {
        tls_fail(c, r);
        return true;
      }
      p = q;
    } else {
      // Plaintext, or what was queued before an upgrade: it goes out as it
      // is, ahead of every TLS byte.
      // Nothing has been queued yet: there is no buffer to point into.
      p = c->out == NULL ? NULL : c->out + c->out_start;
      len = c->tls ? c->raw_len : c->out_len;
    }
    if (len == 0) {
      break;
    }
    size_t n = 0;
    GNIO_IoStatus st = write_bytes(c, p, len, &n);
    if (st == GNIO_IO_WOULD_BLOCK) {
      c->may_write = false;
      break;
    }
    if (st != GNIO_IO_OK || n == 0 || n > len) {
      end_for(c, st == GNIO_IO_OK ? GNIO_IO_ERROR : st);
      return true;
    }
    tracker_bytes(&c->wr, now_ms(c), n);
    if (from_tls) {
      (void)gtls_conn_stream_consume(c->tls, n);
    } else {
      out_taken(c, n);
      if (c->tls) {
        c->raw_len -= n;
      }
      if (c->out_len == 0) {
        c->out_start = 0;
      }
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
  // During a TLS handshake (plaintext queued before an upgrade has just
  // gone) nothing can be written, so the drain waits for its end: the one
  // on_drain comes once the handshake has completed.
  if (c->drain_due && !(c->tls && !c->tls_ready)) {
    c->drain_due = false;
    if (c->h.on_drain) {
      c->h.on_drain(c, c->ctx);
    }
    return true;
  }
  // Over TLS the FIN follows the close_notify, except in a truncated close,
  // which sends none: the FIN then follows the last record.
  if (c->shut_requested && !c->write_shut
      && (!c->tls || c->notify_sent || (c->truncating && c->out_len == 0))) {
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
    st = read_bytes(c, c->hold, c->hold_cap, &n);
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
    st = read_bytes(c, c->hold + c->held, space, &n);
    if (st == GNIO_IO_OK && n > 0 && n <= space) {
      c->held += n;
      return true;
    }
  } else {
    st = read_bytes(c, c->hold, c->hold_cap, &n);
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

/* Make room in phold for at least one more byte. */
static bool phold_grow(GNIO_Conn * c) {
  size_t cap = c->phold_cap ? c->phold_cap : c->hold_cap;
  if (c->phold_cap) {
    cap = cap > SIZE_MAX / 2 ? SIZE_MAX : cap * 2;
  }
  uint8_t * grown = c->alloc->realloc_fn(c->alloc->ctx, c->phold, cap);
  if (!grown) {
    return false;
  }
  c->phold = grown;
  c->phold_cap = cap;
  return true;
}

/*
 * The peer asked to renegotiate since the last look. Only after the handshake
 * has been reported, so that an attempt behind the peer's Finished follows
 * on_open. True when the protocol was told, and may have changed anything.
 */
static bool tls_renegotiated(GNIO_Conn * c) {
  if (!c->tls_ready) {
    return false;
  }
  uint32_t n = gtls_conn_renegotiation_attempts(c->tls);
  if (n == c->renegotiations) {
    return false;
  }
  c->renegotiations = n;
  if (!c->h.on_tls_renegotiation) {
    return false;
  }
  c->h.on_tls_renegotiation(c, c->ctx);
  return true;
}

/*
 * The next session the server gave and the protocol has not heard of. After
 * the handshake has been reported, like the outcomes above, so that a session
 * TLS 1.2 gives in its handshake follows on_open. True when one was told, and
 * the protocol may have changed anything.
 */
static bool tls_session(GNIO_Conn * c) {
  if (!c->tls_ready || !c->h.on_tls_session
      || gtls_conn_session_count(c->tls) <= c->sessions_seen) {
    return false;
  }
  GNIO_TlsSession * s =
      gnio_tls_session_make(c->tls_ctx, c->tls, c->sessions_seen++);
  if (s) {
    c->h.on_tls_session(c, c->ctx, s);
  }
  return true;
}

/*
 * The transport's stream has ended and tls has taken every byte read. Every
 * plaintext byte tls holds is read out first, into phold (`held`), and only
 * then is tls told: a failed connection discards what it held. A
 * close_notify makes it the end of data; its absence makes it a truncated
 * stream, which never reaches the protocol as a complete one (RFC 8446
 * section 6.1). While a suspension is open, or before the handshake has
 * completed, nothing has been delivered and tls is not told at all.
 */
static bool tls_peer_eof(GNIO_Conn * c) {
  c->t_eof_done = true;
  if (hs_suspended(c) || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);
    return true;
  }
  for (;;) {
    if (c->held == c->phold_cap && !phold_grow(c)) {
      end_conn(c, GNIO_END_OOM);
      return true;
    }
    size_t n = 0;
    GTLS_Result r = gtls_conn_read(c->tls, c->phold + c->held,
        c->phold_cap - c->held, &n);
    if (r == GTLS_OK && n > 0 && n <= c->phold_cap - c->held) {
      c->held += n;
      continue;
    }
    if (r != GTLS_OK && r != GTLS_ERR_CLOSED) {
      tls_fail(c, r);
      return true;
    }
    // tls holds no more plaintext: ciphertext it could not take while its
    // buffer was full goes in now.
    size_t k = 0;
    if (c->cin > 0) {
      r = gtls_conn_stream_feed(c->tls, c->hold, c->cin, unix_now(c), &k);
      if (k > c->cin) {
        k = c->cin;
      }
      memmove(c->hold, c->hold + k, c->cin - k);
      c->cin -= k;
      if (r != GTLS_OK) {
        tls_fail(c, r);
        return true;
      }
    }
    if (k == 0) {
      break;
    }
  }
  if (gtls_conn_peer_closed(c->tls)) {
    GTLS_Result r = tls_stream_eof(c);
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
    c->eof_pending = true;
  } else {
    // Cut short. tls is not told: it would fail the connection, and the
    // protocol's reply to bytes it has yet to read could not be sealed. It
    // ends with GNIO_END_TLS_TRUNCATED once those bytes are delivered and
    // what the protocol wrote has been sealed and sent.
    c->truncated = true;
  }
  if (c->paused && !c->lingering && c->h.on_hangup) {
    c->h.on_hangup(c, c->ctx, c->held + early_unread(c));
  }
  check_finish(c);
  return true;
}

/*
 * Early data tls has accepted, to the protocol: one piece, ahead of every
 * ordinary byte. It goes to on_early_data as it arrives, in the handshake or
 * after it; without that member it waits for the handshake and goes to
 * on_data, after on_open. True when something was delivered, and the protocol
 * may have changed anything.
 */
static bool tls_early(GNIO_Conn * c) {
  if (!c->tls || c->paused || c->lingering || c->tls_failed || hs_suspended(c)
      || (!c->h.on_early_data && !c->tls_ready)
      || gtls_conn_early_pending(c->tls) == 0) {
    return false;
  }
  size_t n = 0;
  GTLS_Result r = gtls_conn_read_early(c->tls, c->pbuf, c->hold_cap, &n);
  if (r != GTLS_OK) {
    tls_fail(c, r);
    return true;
  }
  tracker_bytes(&c->rd, now_ms(c), n);
  if (c->h.on_early_data) {
    c->h.on_early_data(c, c->ctx, c->pbuf, n);
  } else {
    c->h.on_data(c, c->ctx, c->pbuf, n);
  }
  return true;
}

/*
 * Reading over TLS. Until the handshake completes the transport is read and
 * tls fed whatever the protocol's pause, so that the handshake makes
 * progress under backpressure; plaintext that arrives meanwhile waits in
 * tls. After it, the pause applies: plaintext is not read, and tls stops
 * taking ciphertext once its application buffer is full, which leaves the
 * rest in `hold` (the holding read, now of ciphertext). Bytes keep being fed
 * while a revocation suspension is open; tls holds them.
 */
static bool tls_in(GNIO_Conn * c) {
  if (!c->suspended) {
    const GTLS_RevocationWant * w = NULL;
    size_t wants = 0;
    (void)gtls_conn_revocation_wanted(c->tls, &w, &wants);
    if (wants > 0) {
      c->suspended = true;
      c->susp_connected = c->tls_ready;
      if (c->fetcher.start) {
        c->fetcher.start(c->fetcher.ctx, c, c->tls);
      }
      return true;
    }
  }
  if (!c->tls_ready && gtls_conn_is_connected(c->tls)) {
    c->tls_ready = true;
    hs_release(c);
    if (c->hs_pending) {
      c->hs_pending = false;
      COUNT(c, handshakes_completed, 1);
    }
    if (c->tls_implicit) {
      if (c->h.on_open) {
        c->h.on_open(c, c->ctx);
      }
    } else if (c->h.on_tls_ready) {
      c->h.on_tls_ready(c, c->ctx);
    }
    return true;
  }
  // Discarding, in a staged close, once nothing needs tls to read on.
  bool discarding = c->lingering && c->tls_ready && !hs_suspended(c);
  if (c->tls_ready && !c->paused && !discarding && !c->eof_pending
      && !c->read_eof && !c->truncated) {
    size_t n = 0;
    GTLS_Result r = gtls_conn_read(c->tls, c->pbuf, c->hold_cap, &n);
    if (r == GTLS_OK && n > 0 && n <= c->hold_cap) {
      tracker_bytes(&c->rd, now_ms(c), n);
      c->h.on_data(c, c->ctx, c->pbuf, n);
      return true;
    }
    if (r == GTLS_ERR_CLOSED) {
      // The peer's close_notify, after everything it sent before.
      c->eof_pending = true;
      return true;
    }
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
  }
  // A post-handshake authentication is pending and the protocol has paused
  // reading: the client's answer may sit behind more plaintext than tls
  // will hold, so tls's plaintext moves into `phold`, which the protocol is
  // given when it resumes, up to the holding read's bound. Past it the
  // answer waits for the protocol, or for its own clock: the one thing that
  // bounds what a client may send ahead of it.
  if (c->pha_pending && c->tls_ready && c->paused && !discarding
      && !c->eof_pending && !c->read_eof && !c->truncated
      && c->held < c->hold_cap) {
    if (c->phold_cap == 0 && !phold_grow(c)) {
      end_conn(c, GNIO_END_OOM);
      return true;
    }
    size_t room = c->hold_cap - c->held;
    if (room > c->phold_cap - c->held) {
      room = c->phold_cap - c->held;
    }
    size_t n = 0;
    GTLS_Result r = gtls_conn_read(c->tls, c->phold + c->held, room, &n);
    if (r == GTLS_OK && n > 0 && n <= room) {
      c->held += n;
      return true;
    }
    if (r == GTLS_ERR_CLOSED) {
      c->eof_pending = true;
      return true;
    }
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
  }
  if (c->cin > 0 && !discarding) {
    size_t k = 0;
    GTLS_Result r = gtls_conn_stream_feed(c->tls, c->hold, c->cin,
        unix_now(c), &k);
    if (k > c->cin) {
      k = c->cin;
    }
    if (k > 0) {
      memmove(c->hold, c->hold + k, c->cin - k);
      c->cin -= k;
    }
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
    if (k > 0) {
      return true;
    }
  }
  if (c->may_read && !c->t_eof && !c->eof_pending && !c->read_eof) {
    size_t n = 0;
    GNIO_IoStatus st;
    if (discarding) {
      c->cin = 0;
      st = read_bytes(c, c->hold, c->hold_cap, &n);
      if (st == GNIO_IO_OK && n > 0 && n <= c->hold_cap) {
        c->linger_seen = sat_add(c->linger_seen, n);
        if (c->linger_seen > c->linger_bytes) {
          end_conn(c, GNIO_END_LINGER_LIMIT);
        }
        return true;
      }
    } else if (c->cin < c->hold_cap) {
      size_t space = c->hold_cap - c->cin;
      st = read_bytes(c, c->hold + c->cin, space, &n);
      if (st == GNIO_IO_OK && n > 0 && n <= space) {
        c->cin += n;
        return true;
      }
    } else {
      return false;
    }
    switch (st) {
    case GNIO_IO_WOULD_BLOCK:
      c->may_read = false;
      break;
    case GNIO_IO_EOF:
      if (discarding) {
        c->eof_pending = true;
        check_finish(c);
      } else {
        c->t_eof = true;
      }
      return true;
    case GNIO_IO_OK:
      end_conn(c, GNIO_END_IO);
      return true;
    default:
      end_for(c, st);
      return true;
    }
  }
  // The end of the stream, once tls has had every byte - or, while the
  // protocol has paused reading, at once: the plaintext is drained to make
  // room for the rest, so that the protocol learns of the close.
  if (c->t_eof && !c->t_eof_done && (c->cin == 0 || c->paused)) {
    return tls_peer_eof(c);
  }
  return false;
}

static void pump(GNIO_Conn * c) {
  while (!c->ended) {
    bool progressed = flush(c);
    if (c->ended || tls_failed_quietly(c)) {
      break;
    }
    // Ahead of every delivery: nothing the same read brought comes first.
    if (tls_renegotiated(c)) {
      continue;
    }
    // So is the outcome of a post-handshake authentication: what follows the
    // client's answer is read and delivered after the protocol has heard it.
    if (c->pha_pending) {
      GTLS_ClientAuthStatus st = pha_notify(c);
      // Never a refusal: tls reports one only of a connection it has failed,
      // which tls_failed_quietly() above has ended, telling the protocol.
      if (st != GTLS_CLIENT_AUTH_PENDING) {
        continue;
      }
    }
    // A session is told ahead of the data: a protocol that closes when it has
    // its answer would otherwise never hear of one that came with it.
    if (tls_session(c)) {
      continue;
    }
    // Early data was sent before anything else the peer sent.
    if (tls_early(c)) {
      continue;
    }
    if (!c->paused && c->held > 0) {
      size_t n = c->held;
      c->held = 0;
      c->h.on_data(c, c->ctx, c->tls ? c->phold : c->hold, n);
      continue;
    }
    if (c->truncated && c->held == 0 && early_unread(c) == 0
        && !output_waiting(c)) {
      // Every byte has been delivered and every reply sent; the stream was
      // cut short, and the protocol never hears it ended cleanly.
      end_conn(c, GNIO_END_TLS_TRUNCATED);
      break;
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
    if (c->tls ? tls_in(c) : (c->may_read && read_once(c))) {
      continue;
    }
    if (!progressed) {
      break;
    }
  }
}

static void free_conn(GNIO_Conn * c) {
  conn_free(c, c->hold);
  out_free(c);
  conn_free(c, c->pbuf);
  conn_free(c, c->phold);
  tls_free(c);
  const GNIO_Allocator * alloc = c->alloc;
  void (*release)(void *) = c->observer.release;
  void * owner = c->observer.owner;
  alloc->free_fn(alloc->ctx, c);
  // After the connection's memory: its owner may hold the allocator.
  if (release) {
    release(owner);
  }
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
    c->hs_armed_now = false;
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
  if (c->driven && !c->driver.caller_owns) {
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
  if (!c->observer.since_ms) {
    c->observer.since_ms = now_ms(c);
  }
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

void gnio_conn_set_secret_output(GNIO_Conn * c) {
  c->secret_out = true;
}

bool gnio_conn_output_is_secret(const GNIO_Conn * c) {
  return c->secret_out;
}

GNIO_Result gnio_conn_write(GNIO_Conn * c, const uint8_t * data, size_t len) {
  if (!c || (!data && len > 0)) {
    return GNIO_ERR_INVALID;
  }
  if (!c->started || c->ended || c->shut_requested) {
    return GNIO_ERR_INVALID;
  }
  // Over TLS no plaintext is taken before the handshake has completed:
  // well-formed, declined now, and taken once on_tls_ready (or on_open)
  // has come.
  if (c->tls && !c->tls_ready) {
    return GNIO_ERR_REFUSED;
  }
  if (len == 0) {
    return GNIO_OK;
  }
  // The output bound, over plaintext queued and ciphertext not yet taken by
  // the transport: refused whole, never truncated.
  size_t buffered = c->out_len + tls_out(c);
  if (buffered > c->out_max || len > c->out_max - buffered) {
    return GNIO_ERR_LIMIT;
  }
  size_t need = c->out_len + len;
  if (c->out_start + need > c->out_alloc) {
    if (c->out_start > 0) {
      memmove(c->out, c->out + c->out_start, c->out_len);
      if (c->secret_out) {
        // What moved is left behind it as well.
        (void)gsec_wipe(c->out + c->out_len, c->out_start);
      }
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
      // realloc may move the block and leave the old one as it was, so one
      // that carries a secret is copied and wiped here.
      uint8_t * grown = c->secret_out
          ? conn_alloc(c, cap)
          : c->alloc->realloc_fn(c->alloc->ctx, c->out, cap);
      if (!grown) {
        return GNIO_ERR_OOM;
      }
      if (c->secret_out) {
        if (c->out_len > 0) {
          memcpy(grown, c->out, c->out_len); // compacted above
        }
        out_free(c);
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

/* Both staged closes, on a connection their checks have passed. */
static GNIO_Result close_in_stages(GNIO_Conn * c, uint64_t linger_ms,
    uint64_t linger_bytes) {
  if (c->tls && !c->tls_ready) {
    // A handshake not yet finished, or suspended on a revocation fetch: no
    // close_notify can be sent before it completes, and the protocol cannot
    // have written anything under TLS. Nothing is left to linger for, so it
    // ends at once, as at the handshake deadline, and the handshake count
    // comes back now.
    enter(c);
    end_conn_as(c, GNIO_END_LOCAL, true);
    return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
  }
  c->lingering = true;
  c->linger_ms = linger_ms;
  c->linger_bytes = linger_bytes;
  // Bytes held while paused are the protocol's no longer: discarded, and
  // counted, as every byte from here on is.
  c->linger_seen = sat_add(c->held, c->tls ? gtls_conn_early_pending(c->tls) : 0);
  c->held = 0;
  if (c->tls && c->tls_ready && !hs_suspended(c)) {
    // Ciphertext not yet fed is discarded with the rest.
    c->linger_seen = sat_add(c->linger_seen, c->cin);
    c->cin = 0;
  }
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

GNIO_Result gnio_conn_close_staged(GNIO_Conn * c, uint64_t linger_ms,
    uint64_t linger_bytes) {
  if (!c || !c->started || c->ended || c->lingering) {
    return GNIO_ERR_INVALID;
  }
  return close_in_stages(c, linger_ms, linger_bytes);
}

GNIO_Result gnio_conn_close_truncated(GNIO_Conn * c, uint64_t send_ms,
    uint64_t linger_ms, uint64_t linger_bytes) {
  // After gnio_conn_shutdown_write() the close_notify is promised, or gone.
  if (!c || !c->started || c->ended || c->shut_requested) {
    return GNIO_ERR_INVALID;
  }
  c->truncating = true;
  c->send_until = sat_add(now_ms(c), send_ms);
  return close_in_stages(c, linger_ms, linger_bytes);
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
  if (c->tls && !c->tls_ready && c->hs_deadline < wake) {
    wake = c->hs_deadline;
  }
  if (c->lingering && c->linger_until < wake) {
    wake = c->linger_until;
  }
  if (c->lingering && c->ack_waiting && c->ack_poll_at < wake) {
    wake = c->ack_poll_at;
  }
  if (c->truncating && !c->write_shut && c->send_until < wake) {
    wake = c->send_until;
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

GCU_Loop * gnio_conn_loop(const GNIO_Conn * c) {
  return c ? c->loop : NULL;
}

uint64_t gnio_conn_now_ms(const GNIO_Conn * c) {
  return c ? now_ms(c) : 0;
}

uint64_t gnio_conn_bytes_in(const GNIO_Conn * c) {
  return c ? c->bytes_in : 0;
}

uint64_t gnio_conn_bytes_out(const GNIO_Conn * c) {
  return c ? c->bytes_out : 0;
}

uint64_t gnio_conn_age_ms(const GNIO_Conn * c) {
  if (!c || !c->started) {
    return 0;
  }
  uint64_t now = c->end_reported ? c->ended_ms : now_ms(c);
  return now > c->observer.since_ms ? now - c->observer.since_ms : 0;
}

size_t gnio_conn_output_buffered(const GNIO_Conn * c) {
  return c ? c->out_len + tls_out(c) : 0;
}

size_t gnio_conn_output_room(const GNIO_Conn * c) {
  if (!c || !c->started || c->ended || c->shut_requested
      || (c->tls && !c->tls_ready)) {
    return 0;
  }
  size_t buffered = c->out_len + tls_out(c);
  return buffered >= c->out_max ? 0 : c->out_max - buffered;
}

size_t gnio_conn_held(const GNIO_Conn * c) {
  return c && !c->ended ? c->held + early_unread(c) : 0;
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
  c->loop = driver->loop;
}

void gnio_conn_set_observer(GNIO_Conn * c, const GNIO_ConnObserver * o) {
  c->observer = *o;
}

const GNIO_ConnInfo * gnio_conn_observed_info(const GNIO_Conn * c) {
  return c && c->observer.dialed ? &c->observer.info : NULL;
}

size_t gnio_conn_unacked(const GNIO_Conn * c) {
  if (!c || c->ended) {
    return 0;
  }
  return output_waiting(c) || (c->shut_requested && !c->write_shut)
      ? 1
      : unacked(c);
}

void gnio_conn_finish_now(GNIO_Conn * c) {
  if (!c->started || c->ended) {
    return;
  }
  c->shut_requested = true;
  if (c->depth > 0) {
    (void)flush(c); // Every callback's caller looks at `ended` when it returns.
    return;
  }
  enter(c);
  (void)leave(c);
}

bool gnio_conn_fin_sent(const GNIO_Conn * c) {
  return c && c->write_shut;
}

void gnio_conn_set_keeps(GNIO_Conn * c) {
  c->keeps = true;
}

const GNIO_Clock * gnio_conn_clock(const GNIO_Conn * c) {
  return &c->clock;
}

size_t gnio_conn_hold_bytes(const GNIO_Conn * c) {
  return c->hold_cap;
}

void gnio_conn_set_buffered(GNIO_Conn * c,
    bool (*buffered)(const void * ctx), const void * ctx) {
  c->buffered = buffered;
  c->buffered_ctx = ctx;
}

void gnio_conn_hold(GNIO_Conn * c) {
  enter(c);
}

void gnio_conn_unhold(GNIO_Conn * c) {
  (void)leave(c);
}

void gnio_conn_clear_driver(GNIO_Conn * c) {
  c->driven = false;
  memset(&c->driver, 0, sizeof c->driver);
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

/* ---- TLS ------------------------------------------------------------------ */

/* A server name `tls` takes: 1 to 253 bytes of visible ASCII, no trailing
 * dot. */
static bool host_ok(const char * host, size_t len) {
  if (!host || !len || len > 253 || host[len - 1] == '.') {
    return false;
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char b = (unsigned char)host[i];
    if (b <= 0x20 || b >= 0x7f) {
      return false;
    }
  }
  return true;
}

GNIO_Result gnio_conn_start_tls(GNIO_Conn * c, GNIO_TlsEndpoint * endpoint,
    const GNIO_TlsStart * start) {
  GNIO_TlsStart none;
  if (!start) {
    memset(&none, 0, sizeof none);
    start = &none;
  }
  if (!c || !endpoint || c->ended || c->tls_on) {
    return GNIO_ERR_INVALID;
  }
  // A client names whom it dials; a server takes no name.
  bool client = gnio_tls_endpoint_role(endpoint) == GTLS_ROLE_CLIENT;
  if (client ? !host_ok(start->host, start->host_len)
             : start->host != NULL || start->host_len != 0
                 || start->session || start->offer_early_data) {
    return GNIO_ERR_INVALID;
  }
  bool implicit = !c->started;
  if (!implicit) {
    // RFC 3207 section 4.2: what was read before the upgrade cannot be
    // trusted, and nothing after it could be told apart from it. Bytes past
    // the command in this delivery, or held while paused, end the
    // connection; leaving it open in plaintext would invite a protocol to
    // carry on.
    if (start->trailing > 0 || c->held > 0
        || (c->buffered && c->buffered(c->buffered_ctx))) {
      enter(c);
      end_conn(c, GNIO_END_TLS_INJECTED);
      return leave(c) ? GNIO_ERR_CANCELLED : GNIO_ERR_REFUSED;
    }
    if (c->eof_pending || c->read_eof || c->shut_requested || c->lingering) {
      return GNIO_ERR_INVALID;
    }
  }
  const GNIO_ConnDriver * d = c->driven ? &c->driver : NULL;
  if (start->counter) {
    c->counter = *start->counter;
  } else if (d && d->handshakes && !client) {
    c->counter = *d->handshakes;
  } else {
    memset(&c->counter, 0, sizeof c->counter);
  }
  uint64_t hs_ms = start->handshake_ms;
  if (hs_ms == 0 && d) {
    hs_ms = d->handshake_ms;
  }
  if (hs_ms == 0) {
    GNIO_Timeouts t;
    gnio_timeouts_default(&t);
    hs_ms = t.handshake_ms;
  }
  uint64_t now = now_ms(c);
  uint64_t from = start->start_ms ? start->start_ms : now;
  if (implicit) {
    c->started = true;
    c->may_read = true;
    c->may_write = true;
    c->tls_implicit = true;
    if (!c->observer.since_ms) {
      c->observer.since_ms = now;
    }
  }
  c->tls_on = true;
  enter(c);
  // The handshake's bound runs from here, even when it is refused at once.
  c->hs_deadline = sat_add(from, hs_ms);
  c->hs_armed_now = true;
  c->raw_len = c->out_len;
  GNIO_Result result = GNIO_OK;
  if (c->counter.begin && c->counter.begin(c->counter.ctx) != GNIO_OK) {
    // Past the loop's cap: never started.
    end_conn(c, GNIO_END_LIMIT);
    result = GNIO_ERR_LIMIT;
  } else {
    c->hs_counted = c->counter.begin != NULL;
    c->hs_pending = true;
    COUNT(c, handshakes_started, 1);
    c->tls_ctx = gnio_tls_endpoint_acquire(endpoint);
    if (!c->tls_ctx) {
      end_conn(c, GNIO_END_OOM);
      result = GNIO_ERR_OOM;
    } else {
      const GNIO_TlsFetcher * f = gnio_tls_ctx_fetcher(c->tls_ctx);
      if (f) {
        c->fetcher = *f;
        c->has_fetcher = true;
      }
      if (!c->hold) {
        c->hold = conn_alloc(c, c->hold_cap);
      }
      c->pbuf = conn_alloc(c, c->hold_cap);
      GTLS_Result r = GTLS_ERR_OOM;
      if (c->hold && c->pbuf) {
        const GTLS_Context * context = gnio_tls_ctx_context(c->tls_ctx);
        r = client ? gtls_conn_new(context, start->host, start->host_len,
                         &c->tls)
                   : gtls_conn_new_server(context, &c->tls);
        if (r == GTLS_OK && start->session) {
          r = gnio_tls_session_offer(start->session, c->tls_ctx, c->tls,
              unix_now(c));
        }
        if (r == GTLS_OK && client && !start->offer_early_data) {
          r = gtls_conn_offer_early_data(c->tls, 0);
        }
        if (r == GTLS_OK) {
          r = gtls_conn_start(c->tls);
        }
      }
      if (r == GTLS_ERR_OOM) {
        end_conn(c, GNIO_END_OOM);
        result = GNIO_ERR_OOM;
      } else if (r != GTLS_OK) {
        end_conn(c, GNIO_END_TLS_FAILED);
        result = r == GTLS_ERR_IO ? GNIO_ERR_IO : GNIO_ERR_INTERNAL;
      }
    }
  }
  return leave(c) ? GNIO_ERR_CANCELLED : result;
}

GNIO_Result gnio_conn_tls_request_client_auth(GNIO_Conn * c,
    GTLS_ClientAuthMode mode, GTLS_Result * result) {
  if (!c || !result || !c->started || c->ended || !c->tls || !c->tls_ready
      || c->tls_failed || c->lingering) {
    return GNIO_ERR_INVALID;
  }
  enter(c);
  GTLS_Result r = gtls_conn_request_client_auth(c->tls, mode);
  *result = r;
  if (r == GTLS_OK) {
    c->pha_pending = true;
  }
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GNIO_Result gnio_conn_tls_resume(GNIO_Conn * c) {
  if (!c || c->ended || !c->tls || !c->suspended) {
    return GNIO_ERR_INVALID;
  }
  GTLS_Result r = gtls_conn_revocation_resume(c->tls, unix_now(c));
  if (r == GTLS_ERR_INVALID) {
    // A want is still open: nothing changed.
    return GNIO_ERR_INVALID;
  }
  c->suspended = false;
  c->susp_connected = false;
  enter(c);
  if (r != GTLS_OK) {
    tls_fail(c, r);
  }
  return leave(c) ? GNIO_ERR_CANCELLED : GNIO_OK;
}

bool gnio_conn_is_tls(const GNIO_Conn * c) {
  return c && c->tls_on;
}

bool gnio_conn_tls_handshaking(const GNIO_Conn * c) {
  return c && c->tls && !c->tls_ready && !c->ended;
}

GTLS_Result gnio_conn_tls_alpn(const GNIO_Conn * c,
    const unsigned char ** protocol, size_t * len) {
  return c && c->tls ? gtls_conn_alpn(c->tls, protocol, len)
                     : GTLS_ERR_INVALID;
}

GTLS_Result gnio_conn_tls_server_name(const GNIO_Conn * c,
    const unsigned char ** name, size_t * len) {
  return c && c->tls ? gtls_conn_server_name(c->tls, name, len)
                     : GTLS_ERR_INVALID;
}

uint16_t gnio_conn_tls_version(const GNIO_Conn * c) {
  return c && c->tls ? gtls_conn_version(c->tls) : 0;
}

bool gnio_conn_tls_resumed(const GNIO_Conn * c) {
  return c && c->tls && c->tls_ready && gtls_conn_resumed(c->tls);
}

uint16_t gnio_conn_tls_suite(const GNIO_Conn * c) {
  return c && c->tls ? gtls_conn_suite(c->tls) : 0;
}

GTLS_Result gnio_conn_tls_identity(const GNIO_Conn * c, size_t * index) {
  return c && c->tls ? gtls_conn_identity(c->tls, index) : GTLS_ERR_INVALID;
}

GTLS_Result gnio_conn_tls_local_certificate(const GNIO_Conn * c,
    const unsigned char ** der, size_t * len) {
  return c && c->tls ? gtls_conn_local_certificate(c->tls, der, len)
                     : GTLS_ERR_INVALID;
}

GTLS_Result gnio_conn_tls_peer_chain(const GNIO_Conn * c,
    GTLS_PeerChain * out) {
  return c && c->tls ? gtls_conn_peer_chain(c->tls, out) : GTLS_ERR_INVALID;
}

GNIO_Result gnio_conn_write_early(GNIO_Conn * c, const uint8_t * data,
    size_t len, size_t * out_taken) {
  if (!c || (!data && len > 0) || !out_taken || !c->started || c->ended
      || c->shut_requested) {
    return GNIO_ERR_INVALID;
  }
  *out_taken = 0;
  if (!c->tls) { // once the server has answered, tls refuses
    return GNIO_ERR_REFUSED;
  }
  size_t taken = 0;
  enter(c);
  GTLS_Result r = gtls_conn_write_early(c->tls, data, len, &taken);
  bool cancelled = leave(c); // which sends what tls made of it
  if (r == GTLS_ERR_OOM) {
    return GNIO_ERR_OOM;
  }
  if (r != GTLS_OK && r != GTLS_ERR_LIMIT) {
    return GNIO_ERR_REFUSED;
  }
  *out_taken = r == GTLS_OK ? taken : 0;
  return cancelled ? GNIO_ERR_CANCELLED : GNIO_OK;
}

GTLS_Result gnio_conn_tls_early_status(const GNIO_Conn * c,
    GTLS_EarlyStatus * out_status) {
  return c && c->tls ? gtls_conn_early_status(c->tls, out_status)
                     : GTLS_ERR_INVALID;
}

GTLS_Result gnio_conn_tls_client_auth(const GNIO_Conn * c,
    GTLS_ClientAuthStatus * status, size_t * identity) {
  return c && c->tls ? gtls_conn_client_auth(c->tls, status, identity)
                     : GTLS_ERR_INVALID;
}

GTLS_Result gnio_conn_tls_revocation(const GNIO_Conn * c,
    GTLS_RevocationReport * out) {
  return c && c->tls ? gtls_conn_revocation(c->tls, out) : GTLS_ERR_INVALID;
}

GTLS_Result gnio_conn_tls_failure(const GNIO_Conn * c) {
  return c && c->tls ? gtls_conn_failure(c->tls) : GTLS_ERR_INVALID;
}

unsigned gnio_conn_tls_alert(const GNIO_Conn * c) {
  return c && c->tls ? gtls_conn_alert(c->tls) : 0;
}

unsigned gnio_conn_tls_peer_alert(const GNIO_Conn * c) {
  return c && c->tls ? gtls_conn_peer_alert(c->tls) : 0;
}
