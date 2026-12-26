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
 * What a driver that owns connections (a listener's socket transport) needs
 * from a connection beyond its public interface.
 */

#ifndef GHOTI_IO_GNIO_SRC_CONN_CONN_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_CONN_CONN_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/observe.h>
#include <ghoti.io/net/server.h>

#include <stdbool.h>

#include "../observe/counter_internal.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A driver's hooks into a connection it owns. */
typedef struct GNIO_ConnDriver {
  /** The connection's next wakeup (gnio_conn_next_wakeup()) may have moved:
   *  called when the outermost call into it returns, and after a call that
   *  changes a timer from outside any. */
  void (*wakeup_changed)(void * ctx);
  void * ctx;
  /** What gnio_conn_loop() returns. */
  GCU_Loop * loop;
  /** What gnio_conn_info() reports. */
  const void * info;
  /** The loop's handshake count, which gnio_conn_start_tls() uses when it
   *  is given none; NULL for none. */
  const GNIO_HandshakeCounter * handshakes;
  /** The handshake deadline gnio_conn_start_tls() uses when it is given
   *  none; 0 for the default. */
  uint64_t handshake_ms;
  /** The connection is its caller's, not the driver's: destroying it frees
   *  it. A dialed connection's socket transport. */
  bool caller_owns;
  /** TLS failed, and the transport's close comes next: whether the driver
   *  will then tell the peer why before the socket closes, sending the
   *  @p len bytes at @p rest (what `tls` still has to send, the alert last;
   *  copied) after those the transport took, then the FIN, and reading and
   *  discarding within bounds of its own. When it will not, the close is an
   *  ordinary one. NULL for a driver that never does. */
  bool (*tell_failure)(void * ctx, const uint8_t * rest, size_t len);
} GNIO_ConnDriver;

/** Who is told about a connection, and what its end report says of it: a
 *  server's or a dialer's. */
typedef struct GNIO_ConnObserver {
  /** The counts to add to, or NULL. */
  GNIO_ConnCounters * counters;
  /** The end hook; a NULL `fn` for none. */
  GNIO_EndHook hook;
  /** The connection was dialed. */
  bool dialed;
  /** When its duration runs from, on the connection's clock; 0 for its
   *  start. */
  uint64_t since_ms;
  /** Who it is with. */
  GNIO_ConnInfo info;
  /** Called with `owner` once the connection is freed: what `counters` is
   *  in may then go. */
  void (*release)(void * owner);
  void * owner;
} GNIO_ConnObserver;

/** Observe @p conn, before its start; @p observer is copied. */
GNIO_INTERNAL_API void gnio_conn_set_observer(GNIO_Conn * conn,
    const GNIO_ConnObserver * observer);

/** What a dialed connection's observer said of it, or NULL. */
GNIO_INTERNAL_API const GNIO_ConnInfo * gnio_conn_observed_info(
    const GNIO_Conn * conn);

/** What is written to @p conn but not known to have arrived: 0 once the peer has
 *  acknowledged all of it, and the FIN when one was asked for, or cannot be asked. */
GNIO_INTERNAL_API size_t gnio_conn_unacked(const GNIO_Conn * conn);

/** gnio_conn_shutdown_write(), whose FIN goes out before this returns if nothing is ahead
 *  of it, even from inside one of @p conn's own callbacks. */
GNIO_INTERNAL_API void gnio_conn_finish_now(GNIO_Conn * conn);

/** Whether the FIN has gone out after everything written. */
GNIO_INTERNAL_API bool gnio_conn_fin_sent(const GNIO_Conn * conn);

/** From here on the connection wipes what it was given to write: what the transport or
 *  tls has taken as it takes it, and the whole buffer before it grows or is freed. For a
 *  connection that carries a credential of the library's own (the SOCKS password of
 *  dial/hop.c). Set it before the credential is written; it cannot be unset. */
GNIO_INTERNAL_API void gnio_conn_set_secret_output(GNIO_Conn * conn);

/** Whether gnio_conn_set_secret_output() was called: a transport that copies what it is
 *  given wipes its copy too. */
GNIO_INTERNAL_API bool gnio_conn_output_is_secret(const GNIO_Conn * conn);

/** Keep what is held while reading is paused, though both sides have closed: for a
 *  protocol that carries another connection, whose reader is only behind. */
GNIO_INTERNAL_API void gnio_conn_set_keeps(GNIO_Conn * conn);

/** The clock the connection was made with. */
GNIO_INTERNAL_API const GNIO_Clock * gnio_conn_clock(const GNIO_Conn * conn);

/** Its `hold_bytes`. */
GNIO_INTERNAL_API size_t gnio_conn_hold_bytes(const GNIO_Conn * conn);

/**
 * Say how the protocol is asked whether it holds bytes it has not acted on,
 * for a protocol of net's own that buffers: an upgrade to TLS is refused
 * while it does, as it is for bytes the connection holds.
 */
GNIO_INTERNAL_API void gnio_conn_set_buffered(GNIO_Conn * conn,
    bool (*buffered)(const void * ctx), const void * ctx);

/** Keep @p conn from being freed until gnio_conn_unhold(), though its
 *  protocol destroys it. */
GNIO_INTERNAL_API void gnio_conn_hold(GNIO_Conn * conn);

/** Let go of a held connection; frees it when it was destroyed meanwhile. */
GNIO_INTERNAL_API void gnio_conn_unhold(GNIO_Conn * conn);

/**
 * Make @p driver the connection's owner: from now on gnio_conn_destroy()
 * closes it (::GNIO_END_LOCAL) and the driver frees it with
 * gnio_conn_release().
 */
GNIO_INTERNAL_API void gnio_conn_set_driver(GNIO_Conn * conn,
    const GNIO_ConnDriver * driver);

/** Drop @p conn's driver: its transport is closed and the driver is gone. */
GNIO_INTERNAL_API void gnio_conn_clear_driver(GNIO_Conn * conn);

/** The driver, or NULL for a connection without one. */
GNIO_INTERNAL_API const GNIO_ConnDriver * gnio_conn_driver(
    const GNIO_Conn * conn);

/** Replace the protocol's callbacks and context, before the start. */
GNIO_INTERNAL_API void gnio_conn_set_handler(GNIO_Conn * conn,
    const GNIO_ConnHandler * handler, void * ctx);

/** Free a connection the driver owns; it must have ended, or not started,
 *  and no call into it may be in progress. */
GNIO_INTERNAL_API void gnio_conn_release(GNIO_Conn * conn);

/** True while a TLS handshake is in progress on @p conn. */
GNIO_INTERNAL_API bool gnio_conn_tls_handshaking(const GNIO_Conn * conn);

/** Calls of gtls_conn_stream_eof() and gtls_conn_close() made while a
 *  revocation suspension was open, over every connection and thread. */
GNIO_INTERNAL_API size_t gnio_conn_tls_forbidden_calls(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_CONN_CONN_INTERNAL_H
