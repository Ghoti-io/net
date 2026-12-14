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
  /** What gnio_conn_info() reports. */
  const void * info;
  /** The loop's handshake count, which gnio_conn_start_tls() uses when it
   *  is given none; NULL for none. */
  const GNIO_HandshakeCounter * handshakes;
  /** The handshake deadline gnio_conn_start_tls() uses when it is given
   *  none; 0 for the default. */
  uint64_t handshake_ms;
  /** The server's or dialer's counts, or NULL. They must outlive the
   *  connection. */
  GNIO_ConnCounters * counters;
  /** The end hook; a NULL `fn` for none. */
  GNIO_EndHook hook;
  /** The connection was dialed. */
  bool dialed;
  /** When its duration runs from, on the connection's clock; 0 for its
   *  start. */
  uint64_t since_ms;
} GNIO_ConnDriver;

/**
 * Make @p driver the connection's owner: from now on gnio_conn_destroy()
 * closes it (::GNIO_END_LOCAL) and the driver frees it with
 * gnio_conn_release().
 */
GNIO_INTERNAL_API void gnio_conn_set_driver(GNIO_Conn * conn,
    const GNIO_ConnDriver * driver);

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
