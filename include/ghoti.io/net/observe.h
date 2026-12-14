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
 * @file observe.h
 *
 * What a server or a dialer reports about the connections it drives: the
 * end hook, called once as each one ends. It carries why the connection
 * ended and what moved over it, and never a byte of what moved, a server
 * name, a key or a secret.
 */

#ifndef GHOTI_IO_GNIO_OBSERVE_H
#define GHOTI_IO_GNIO_OBSERVE_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/conn.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief How a connection went, for the end hook. */
typedef struct GNIO_EndReport {
  /** Why it ended: what `on_end` was told. */
  GNIO_EndReason reason;
  /** A timer ended it: one of the connection's own (`timer` names it), or a
   *  close made inside `on_timeout`. The handshake deadline and the staged
   *  close's bounds are named by `reason` alone. */
  bool timed_out;
  /** The timer, when `timed_out`. */
  GNIO_Timeout timer;
  /** Why TLS failed (`gtls_conn_failure()`); `GTLS_OK` for a connection
   *  not over TLS or one TLS did not fail. */
  GTLS_Result tls_failure;
  /** The alert this end sent when it failed; 0 for none. */
  unsigned tls_alert;
  /** Bytes read from the transport: ciphertext, over TLS. A PROXY header is
   *  read before the connection exists and is not among them. */
  uint64_t bytes_in;
  /** Bytes the transport took: ciphertext, over TLS. */
  uint64_t bytes_out;
  /** Milliseconds from the accept (or from the dial's connection being
   *  made) to the end. */
  uint64_t duration_ms;
  GCU_Socket_Address peer;  ///< The other end; behind a PROXY listener, the client the header named.
  GCU_Socket_Address local; ///< This end.
  bool dialed;              ///< Dialed, not accepted.
  /** The listener's name, borrowed for the call; NULL for a dialed
   *  connection. */
  const char * listener;
} GNIO_EndReport;

/**
 * @brief The end hook: set in a server's or a dialer's configuration.
 *
 * Called once for each connection that was started, on its loop's thread,
 * after its `on_end` has returned. A connection refused before it was
 * started (at accept, or by `on_accept`) was never a connection to the
 * protocol and is only counted. The report is valid during the call. The
 * function must not destroy the server or the dialer.
 */
typedef struct GNIO_EndHook {
  /** The function; NULL for none. */
  void (*fn)(void * user, const GNIO_EndReport * report);
  void * user; ///< Passed to `fn`.
} GNIO_EndHook;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_OBSERVE_H
