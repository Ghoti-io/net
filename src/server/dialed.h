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
 * The socket transport for a connected socket that no server accepted: the
 * transport the listeners' connections have, for a dialed one.
 *
 * It owns the socket. The connection over it is the caller's, as a dialed
 * connection is: once the transport is closed the link lets go of the
 * connection and frees itself on a later turn of the loop, or, after a TLS
 * failure, once it has told the peer (link.c).
 */

#ifndef GHOTI_IO_GNIO_SRC_SERVER_DIALED_H
#define GHOTI_IO_GNIO_SRC_SERVER_DIALED_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Wrap a connected socket used with @p loop. On success the transport owns
 * the socket and closing it releases everything; on failure (no memory) the
 * socket is still the caller's.
 */
GNIO_INTERNAL_API bool gnio_link_dialed(const GNIO_Allocator * allocator,
    GCU_Loop * loop, GCU_Socket * socket, GNIO_Transport * out_transport);

/**
 * Give a dialed socket transport its connection, before the start: its
 * buffers, its timer and its handshake deadline. @p budget is what its memory
 * is counted in, or NULL. A transport that is not one of these is left alone,
 * and is ::GNIO_OK.
 */
GNIO_INTERNAL_API GNIO_Result gnio_link_attach(const GNIO_Transport * transport,
    GNIO_Conn * conn, const GNIO_Limits * limits, uint64_t handshake_ms,
    const GNIO_Clock * clock, const GNIO_Budget * budget);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_SERVER_DIALED_H
