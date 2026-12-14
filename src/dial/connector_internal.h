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
 * The connector over cutil's sockets and loop, the dialer's when it is given
 * none.
 */

#ifndef GHOTI_IO_GNIO_SRC_DIAL_CONNECTOR_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_DIAL_CONNECTOR_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/script.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The connector's state. */
typedef struct GNIO_SystemConnector {
  const GNIO_Allocator * alloc;
  /** How an attempt's socket is closed, with the record of its connect:
   *  gcu_socket_close(); a test wraps it to see that the record is idle. */
  void (*close_socket)(void * hook_ctx, GCU_Socket * socket,
      const GCU_Loop_Op * connect_op);
  void * hook_ctx;
} GNIO_SystemConnector;

/** Fill @p out_connector; false for want of memory. */
GNIO_INTERNAL_API bool gnio_connector_system_create(
    const GNIO_Allocator * allocator, GNIO_Connector * out_connector);

/** Free what create made; no attempt may be in progress. */
GNIO_INTERNAL_API void gnio_connector_system_destroy(
    const GNIO_Connector * connector);

/** @p dialer's system connector, or NULL when it was given one. */
GNIO_INTERNAL_API GNIO_SystemConnector * gnio_dialer_system_connector(
    GNIO_Dialer * dialer);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_DIAL_CONNECTOR_INTERNAL_H
