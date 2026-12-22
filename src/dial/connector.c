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
 * A connection attempt: a socket and one gcu_loop_connect() on the dial's
 * loop. A socket is closed only once its connect has completed, since until
 * then the loop holds the operation. A connected socket is handed on as the
 * socket transport.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/script.h>

#include <ghoti.io/cutil/error.h>

#include "../server/dialed.h"
#include "connector_internal.h"

#include <string.h>

typedef struct Connect {
  GNIO_SystemConnector * state;
  GNIO_Attempt * attempt;
  GCU_Loop * loop;
  GCU_Socket * sock;
  GCU_Loop_Op op;
} Connect;

static void plain_close(void * hook_ctx, GCU_Socket * socket,
    const GCU_Loop_Op * connect_op) {
  (void)hook_ctx;
  (void)connect_op;
  (void)gcu_socket_close(socket);
}

static void finish(Connect * c, GNIO_Result result, int os_error,
    GNIO_Transport transport) {
  GNIO_SystemConnector * s = c->state;
  GNIO_Attempt * attempt = c->attempt;
  if (c->sock) {
    s->close_socket(s->hook_ctx, c->sock, &c->op);
  }
  s->alloc->free_fn(s->alloc->ctx, c);
  gnio_attempt_complete(attempt, result, os_error, transport);
}

static void connected(GCU_Loop_Op * op, void * ud) {
  Connect * c = ud;
  GNIO_Transport t;
  memset(&t, 0, sizeof t);
  if (op->result.status != GCU_LOOP_OK) {
    finish(c,
        op->result.status == GCU_LOOP_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_IO,
        op->result.status == GCU_LOOP_ERR_OS ? op->result.os_error : 0, t);
    return;
  }
  GCU_Socket_Address local;
  if (gcu_socket_local_address(c->sock, &local) == GCU_SOCKET_OK) {
    gnio_attempt_set_local(c->attempt, &local);
  }
  if (!gnio_link_dialed(c->state->alloc, c->loop, c->sock, &t)) {
    finish(c, GNIO_ERR_OOM, 0, t);
    return;
  }
  c->sock = NULL; // the transport's now
  finish(c, GNIO_OK, 0, t);
}

// TODO(windows): attempts are cutil's ConnectEx on a completion port there;
// run under Wine, never on a Windows machine.
static void start(void * ctx, GNIO_Attempt * attempt, GCU_Loop * loop,
    const GCU_Socket_Address * address) {
  GNIO_SystemConnector * s = ctx;
  GNIO_Transport none;
  memset(&none, 0, sizeof none);
  Connect * c = s->alloc->malloc_fn(s->alloc->ctx, sizeof *c);
  if (!c) {
    gnio_attempt_complete(attempt, GNIO_ERR_OOM, 0, none);
    return;
  }
  memset(c, 0, sizeof *c);
  c->state = s;
  c->attempt = attempt;
  c->loop = loop;
  gcu_loop_op_init(&c->op, connected, c);
  gnio_attempt_set_data(attempt, c);
  GCU_Socket_Result made = gcu_socket_create(
      &c->sock, address->family, GCU_SOCKET_STREAM, s->alloc);
  if (made != GCU_SOCKET_OK) {
    int why = made == GCU_SOCKET_ERR_OS ? gcu_error_last() : 0;
    finish(c, made == GCU_SOCKET_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_LIMIT, why,
        none);
    return;
  }
  GCU_Loop_Result r = gcu_loop_connect(loop, &c->op, c->sock, address);
  // A connect() that fails at once is a completion, with its error; this is
  // the loop declining to take the operation at all.
  if (r != GCU_LOOP_OK) {
    int why = r == GCU_LOOP_ERR_OS ? gcu_error_last() : 0;
    finish(c, r == GCU_LOOP_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_LIMIT, why, none);
  }
}

static void cancel(void * ctx, GNIO_Attempt * attempt) {
  (void)ctx;
  Connect * c = gnio_attempt_data(attempt);
  // ::GCU_LOOP_ERR_STATE: the result is decided already, and its completion
  // carries it.
  (void)gcu_loop_cancel(c->loop, &c->op);
}

static bool sources(void * ctx, const GCU_Socket_Address * destinations,
    size_t count, GCU_Socket_Source * out) {
  (void)ctx;
  return gcu_socket_source_addresses(destinations, count, out)
      == GCU_SOCKET_OK;
}

bool gnio_connector_system_create(const GNIO_Allocator * allocator,
    GNIO_Connector * out_connector) {
  GNIO_SystemConnector * s = allocator->malloc_fn(allocator->ctx, sizeof *s);
  if (!s) {
    return false;
  }
  s->alloc = allocator;
  s->close_socket = plain_close;
  s->hook_ctx = NULL;
  out_connector->ctx = s;
  out_connector->start = start;
  out_connector->cancel = cancel;
  out_connector->sources = sources;
  return true;
}

void gnio_connector_system_destroy(const GNIO_Connector * connector) {
  GNIO_SystemConnector * s = connector->ctx;
  s->alloc->free_fn(s->alloc->ctx, s);
}
