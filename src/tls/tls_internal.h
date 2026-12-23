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
 * What a connection uses of an endpoint: a reference to its current context,
 * given back at the connection's end; and what the server and the tests
 * read of it.
 */

#ifndef GHOTI_IO_GNIO_SRC_TLS_TLS_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_TLS_TLS_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/tls.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One context an endpoint built, with the references it holds. */
typedef struct GNIO_TlsCtx GNIO_TlsCtx;

/** A reference to the current context, or NULL (out of memory never; the
 *  context exists). Any thread. */
GNIO_INTERNAL_API GNIO_TlsCtx * gnio_tls_endpoint_acquire(
    GNIO_TlsEndpoint * endpoint);

/** Give a reference back; the context is freed with the last once it is no
 *  longer current. Any thread. */
GNIO_INTERNAL_API void gnio_tls_ctx_release(GNIO_TlsCtx * ctx);

GNIO_INTERNAL_API const GTLS_Context * gnio_tls_ctx_context(
    const GNIO_TlsCtx * ctx);

/** The fetcher the context was built with, or NULL. */
GNIO_INTERNAL_API const GNIO_TlsFetcher * gnio_tls_ctx_fetcher(
    const GNIO_TlsCtx * ctx);

/**
 * Wrap session @p index of @p conn, a client's connection under @p ctx: one
 * reference, the caller's. NULL when there is no memory.
 */
GNIO_INTERNAL_API GNIO_TlsSession * gnio_tls_session_make(
    const GNIO_TlsCtx * ctx, const GTLS_Conn * conn, size_t index);

/**
 * Offer a session on a connection under @p ctx that has not started. One that
 * does not belong there is passed over, with ::GTLS_OK; any other result is
 * one the connection cannot start after.
 */
GNIO_INTERNAL_API GTLS_Result gnio_tls_session_offer(GNIO_TlsSession * session,
    const GNIO_TlsCtx * ctx, GTLS_Conn * conn, int64_t unix_s);

/** The role the endpoint was created for. */
GNIO_INTERNAL_API GTLS_Role gnio_tls_endpoint_role(
    const GNIO_TlsEndpoint * endpoint);

/** A listener, or a connection it accepted, serves the endpoint: destroying
 *  it is refused until gnio_tls_endpoint_unhold(). */
GNIO_INTERNAL_API void gnio_tls_endpoint_hold(GNIO_TlsEndpoint * endpoint);
GNIO_INTERNAL_API void gnio_tls_endpoint_unhold(GNIO_TlsEndpoint * endpoint);

/** How many holds are out. */
GNIO_INTERNAL_API size_t gnio_tls_endpoint_holds(GNIO_TlsEndpoint * endpoint);

/** Contexts built and not yet freed, the current one included. */
GNIO_INTERNAL_API size_t gnio_tls_endpoint_live_contexts(
    GNIO_TlsEndpoint * endpoint);

/** The endpoint's own keyring: all ::GTLS_TICKET_KEYS_MAX slots, of which
 *  the first @p count are in use and the rest are zero. */
GNIO_INTERNAL_API const GTLS_TicketKey * gnio_tls_endpoint_keyring(
    GNIO_TlsEndpoint * endpoint, size_t * count);

/** The stores the current context was built with, as given to tls. */
GNIO_INTERNAL_API void gnio_tls_endpoint_built_stores(
    GNIO_TlsEndpoint * endpoint, const void ** status_store,
    const void ** revocation_store);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_TLS_TLS_INTERNAL_H
