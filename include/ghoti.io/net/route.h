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
 * @file route.h
 *
 * A route: the proxies a dial goes through, one after another, before it reaches the
 * place it is for (GNIO_DialOptions::route). The dialer looks up and connects to the
 * first; each is then asked for the next, and the last for the destination, by name. A
 * name that is not the first proxy's is never looked up here.
 *
 * Each hop has its own time (GNIO_Timeouts::hop_ms), and its own TLS where it is given an
 * endpoint. The connection the dial gives is the destination's, whatever carries it: TLS
 * with the destination runs inside, and is as it would be without a route.
 *
 * SOCKS5 (RFC 1928, with the user name and password of RFC 1929) is there. Any other
 * exchange, HTTP's CONNECT among them, is the caller's: ::GNIO_HopExchange.
 */

#ifndef GHOTI_IO_GNIO_ROUTE_H
#define GHOTI_IO_GNIO_ROUTE_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/tls.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most hops a route can have. */
#define GNIO_ROUTE_HOPS_MAX 4u

/** @brief How a proxy is asked for the next place. */
typedef enum GNIO_HopKind {
  GNIO_HOP_SOCKS5 = 1, ///< SOCKS version 5, its CONNECT.
  GNIO_HOP_EXCHANGE    ///< GNIO_Hop::exchange.
} GNIO_HopKind;

/** @brief How far the exchange with a proxy has come. */
typedef enum GNIO_HopStep {
  GNIO_HOP_MORE = 0, ///< It goes on.
  GNIO_HOP_OPEN,     ///< What follows is the next place's.
  GNIO_HOP_REFUSED,  ///< The proxy said no.
  GNIO_HOP_AUTH,     ///< It wants to know who asks, or does not take what it was told.
  GNIO_HOP_BROKEN,   ///< What it said cannot be.
  GNIO_HOP_OOM       ///< There was no memory.
} GNIO_HopStep;

/**
 * @brief The caller's own exchange with a proxy.
 *
 * All run on the dial's thread. `begin` and `feed` may write to @p hop, the connection to
 * the proxy, with gnio_conn_write(), and do nothing else to it.
 */
typedef struct GNIO_HopExchange {
  void * ctx; ///< Passed to `begin` and `release`.
  /**
   * The proxy is connected to, its TLS handshake included: ask it for a place.
   *
   * @param ctx As above.
   * @param hop The connection to it.
   * @param host The place: a name without a last dot, or an address, IPv6 without
   *        brackets. Ends with a zero.
   * @param port Its port.
   * @param out_state Receives what the other functions are passed. When it is set, `end`
   *        follows, whatever is returned.
   */
  GNIO_HopStep (*begin)(void * ctx, GNIO_Conn * hop, const char * host,
      uint16_t port, void ** out_state);
  /**
   * The proxy said something.
   *
   * @param state As `begin` set it.
   * @param hop The connection to it.
   * @param data What came; NULL with a @p len of 0 when it will say no more, after which
   *        ::GNIO_HOP_MORE is ::GNIO_HOP_BROKEN.
   * @param len How much.
   * @param out_used With ::GNIO_HOP_OPEN, how much of it was the proxy's answer. The rest
   *        is the next place's.
   */
  GNIO_HopStep (*feed)(void * state, GNIO_Conn * hop, const uint8_t * data,
      size_t len, size_t * out_used);
  /** The exchange is over: once it is open, or after the dial's outcome was told. */
  void (*end)(void * state);
  /** The route is gone, and `ctx` may go too. May be NULL. */
  void (*release)(void * ctx);
} GNIO_HopExchange;

/** @brief One proxy. All of it is copied. */
typedef struct GNIO_Hop {
  GNIO_HopKind kind;  ///< How it is asked.
  const char * host;  ///< Where it is, as for gnio_dial_name().
  size_t host_len;    ///< Its length.
  uint16_t port;      ///< Its port; not 0.
  /** TLS with the proxy from the first byte, by this client-role endpoint, or NULL. The
   *  route holds it. */
  GNIO_TlsEndpoint * tls;
  const char * tls_host; ///< The name its certificate has to have; NULL for `host`.
  size_t tls_host_len;   ///< Its length.
  /** For SOCKS5, who asks: 1 to 255 octets, or NULL. RFC 1929 sends both as they are, so
   *  without `tls` anyone on the way can read them. */
  const char * username;
  size_t username_len;   ///< Its length.
  const char * password; ///< With `username`, the same.
  size_t password_len;   ///< Its length.
  GNIO_HopExchange exchange; ///< For ::GNIO_HOP_EXCHANGE.
} GNIO_Hop;

/** @brief A route. It never changes, and any thread may use it. */
typedef struct GNIO_Route GNIO_Route;

/**
 * @brief Make a route.
 *
 * @param allocator Where it is; NULL for the default. It must be safe from any thread,
 *        and outlive the route.
 * @param hops The proxies, the first one first.
 * @param count How many, 1 to ::GNIO_ROUTE_HOPS_MAX.
 * @param out_route Receives it; gnio_route_release() it. A dial and a pool that were given
 *        it keep it for as long as they need it.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM. No `release` is called on a
 *         failure.
 */
GNIO_API GNIO_Result gnio_route_create(const GNIO_Allocator * allocator,
    const GNIO_Hop * hops, size_t count, GNIO_Route ** out_route);

/** @brief Hold a route; NULL does nothing. */
GNIO_API void gnio_route_retain(const GNIO_Route * route);

/** @brief Let go of a route; NULL does nothing. What it had of passwords is overwritten
 *         with the last. */
GNIO_API void gnio_route_release(const GNIO_Route * route);

/**
 * @brief Whether two routes are the same: hop by hop the kind, the place, the TLS endpoint
 *        and its name, who asks, and the exchange's functions and `ctx`. Host names
 *        compare without regard to case. Two NULLs are the same.
 */
GNIO_API bool gnio_route_equal(const GNIO_Route * a, const GNIO_Route * b);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_ROUTE_H
