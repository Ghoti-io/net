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
 * One hop of a route: a connection to a proxy, first while the proxy is asked for the
 * next place and then as what carries the connection to it.
 */

#ifndef GHOTI_IO_GNIO_SRC_DIAL_HOP_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_DIAL_HOP_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/route.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A name's most octets, without its last dot (RFC 1035, section 2.3.4). */
#define GNIO_NAME_MAX 253

/** A hop, as a route has it. */
typedef struct GNIO_RouteHop {
  GNIO_HopKind kind;
  char name[GNIO_NAME_MAX + 3]; ///< As dialed: IPv6 in brackets.
  size_t name_len;
  char host[GNIO_NAME_MAX + 1]; ///< As the hop before it is asked for it.
  uint16_t port;
  GNIO_TlsEndpoint * tls;
  char tls_host[GNIO_NAME_MAX + 1];
  size_t tls_host_len;
  uint8_t username[255];
  uint8_t password[255];
  uint8_t username_len; ///< 0 for nobody.
  uint8_t password_len;
  GNIO_HopExchange exchange;
} GNIO_RouteHop;

struct GNIO_Route {
  uint32_t refs;
  const GNIO_Allocator * alloc;
  size_t count;
  GNIO_RouteHop hops[GNIO_ROUTE_HOPS_MAX]; ///< Allocated for `count` of them.
};

/**
 * A name to dial, in its two spellings: @p host, with room for ::GNIO_NAME_MAX and a zero,
 * is without a last dot and without brackets.
 */
GNIO_INTERNAL_API GNIO_Result gnio_dial_name_host(
    const char * name, size_t len, uint16_t port, char * host);

/** The name TLS is given for @p host; false when it cannot be one. */
GNIO_INTERNAL_API bool gnio_dial_tls_name(
    const char * host, size_t len, char * out, size_t * out_len);

// ---- SOCKS5 -------------------------------------------------------------------------

/** The longest thing this end says: a request for a name of 255 octets, or who asks. */
#define GNIO_SOCKS_SAY_MAX 513

/** The client's half of RFC 1928 and RFC 1929, without a connection. */
typedef struct GNIO_Socks {
  const GNIO_RouteHop * hop;
  const char * host; ///< The place asked for; with the dial.
  uint16_t port;
  int state;
  uint8_t in[262]; ///< What came of the answer that is read now.
  size_t have;
  uint8_t say[GNIO_SOCKS_SAY_MAX];
  size_t say_len; ///< To be sent now; the caller sets it to 0.
  int reply;      ///< The proxy's reply when it refused (RFC 1928, section 6).
} GNIO_Socks;

/** Begin: what to say first is in `say`. */
GNIO_INTERNAL_API void gnio_socks_begin(GNIO_Socks * s, const GNIO_RouteHop * hop,
    const char * host, uint16_t port);

/** The proxy said @p len octets. Stops after each answer that this end has something to
 *  say to; @p out_used is how much was taken. */
GNIO_INTERNAL_API GNIO_HopStep gnio_socks_feed(
    GNIO_Socks * s, const uint8_t * data, size_t len, size_t * out_used);

// ---- A hop --------------------------------------------------------------------------

typedef struct GNIO_HopLink GNIO_HopLink;

/** What a hop is made with. The pointers are the dialer's and the route's. */
typedef struct GNIO_HopConfig {
  const GNIO_Allocator * alloc;
  const GNIO_Limits * limits;
  const GNIO_Clock * clock;
  GNIO_Budget * budget;
  GCU_Loop * loop;
  uint64_t hop_ms;
  const GNIO_Route * route;  ///< Held until the hop is open or gone.
  const GNIO_RouteHop * hop; ///< Of it.
  const char * host; ///< What it is asked for.
  uint16_t port;
  /** It is open, or it failed. Called from the connection's callbacks. */
  void (*changed)(void * ctx);
  void * ctx;
} GNIO_HopConfig; // All of it but `host` is copied; `host` until it is open.

/** What became of a hop so far. */
typedef struct GNIO_HopReport {
  GNIO_HopStep step;
  GNIO_DialFailure failure; ///< With a step that is an end.
  int reply;                ///< Of SOCKS5, or 0.
  void * state;             ///< Of a caller's exchange.
  GTLS_Result tls_failure;
  unsigned tls_alert;
  unsigned tls_peer_alert;
} GNIO_HopReport;

/**
 * Begin with a hop over @p transport, which is taken whatever is returned. `changed` may
 * come from inside.
 */
GNIO_INTERNAL_API GNIO_Result gnio_hop_begin(const GNIO_HopConfig * config,
    const GNIO_Transport * transport, GNIO_HopLink ** out_hop);

GNIO_INTERNAL_API void gnio_hop_report(
    const GNIO_HopLink * hop, GNIO_HopReport * out);

/** The next time its connection has something to do, for a hop that no loop drives. */
GNIO_INTERNAL_API uint64_t gnio_hop_next_wakeup(const GNIO_HopLink * hop);

/** Do what is due. */
GNIO_INTERNAL_API void gnio_hop_tick(GNIO_HopLink * hop);

/** Take an open hop as the transport of the next connection. It is that transport's
 *  from here, and calls `changed` no more. */
GNIO_INTERNAL_API void gnio_hop_take(
    GNIO_HopLink * hop, GNIO_Transport * out_transport);

/** Give a hop up that was not taken; NULL does nothing. */
GNIO_INTERNAL_API void gnio_hop_drop(GNIO_HopLink * hop);

/**
 * Give a hop's transport the connection over it, before its start. A transport that is no
 * hop's is left alone.
 */
GNIO_INTERNAL_API void gnio_hop_attach(const GNIO_Transport * transport,
    GNIO_Conn * conn, uint64_t handshake_ms);

/** Hops not yet freed, over every dialer and thread: for the tests. */
GNIO_INTERNAL_API size_t gnio_hop_count(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_DIAL_HOP_INTERNAL_H
