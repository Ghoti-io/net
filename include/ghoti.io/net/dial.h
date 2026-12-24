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
 * @file dial.h
 *
 * Opening connections. A dialer (GNIO_Dialer) takes a name or a list of
 * addresses and gives back a started connection, racing the two address
 * families as RFC 8305 (Happy Eyeballs) says, with the addresses ordered by
 * RFC 6724, section 6.
 *
 * A dial is made on the thread of the loop it is given, and its outcome is
 * told there. A dialer may be shared by several loops. A loop must not be
 * destroyed under a dial made on it: cancel the dials first, and run the loop
 * until gnio_dialer_outstanding() no longer counts them.
 *
 * A connection `on_dialed` has given may be on a loop that is destroyed. The
 * destroy ends it, whatever it was reading or writing: its `on_end` is called
 * from inside gcu_loop_destroy(), with ::GNIO_END_IO unless the connection
 * was already ending for another reason. It stays the caller's, and
 * gnio_conn_destroy() on it is safe afterwards. So that the destroy reaches
 * it, such a connection keeps a timer in flight on its loop until it ends,
 * deadline or none, which gcu_loop_pending() counts.
 *
 * The socket of a connection that has ended, and the memory that goes with
 * it, are released on a later turn of its loop, or as the loop is destroyed.
 * After a TLS failure (::GNIO_END_TLS_FAILED) that is up to two seconds
 * later, or when the peer closes: the peer is still being told why.
 *
 * A dialer given a connector of the caller's own (script.h, for tests) may
 * dial with no loop: the caller then drives time through
 * gnio_dialer_next_wakeup() and gnio_dialer_tick().
 */

#ifndef GHOTI_IO_GNIO_DIAL_H
#define GHOTI_IO_GNIO_DIAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/observe.h>
#include <ghoti.io/net/resolve.h>
#include <ghoti.io/net/route.h>
#include <ghoti.io/net/tls.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A dialer: the dialing half of a program's networking. */
typedef struct GNIO_Dialer GNIO_Dialer;
/** @brief One dial in progress. The handle is live from the call that makes
 *         it until `on_dialed` returns, or until a cancel succeeds. */
typedef struct GNIO_Dial GNIO_Dial;
/** @brief The connecting seam (script.h); NULL for sockets. */
typedef struct GNIO_Connector GNIO_Connector;

/** @brief Why a dial failed with ::GNIO_ERR_IO. */
typedef enum GNIO_DialFailure {
  GNIO_DIAL_NONE = 0,    ///< It did not.
  GNIO_DIAL_NOT_FOUND,   ///< The name has no address.
  GNIO_DIAL_TRY_AGAIN,   ///< The name could not be looked up just now.
  GNIO_DIAL_REFUSED,     ///< The last attempt was refused.
  GNIO_DIAL_UNREACHABLE, ///< No address could be reached.
  GNIO_DIAL_DEADLINE,    ///< The dial's time passed.
  GNIO_DIAL_RESOLVER,    ///< The resolver failed.
  /** This host could not start the last attempt: it gave no socket
   *  (descriptors spent, a family it does not have) or would not begin the
   *  connect. `os_error` says why. */
  GNIO_DIAL_LOCAL,
  /** The name led to an address a rule does not allow, or the address dialed
   *  is one. Nothing was connected to. */
  GNIO_DIAL_NOT_ALLOWED,
  GNIO_DIAL_HOP_REFUSED,  ///< A proxy of the route would not go on.
  GNIO_DIAL_HOP_AUTH,     ///< It wants to know who asks, or did not take it.
  GNIO_DIAL_HOP_FAILED,   ///< It said what cannot be, or was gone.
  GNIO_DIAL_HOP_TLS,      ///< TLS with it failed.
  GNIO_DIAL_HOP_DEADLINE, ///< It took longer than ::GNIO_Timeouts.hop_ms.
  GNIO_DIAL_FAILURE_COUNT ///< Number of values; not itself one.
} GNIO_DialFailure;

/** @brief A short name for @p failure; never NULL. */
GNIO_API const char * gnio_dial_failure_string(GNIO_DialFailure failure);

/** @brief What became of a dial. */
typedef struct GNIO_DialReport {
  GNIO_DialFailure failure; ///< Why it failed, with ::GNIO_ERR_IO.
  int os_error;             ///< The last system error seen, or 0.
  uint64_t attempts;        ///< Connection attempts started.
  uint64_t duration_ms;     ///< From the dial call to the outcome.
  /** The address connected to, which with a route is the first proxy's; zeros
   *  when there was none. */
  GCU_Socket_Address peer;
  /** With a route, the proxy it failed at, 1 for the first, whose own lookup
   *  and connection count as its; 0 otherwise. What follows is of that one. */
  size_t hop;
  /** What a SOCKS5 proxy replied when it refused (RFC 1928, section 6), or 0. */
  int hop_reply;
  /** The state of a ::GNIO_HopExchange, or NULL. It ends after the call. */
  void * hop_state;
  GTLS_Result hop_tls_failure;  ///< As gnio_conn_tls_failure() of the proxy's.
  unsigned hop_tls_alert;       ///< As gnio_conn_tls_alert().
  unsigned hop_tls_peer_alert;  ///< As gnio_conn_tls_peer_alert().
} GNIO_DialReport;

/**
 * @brief The outcome of a dial, told once, on the dial's thread, unless the
 *        dial was canceled first.
 *
 * On ::GNIO_OK `conn` is a started connection, the caller's to close or
 * destroy; it was made at the TCP connect, so its `on_open` has run, unless
 * it is to run after a TLS handshake. A handshake that cannot begin, for want
 * of memory, ends the connection before this is told. A connection the
 * protocol destroyed in `on_open` or `on_end` is ended, and freed when this
 * returns. On any other result
 * `conn` is NULL: ::GNIO_ERR_IO (`report->failure` says why) or
 * ::GNIO_ERR_OOM.
 *
 * `dial` is valid until this returns, and `report` during the call. Other
 * dials may be made and canceled from here; the dialer may not be destroyed.
 */
typedef void (*GNIO_DialedFn)(void * user, GNIO_Dial * dial,
    GNIO_Result result, GNIO_Conn * conn, const GNIO_DialReport * report);

/** @brief One dial's settings. */
typedef struct GNIO_DialOptions {
  GNIO_ConnHandler handler; ///< The connection's protocol.
  void * ctx;               ///< Passed to the handler's callbacks.
  /** TLS from the first byte with this client-role endpoint, or NULL. The
   *  outcome comes at the connect; the handshake follows under
   *  `handshake_ms`, `on_open` after it, and a failed handshake is the
   *  connection's end. A server-role endpoint is ::GNIO_ERR_INVALID. The
   *  dial holds the endpoint until its outcome. */
  GNIO_TlsEndpoint * tls;
  /**
   * The name to verify the server against and, for a host name, to send as
   * `server_name`. NULL takes the dialed name, without its trailing dot and
   * brackets; a dial by address has no name of its own, and needs one here
   * for TLS.
   */
  const char * tls_host;
  size_t tls_host_len;      ///< Its length.
  /**
   * The proxies to go through (route.h), or NULL for none. The dial looks up and
   * connects to the first, and `address_rule` judges only that: the name dialed is
   * given to the last, and never looked up here. The dial holds the route until its
   * outcome. ::GNIO_ERR_INVALID for gnio_dial_address(). The connection's
   * gnio_conn_info() has the first proxy as its `socket_peer` and no `peer`.
   */
  const GNIO_Route * route;
  GNIO_DialedFn on_dialed;  ///< Told the outcome; required.
  void * user;              ///< Passed to `on_dialed`.
  /**
   * This dial's own time from the call to its outcome, in place of the
   * dialer's ::GNIO_Timeouts.dial_ms; 0 takes the dialer's. For a caller
   * whose bound changes while its dialer lives, or differs from dial to
   * dial.
   */
  uint64_t dial_ms;
  /**
   * Where this dial may go (address.h), or NULL for no rule; copied. Every
   * address is judged before any is connected to, whether it was looked up,
   * written as a literal or given to gnio_dial_address(), and one the rule does
   * not allow fails the dial whole with ::GNIO_DIAL_NOT_ALLOWED, told like any
   * other outcome. A name's answers are all waited for, as
   * gnio_resolver_judged() does. A dialer whose resolver judges too applies
   * both rules to a name.
   */
  const GNIO_AddressRule * address_rule;
  /** With `tls`, a session to offer the server (::GNIO_TlsSession), or NULL.
   *  The dial holds a reference until its outcome. One that cannot be offered
   *  is passed over, and the handshake is a full one. It is not part of the
   *  pool key. ::GNIO_ERR_INVALID without `tls`. */
  GNIO_TlsSession * session;
  /** With `session`, nonzero to offer early data too
   *  (GNIO_TlsStart::offer_early_data). ::GNIO_ERR_INVALID without `tls`. */
  int offer_early_data;
} GNIO_DialOptions;

/**
 * @brief One row of the policy table of RFC 6724, section 2.1. An address has
 *        the precedence and label of the row with the longest prefix it lies
 *        in (the first such row, of several alike). An IPv4 address is looked
 *        up as its IPv4-mapped form (section 3.2), and an IPv4 prefix means
 *        the mapped prefix.
 */
typedef struct GNIO_AddressPolicy {
  GNIO_AddressPrefix prefix; ///< The addresses the row is for.
  uint32_t precedence;       ///< Rule 6: a higher one is tried first.
  uint32_t label;            ///< Rule 5: matched against the source's.
} GNIO_AddressPolicy;

/**
 * @brief The default policy table of RFC 6724, section 2.1, to start a
 *        changed one from.
 *
 * @param out Receives up to @p capacity rows; may be NULL with 0.
 * @param capacity The room in @p out.
 * @return How many rows the table has.
 */
GNIO_API size_t gnio_address_policy_default(GNIO_AddressPolicy * out,
    size_t capacity);

/** @brief A dialer's settings. */
typedef struct GNIO_DialerConfig {
  /** The resolver; NULL for the system's, which the dialer owns. */
  const GNIO_Resolver * resolver;
  /** Destroy a `resolver` given above when the dialer is destroyed. */
  bool own_resolver;
  /** Where the dialer and its connections allocate; NULL for the default.
   *  Ignored when `budget` is set. */
  const GNIO_Allocator * allocator;
  /**
   * A memory budget to allocate from, or NULL: a server's, to hold its
   * outgoing connections under the same limit. A dial is refused while the
   * budget is pressed (gnio_budget_pressed()). The budget's owner sets the
   * share at which that is; `limits.budget_pressure_permille` is not read
   * here. A dialer on a server's budget must be destroyed, and its
   * connections gone, before the server can be. After a TLS failure a
   * connection's memory is held for up to two seconds more, on a loop that has
   * to run meanwhile, and nothing tells of its end: until then
   * gnio_server_destroy() refuses, and is to be called again. Destroying the
   * loop releases the memory at once.
   */
  GNIO_Budget * budget;
  const GNIO_Clock * clock; ///< NULL for the system's.
  /** `hold_bytes`, `max_output_bytes`, `max_unsent_bytes` and
   *  `max_unread_bytes` of each connection, `max_dial_lookups` and `first_address_family_count`. */
  GNIO_Limits limits;
  /** `dial_ms`, `resolution_delay_ms`, `connection_attempt_delay_ms`
   *  `hop_ms` and `handshake_ms`. */
  GNIO_Timeouts timeouts;
  GNIO_EndHook end_hook;    ///< Called as each dialed connection ends.
  /** NULL to connect sockets; a test's own (script.h). */
  const GNIO_Connector * connector;
  /** cutil's settings for the system resolver the dialer makes when
   *  `resolver` is NULL, or NULL for its defaults; not read otherwise.
   *  `max_queued` is raised so that `max_dial_lookups` lookups, each one of
   *  IPv6 and one of IPv4, can all wait. */
  const GCU_Resolver_Config * resolver_config;
  /** The policy table a name's addresses are ordered by (RFC 6724, section
   *  2.1), `policy_count` rows, or NULL for the default. Copied. It must
   *  have a row of no bits for IPv6 (`::/0`), so that every address has a
   *  row. */
  const GNIO_AddressPolicy * policy;
  size_t policy_count;
} GNIO_DialerConfig;

/** @brief Counts kept by a dialer; see gnio_dialer_stats(). */
typedef struct GNIO_DialerStats {
  uint64_t dials;            ///< Dials accepted by the call that made them.
  uint64_t attempts;         ///< Connection attempts started.
  uint64_t lookups;          ///< Lookups started.
  uint64_t lookups_in_flight; ///< Lookups not yet answered or canceled.
  uint64_t connected;        ///< Dials that gave a connection.
  uint64_t canceled;         ///< Dials canceled.
  uint64_t refused_pressure; ///< Refused because the budget was pressed.
  /** Dials by name refused with ::GNIO_ERR_LIMIT: at `max_dial_lookups`, or
   *  by the resolver's own limit. */
  uint64_t refused_lookups;
  /** Dials that failed with ::GNIO_ERR_IO, by ::GNIO_DialFailure. */
  uint64_t failures[GNIO_DIAL_FAILURE_COUNT];
  uint64_t handshakes_started;   ///< As in GNIO_ServerStats.
  uint64_t handshakes_completed; ///< As in GNIO_ServerStats.
  uint64_t handshakes_failed;    ///< As in GNIO_ServerStats.
  uint64_t handshakes_timed_out; ///< As in GNIO_ServerStats.
  uint64_t ends[GNIO_END_COUNT]; ///< Dialed connections ended, by reason.
  uint64_t bytes_in;             ///< Read by dialed connections.
  uint64_t bytes_out;            ///< Taken by their transports.
} GNIO_DialerStats;

/** @brief Set every field of @p config to its default. */
GNIO_API void gnio_dialer_config_default(GNIO_DialerConfig * config);

/**
 * @brief Make a dialer.
 *
 * @param config The settings, copied; the resolver, connector, budget and
 *        clock it names must outlive the dialer.
 * @param out_dialer The dialer.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID (a NULL argument,
 *         `connection_attempt_delay_ms` outside 10 to 2000,
 *         `first_address_family_count` 0, `resolution_delay_ms` above
 *         `dial_ms`, `dial_ms` 0, `hold_bytes` or `max_output_bytes`
 *         0, `max_dial_lookups` 0, a `policy` with no `::/0` row or a row whose
 *         family or `bits` is out of range); ::GNIO_ERR_UNSUPPORTED (no resolver
 *         or connector was given and this build has no loop); ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_dialer_create(const GNIO_DialerConfig * config,
    GNIO_Dialer ** out_dialer);

/**
 * @brief Destroy a dialer that has nothing outstanding.
 *
 * Connections it dialed are their owners' and are not touched.
 *
 * @param dialer The dialer; NULL does nothing and is ::GNIO_OK.
 * @param out_outstanding On ::GNIO_ERR_REFUSED, what
 *        gnio_dialer_outstanding() counts; may be NULL.
 * @return ::GNIO_OK; ::GNIO_ERR_REFUSED while a dial, or the release of a
 *         canceled or finished one, is outstanding, and always from inside
 *         an `on_dialed`.
 */
GNIO_API GNIO_Result gnio_dialer_destroy(GNIO_Dialer * dialer,
    size_t * out_outstanding);

/** @brief The dials not yet released: in progress, or waiting for a
 *         canceled attempt's socket to complete. */
GNIO_API size_t gnio_dialer_outstanding(GNIO_Dialer * dialer);

/** @brief The dialer's counts. */
GNIO_API GNIO_Result gnio_dialer_stats(GNIO_Dialer * dialer,
    GNIO_DialerStats * out_stats);

/**
 * @brief Dial a name.
 *
 * The name is an A-label name (RFC 5890, section 2.3.2.1) or an IP literal,
 * IPv6 in brackets: 1 to 253 bytes of printable ASCII without spaces, one
 * trailing dot allowed beyond them. A literal is not looked up.
 *
 * Nothing is told from inside this call: `on_dialed` runs later, from the
 * loop (or from gnio_dialer_tick()).
 *
 * @param dialer The dialer.
 * @param loop The calling thread's loop; NULL only for a dialer that was given
 *        a connector and a resolver that need none.
 * @param name The name; copied.
 * @param name_len Its length.
 * @param port The port.
 * @param options The settings; copied.
 * @param out_dial The dial; may be NULL.
 * @return ::GNIO_OK, and `on_dialed` follows unless the dial is canceled;
 *         ::GNIO_ERR_INVALID (a bad argument or name; a call from inside
 *         this dialer's resolver); ::GNIO_ERR_LIMIT (`max_dial_lookups` in
 *         flight, or the resolver at a limit of its own);
 *         ::GNIO_ERR_REFUSED (the budget is pressed); ::GNIO_ERR_OOM; what
 *         the resolver's `start` returned.
 */
GNIO_API GNIO_Result gnio_dial_name(GNIO_Dialer * dialer, GCU_Loop * loop,
    const char * name, size_t name_len, uint16_t port,
    const GNIO_DialOptions * options, GNIO_Dial ** out_dial);

/**
 * @brief Dial one of a list of addresses, raced in the order given with the
 *        same stagger. No resolver is called.
 *
 * @param dialer The dialer.
 * @param loop As for gnio_dial_name().
 * @param addresses The addresses, each with its port; copied. Those past the
 *        128th of a family are ignored.
 * @param count How many; at least 1.
 * @param options The settings. TLS needs `tls_host`.
 * @param out_dial The dial; may be NULL.
 * @return As gnio_dial_name(), without the lookup cap.
 */
GNIO_API GNIO_Result gnio_dial_address(GNIO_Dialer * dialer, GCU_Loop * loop,
    const GCU_Socket_Address * addresses, size_t count,
    const GNIO_DialOptions * options, GNIO_Dial ** out_dial);

/**
 * @brief Cancel a dial, finally: `on_dialed` is not called.
 *
 * Its lookups are canceled and its attempts are asked to stop; a socket is
 * closed once its attempt has completed, and until then the dialer counts
 * the dial as outstanding. A cancel from a callback of the dial's own
 * connection, which can come before `on_dialed` (`on_open` of a dial without
 * TLS), is as final: the connection is destroyed, its protocol having
 * `on_end` with ::GNIO_END_LOCAL.
 *
 * The handle dies when `on_dialed` returns, and when a cancel succeeds: it
 * must not be passed to any call after either. Forget it in `on_dialed`.
 *
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL, and from inside the dial's
 *         own `on_dialed`, where the outcome has been told.
 */
GNIO_API GNIO_Result gnio_dial_cancel(GNIO_Dial * dial);

/** @brief The earliest time a dial without a loop has something to do, on
 *         the dialer's clock; ::GNIO_NEVER for none. */
GNIO_API uint64_t gnio_dialer_next_wakeup(GNIO_Dialer * dialer);

/** @brief Do what is due for the dials that have no loop, each at most once.
 *         A dial made during the call, from an outcome say, is left to the
 *         next call. */
GNIO_API GNIO_Result gnio_dialer_tick(GNIO_Dialer * dialer);

/** @brief The key two dials to the same place by the same means share. */
typedef struct GNIO_PoolKey {
  const char * scheme;  ///< The caller's, borrowed.
  char host[254];       ///< The dialed name, lower case, as dialed.
  uint16_t port;        ///< The port.
  const GNIO_TlsEndpoint * tls; ///< The endpoint, or NULL.
  /** The name TLS is given, lower case, without a trailing dot; empty
   *  without TLS. */
  char tls_host[254];
  const GNIO_Route * route; ///< The route, borrowed, or NULL.
} GNIO_PoolKey;

/**
 * @brief The pool key of a dial.
 *
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID (as gnio_dial_name(), or a NULL
 *         `scheme`).
 */
GNIO_API GNIO_Result gnio_dial_pool_key(const char * scheme,
    const char * name, size_t name_len, uint16_t port,
    const GNIO_DialOptions * options, GNIO_PoolKey * out_key);

/** @brief Whether two keys name the same place and means; names compare
 *         without regard to ASCII case (RFC 4343). */
GNIO_API bool gnio_pool_key_equal(const GNIO_PoolKey * a,
    const GNIO_PoolKey * b);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_DIAL_H
