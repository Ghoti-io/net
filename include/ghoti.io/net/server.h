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
 * @file server.h
 *
 * Listening: a server, the event loops it runs connections on, its
 * listeners, the caps on what it accepts, and stopping it.
 *
 * A server owns a memory budget, a set of cutil event loops (each run by one
 * thread), and listeners. Each listener accepts on the first loop attached
 * that is not being destroyed, and hands every connection it accepts to the
 * least-loaded loop, which then owns it for its whole life: a socket is used
 * by one loop only, and is not touched before the loop it is handed to takes
 * it. On that loop the
 * listener's `on_accept` chooses the protocol, and a ::GNIO_Conn runs it
 * over the socket.
 *
 * Every accepted connection is counted against the total
 * (`max_connections`) and against its client (`max_connections_per_address`,
 * an IPv4-mapped IPv6 address counted as its IPv4 address and IPv6 per /64;
 * or `max_connections_per_proxy` for a listed forwarding proxy, and for a
 * PROXY header that names no client: `LOCAL`, `UNKNOWN`, or an address
 * this library does not carry, which leave the proxy's own address). A
 * connection past a cap is closed at once, by a reset, and counted; the
 * listener goes on accepting. A lowered cap applies to new connections.
 *
 * Accept errors that mean the process or the system is out of a resource
 * (descriptors, buffers, memory) pause the listener, 10 ms at first and
 * doubling to 1 s, rather than spin; each is counted and reported.
 *
 * Stopping always finishes: listeners close, every connection is told
 * (`on_stop`), and when the drain time passes every one still open is ended
 * (::GNIO_END_STOPPED); should the drain timer not start, at once.
 */

#ifndef GHOTI_IO_GNIO_SERVER_H
#define GHOTI_IO_GNIO_SERVER_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/observe.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A server: its budget, loops, listeners and caps. */
typedef struct GNIO_Server GNIO_Server;

/** An event loop attached to a server. */
typedef struct GNIO_Loop GNIO_Loop;

/** A listening socket of a server. */
typedef struct GNIO_Listener GNIO_Listener;

/**
 * @brief Whether an address lies in one of a list of prefixes: the rule a
 *        server applies to `proxy_sources` and `forwarders`.
 *
 * An IPv4-mapped IPv6 address is its IPv4 address, in the prefix as in the
 * address: an IPv4 prefix matches an IPv4 client however it arrived, and an
 * IPv6 prefix matches none, `::/0` included. A prefix of 96 bits or more
 * inside `::ffff:0:0/96` is the IPv4 prefix of 96 bits fewer. Neither the port
 * nor the zone is compared. A prefix that cannot be one (no family, or more
 * bits than the family's addresses have) matches nothing.
 *
 * @param list The prefixes. May be NULL when @p count is 0.
 * @param count How many.
 * @param address The address. NULL matches nothing.
 * @return Whether any prefix holds the address.
 */
GNIO_API bool gnio_prefix_match(const GNIO_AddressPrefix * list, size_t count,
    const GCU_Socket_Address * address);

/**
 * @brief Read an address prefix: `10.0.0.0/8`, `2001:db8::/32`.
 *
 * An address, a slash and how many of its leading bits count, as RFC 4291,
 * sections 2.2 and 2.3, writes them (an IPv4 address as four decimal numbers),
 * and nothing before, between or after them. A prefix usually says whom to trust, so text
 * that could be read in two ways is refused, on every system alike:
 *
 * - no length: `10.0.0.1` may be one host (`10.0.0.1/32`) or a network whose
 *   length was left out;
 * - bits set beyond the length: `10.0.0.1/8` may be that host or `10.0.0.0/8`;
 * - a leading zero in a decimal number, which some readers take for octal:
 *   `010.0.0.0/8`, `10.0.0.0/08`. A group of an IPv6 address may have them, up
 *   to its four digits;
 * - a zone (`fe80::%eth0/64`): gnio_prefix_match() does not compare zones, so
 *   the prefix would match on every link;
 * - a prefix of IPv4-mapped addresses alone (`::ffff:10.0.0.0/104`): it may be
 *   meant for the clients of a dual-stack listener only, or for IPv4 clients.
 *   The IPv4 prefix (`10.0.0.0/8`) says the second, which is all that can be
 *   matched.
 *
 * An IPv6 prefix may end in a dotted quad (`64:ff9b::192.0.2.0/120`). `::/0`
 * is every IPv6 address and no IPv4 one, mapped or not.
 *
 * @param text The text. It need not end with a zero octet.
 * @param length How many octets of it to read; all of them are the prefix.
 * @param out_prefix Receives the prefix, its port and zone 0; not written on
 *        failure.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL; ::GNIO_ERR_FORMAT for text
 *         that is not one.
 */
GNIO_API GNIO_Result gnio_prefix_parse(const char * text, size_t length,
    GNIO_AddressPrefix * out_prefix);

/** @brief Who a connection is with, as `on_accept` and gnio_conn_info()
 *         report it. */
typedef struct GNIO_ConnInfo {
  /** The client: from the PROXY header on a listener that takes one, else
   *  the socket's peer. */
  GCU_Socket_Address peer;
  /** The address the client connected to: from the PROXY header on a
   *  listener that takes one, else the socket's own. */
  GCU_Socket_Address local;
  /** The socket's peer: the proxy, on a PROXY listener. */
  GCU_Socket_Address socket_peer;
  /** The socket's own address. */
  GCU_Socket_Address socket_local;
  /** A PROXY header named `peer` and `local`. False for a header that
   *  keeps the connection's own (a health check's `LOCAL`, `UNKNOWN`). */
  bool proxied;
  /** The listener's name, as configured. */
  const char * listener_name;
  /** The loop the connection runs on; NULL for a dialed connection, which is
   *  no server's: see gnio_conn_loop(). */
  GNIO_Loop * loop;
  /** The application's settings (`GNIO_SettingsData.data`) that were in
   *  force when the connection was accepted, with the limits and timeouts it
   *  was accepted under; NULL when there were none. **Valid only during
   *  `on_accept`**, and NULL afterwards: a protocol copies what it needs. */
  const void * settings;
} GNIO_ConnInfo;

/**
 * @brief A listener's choice of protocol for a new connection, called on
 *        the loop the connection was handed to, before it starts.
 *
 * @param ctx The listener's `ctx`.
 * @param info Who the connection is with; valid for the connection's life.
 * @param out_handler Receives the protocol's callbacks (`on_data`
 *        required).
 * @param out_conn_ctx Receives the context passed to them.
 * @return ::GNIO_OK to take the connection; anything else closes it (a
 *         reset) and counts it as refused by the protocol.
 */
typedef GNIO_Result (*GNIO_AcceptCallback)(void * ctx,
    const GNIO_ConnInfo * info, GNIO_ConnHandler * out_handler,
    void ** out_conn_ctx);

/**
 * @brief A listener is finished with: `ctx` and the TLS endpoint are the
 *        caller's alone again.
 *
 * Called once for each listener gnio_server_listen() or
 * gnio_server_adopt_listener() returned, and never for a call of theirs that
 * failed. A listener closes when it is asked to (gnio_listener_close()), when
 * the server stops, when the loop that accepts for it is destroyed and when it
 * fails (::GNIO_SERVER_EVENT_LISTENER_FAILED, which is told first). The call comes
 * once it has closed and the last connection it accepted has been freed, each
 * after its `on_end` and the end hook. From then on:
 *
 * - its socket is closed and no accept of its is in flight;
 * - `on_accept` is not called again, and no connection whose handler
 *   `on_accept` gave is left;
 * - net holds no use of `GNIO_ListenerConfig.tls` for this listener: the
 *   endpoint may be destroyed, from inside the call included, unless
 *   something else of the caller's holds it.
 *
 * It is called on a thread of one of the server's loops (the one that runs
 * it, or that destroys it), under no lock of net's, and never from inside a
 * callback of one of the listener's connections. From inside it the server
 * may be listened on, stopped and read; gnio_server_detach_loop() is
 * ::GNIO_ERR_REFUSED inside it, and gnio_server_destroy() is
 * ::GNIO_ERR_REFUSED until it has returned, so every listener's call has
 * returned once a destroy succeeds. `listener` itself stays valid until then,
 * or, once given back with gnio_listener_close(), until this call returns.
 *
 * The call may come before the listen that made the listener has returned
 * (on another thread, or for a listener whose first accept fails), but never
 * before that listen has written `out_listener` and, for
 * gnio_server_adopt_listener(), closed the caller's handle.
 *
 * @param ctx `GNIO_ListenerConfig.ctx`.
 * @param listener The listener.
 */
typedef void (*GNIO_ListenerClosedCallback)(void * ctx,
    GNIO_Listener * listener);

/** @brief How a listener accepts. */
typedef struct GNIO_ListenerConfig {
  /** A name for logs and `GNIO_ConnInfo`; copied. NULL is "". */
  const char * name;
  /** The backlog passed to listen; 0 or less lets the system choose. */
  int backlog;
  /** An IPv6 listener also takes IPv4 clients, as IPv4-mapped addresses
   *  (`IPV6_V6ONLY` off). Ignored for IPv4 and for an adopted socket. */
  bool dual_stack;
  /** Required. */
  GNIO_AcceptCallback on_accept;
  /** Passed to `on_accept`. */
  void * ctx;
  /**
   * Every connection must begin with a PROXY header (versions 1 and 2, see
   * `proxy.h`), from a source in `proxy_sources`. A connection from any
   * other source is closed at accept; one whose bytes are not a valid
   * header, or whose header is not complete within
   * `GNIO_Timeouts.proxy_header_ms`, is closed. The header is never guessed
   * at: a connection without one is not taken for a direct client.
   */
  bool proxy_protocol;
  /** The sources a PROXY header is accepted from; copied. At least one
   *  when `proxy_protocol` is set. gnio_prefix_parse() reads one. */
  const GNIO_AddressPrefix * proxy_sources;
  /** How many. */
  size_t proxy_source_count;
  /**
   * Proxies whose clients are named only inside the protocol (a forwarding
   * HTTP proxy): a connection from one is counted against
   * `max_connections_per_proxy` under the proxy's address, instead of
   * against `max_connections_per_address`. Copied. Not used on a PROXY
   * listener, whose connections are counted under the client the header
   * names, or, for a header that names none, under the proxy's address
   * against `max_connections_per_proxy`.
   */
  const GNIO_AddressPrefix * forwarding_proxies;
  /** How many. */
  size_t forwarding_proxy_count;
  /**
   * Serve TLS from the start of every connection, with this endpoint's
   * current context: the protocol's `on_open` comes when the handshake
   * completes (gnio_conn_start_tls()). The handshake must complete within
   * `GNIO_Timeouts.handshake_ms` of the accept, and is counted against the
   * loop's `max_handshakes_per_loop`. NULL for plaintext. The endpoint is
   * held, and refuses its own destruction, until the listener has closed
   * (gnio_listener_close(), gnio_server_stop()) and every connection it accepted has ended:
   * so an endpoint allocated from gnio_server_budget() is destroyed after
   * stop and join and before gnio_server_destroy(). A client-role endpoint
   * is ::GNIO_ERR_INVALID.
   */
  GNIO_TlsEndpoint * tls;
  /** Told once, when the listener has closed and its connections are gone;
   *  NULL for no telling. See ::GNIO_ListenerClosedCallback. */
  GNIO_ListenerClosedCallback on_closed;
} GNIO_ListenerConfig;

/** @brief What a server reports through `on_event`. */
typedef enum GNIO_ServerEventKind {
  /** An accept failed for want of a resource; the listener pauses
   *  `delay_ms` before the next. */
  GNIO_SERVER_EVENT_ACCEPT_BACKOFF = 1,
  /** The listener is closed: an accept failed in a way that means the
   *  listening socket itself is unusable, or a failed accept could be
   *  neither paused (no memory for the pause's timer) nor retried at once
   *  without spinning. `os_error` is the accept's error. The listening
   *  socket has been closed by the time this is reported, so a client
   *  connecting afterwards is refused by the system. Listening again with
   *  gnio_server_listen() is the recovery. */
  GNIO_SERVER_EVENT_LISTENER_FAILED,
  /** A listener given back with gnio_listener_close() has closed its socket:
   *  a client connecting afterwards is refused by the system, unless another
   *  handle keeps the socket open, and the address can be listened on again.
   *  Once for each such call, and before the listener's `on_closed` unless
   *  that had already been told. A listener closed by other means and not
   *  given back is not reported here. */
  GNIO_SERVER_EVENT_LISTENER_CLOSED,
} GNIO_ServerEventKind;

/** @brief An event, valid during the `on_event` call. */
typedef struct GNIO_ServerEvent {
  GNIO_ServerEventKind kind; ///< What happened.
  const char * listener;     ///< The listener's name.
  int os_error;              ///< The system's error code; 0 for memory.
  uint64_t delay_ms;         ///< The pause, for a backoff.
} GNIO_ServerEvent;

/** @brief A server's configuration. */
typedef struct GNIO_ServerConfig {
  /** The caps, the connection buffers and the budget. */
  GNIO_Limits limits;
  /** The timeouts. */
  GNIO_Timeouts timeouts;
  /** Where the budget allocates from; NULL is gnio_allocator_default(). It
   *  is used from every loop's thread at once, so it must be safe to. */
  const GNIO_Allocator * allocator;
  /** Called on a loop's thread for each event, or from inside
   *  gnio_listener_close() for a listener that had closed already; may be
   *  NULL. Must not block. */
  void (*on_event)(void * ctx, const GNIO_ServerEvent * event);
  /** Called once, on the thread of the last loop to drain, when a stop has
   *  finished; may be NULL. */
  void (*on_stopped)(void * ctx);
  /** Passed to `on_event` and `on_stopped`. */
  void * ctx;
  /** Called as each connection ends (observe.h); none by default. */
  GNIO_EndHook end_hook;
} GNIO_ServerConfig;

/** @brief Counts kept by a server; see gnio_server_stats(). */
typedef struct GNIO_ServerStats {
  /** Open now: handed off or running, or ended by a TLS failure of which
   *  the peer is still being told. One of the last gives its place to a new
   *  connection that would be past a cap, and is not a reason to refuse it. */
  uint64_t connections;
  uint64_t handoffs;             ///< Handed to a loop that has not taken them.
  uint64_t accepted;             ///< Accepted and counted, in all.
  uint64_t refused_total;        ///< Closed past `max_connections`.
  uint64_t refused_address;      ///< Closed past `max_connections_per_address`.
  uint64_t refused_proxy;        ///< Closed past `max_connections_per_proxy`.
  /** Closed for want of memory: also each connection reset from the
   *  backlog when the accept itself could not allocate its socket. */
  uint64_t refused_memory;
  /** Closed because the budget was pressed (`budget_pressure_permille`). */
  uint64_t refused_pressure;
  uint64_t refused_source;       ///< PROXY listener: closed, from an unlisted source.
  uint64_t refused_header;       ///< PROXY listener: no valid header in time.
  uint64_t refused_by_protocol;  ///< Closed because `on_accept` declined.
  uint64_t refused_stopping;     ///< Closed because the server was stopping.
  uint64_t accept_errors;        ///< Accepts that failed.
  uint64_t backoffs;             ///< Pauses after an accept failed.
  uint64_t stopped_at_deadline;  ///< Ended by a stop's drain time.
  uint64_t handshakes;           ///< TLS handshakes in progress, all loops.
  /** TLS handshakes never started: their loop was at
   *  `max_handshakes_per_loop`, and the connection was ended. */
  uint64_t refused_handshakes;
  /** TLS handshakes begun on the server's connections; one refused by the
   *  loop's cap is not begun. */
  uint64_t handshakes_started;
  uint64_t handshakes_completed; ///< Handshakes that completed.
  /** Handshakes that ended before completing, other than at their
   *  deadline. */
  uint64_t handshakes_failed;
  uint64_t handshakes_timed_out; ///< Handshakes ended by their deadline.
  /** Started connections ended, by reason. */
  uint64_t ends[GNIO_END_COUNT];
  uint64_t bytes_in;  ///< Read by the server's connections, over TLS as ciphertext.
  uint64_t bytes_out; ///< Taken by their transports, likewise.
} GNIO_ServerStats;

/**
 * @brief Set every field of @p config to its default: the limits and
 *        timeouts of gnio_limits_default() and gnio_timeouts_default(), the
 *        default allocator, and no callbacks.
 *
 * @param config The struct to fill; NULL does nothing.
 */
GNIO_API void gnio_server_config_default(GNIO_ServerConfig * config);

/**
 * @brief Create a server, with a budget of `limits.budget_bytes`, pressed
 *        at `limits.budget_pressure_permille` of it.
 *
 * While the budget is pressed (gnio_budget_pressed()) every listener resets
 * each connection it accepts, and counts it in `refused_pressure`.
 *
 * @param config The configuration, copied; NULL is the default.
 * @param out_server Receives the server.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p out_server, a
 *         `hold_bytes` or `max_output_bytes` of zero, a `proxy_header_ms` of
 *         zero, or a `budget_pressure_permille` over 1000 (0 selects
 *         875); ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_server_create(const GNIO_ServerConfig * config,
    GNIO_Server ** out_server);

/**
 * @brief Attach a loop: the server will hand it connections. The first
 *        loop attached that is still running when a listener starts also
 *        accepts, for every listener. On the loop's thread.
 *
 * The loop's thread must go on running it (gcu_loop_run()) until the
 * server has stopped. If accepted sockets reach this loop from another,
 * the loop's allocator frees them; the accepting loop's allocator, which
 * allocated them, must therefore be safe to use from every loop's thread.
 *
 * The server keeps one timer of its own in flight on the loop for as long as
 * it is attached, which never fires in practice: destroying the loop
 * cancels it, and from its completion on the server posts nothing more to
 * the loop and hands it no connection. So a loop may be destroyed while
 * attached; what was queued to it is cancelled with it (hand-offs closed,
 * their caps returned), every connection on it is ended, its `on_end` called
 * from inside the destroy with ::GNIO_END_IO unless it was already ending for
 * another reason, and the other loops go on.
 *
 * @param server The server.
 * @param loop The loop.
 * @param out_loop Receives the server's handle for it.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL, a call from another
 *         thread than the loop's, or a server stopping; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_server_attach_loop(GNIO_Server * server,
    GCU_Loop * loop, GNIO_Loop ** out_loop);

/**
 * @brief Detach a loop: the server hands it nothing more. On the loop's
 *        thread, or after the cutil loop is destroyed (which cancels the
 *        hand-offs still queued to it, closing their sockets and returning
 *        their caps).
 *
 * Detached after the destroy, the handle is freed at once. Detached on the
 * loop's thread before it, the server's timer there is cancelled and the
 * handle is freed when that completes: on the loop's next iteration, or in
 * its destroy. Until then gnio_server_destroy() counts it as outstanding.
 *
 * @param loop The loop; NULL does nothing.
 * @return ::GNIO_OK, @p loop no longer usable; ::GNIO_ERR_REFUSED while
 *         connections run on it, hand-offs are queued to it, listeners
 *         accept on it, or a stop's work posted to it has not run (destroy
 *         the cutil loop, or let it finish), and from inside any `on_closed`,
 *         which may be running in the middle of the server's work on the
 *         loop (in the loop's destroy, say): detach after it has returned.
 */
GNIO_API GNIO_Result gnio_server_detach_loop(GNIO_Loop * loop);

/**
 * @brief The cutil loop behind a server's loop handle: where a protocol
 *        posts work (gcu_loop_post()) to run on a connection's loop thread.
 *
 * An accepted connection's handle is `GNIO_ConnInfo.loop` (gnio_conn_loop()
 * gives the cutil loop of any connection); this is the way to reach the
 * loops gnio_server_run_threads() made, which the caller never sees
 * otherwise. Valid while the handle is: until the loop is detached, which
 * for a loop of gnio_server_run_threads() is after its last connection has
 * ended.
 *
 * @param loop The handle; NULL gives NULL.
 * @return The cutil loop, or NULL.
 */
GNIO_API GCU_Loop * gnio_loop_cutil(const GNIO_Loop * loop);

/**
 * @brief Run @p count loops on threads of the server's own, each created
 *        with the budget's allocator, attached, and run until the server's
 *        stop has drained it; then each is destroyed and detached.
 *        gnio_server_join() waits for them.
 *
 * Two calls at once are taken one after the other.
 *
 * @param server The server.
 * @param count How many; at least 1.
 * @return ::GNIO_OK once every loop is attached; ::GNIO_ERR_INVALID;
 *         ::GNIO_ERR_OOM; ::GNIO_ERR_IO when a thread or loop could not be
 *         started (those already started keep running: stop and join).
 */
GNIO_API GNIO_Result gnio_server_run_threads(GNIO_Server * server,
    size_t count);

/**
 * @brief Wait for the server's threads to finish, which they do once a stop
 *        has drained their loops. Not from one of those threads.
 *
 * @param server The server.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_server_join(GNIO_Server * server);

/**
 * @brief Listen on @p address and accept with @p config.
 *
 * The socket is bound with `SO_REUSEADDR` (so that a restarted server can
 * bind while old connections linger in `TIME_WAIT`) and listens at once;
 * accepting starts on the accepting loop. Callable from any thread, once a
 * loop is attached.
 *
 * @param server The server.
 * @param address Where; port 0 lets the system choose
 *        (gnio_listener_address() reports it).
 * @param config How to accept; copied.
 * @param out_listener Receives the listener; may be NULL.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL, no `on_accept`, a PROXY
 *         listener with no sources, a prefix out of range, no loop
 *         attached, or a server stopping; ::GNIO_ERR_IO when the system
 *         refused (an address in use, say; gcu_error_last() has its code);
 *         ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_server_listen(GNIO_Server * server,
    const GCU_Socket_Address * address, const GNIO_ListenerConfig * config,
    GNIO_Listener ** out_listener);

/**
 * @brief Accept on a listening socket this process did not create: one
 *        inherited (gnio_inherited_from_environment(), or a descriptor a
 *        parent passed on), checked by cutil's gcu_socket_adopt() to be a
 *        listening TCP socket, and here to be of @p family.
 *
 * @param server The server.
 * @param native The socket. On success it is the server's: the server
 *        works through a copy of the handle and closes this one, so its
 *        number is not to be used again. On any failure it is still the
 *        caller's, open and unchanged (it is never adopted itself).
 * @param family ::GCU_SOCKET_IPV4 or ::GCU_SOCKET_IPV6: the family it must
 *        be; 0 takes either.
 * @param config As for gnio_server_listen(); `dual_stack` is ignored.
 * @param out_listener Receives the listener; may be NULL.
 * @return As gnio_server_listen(), with ::GNIO_ERR_INVALID also for a
 *         handle that is not a listening stream socket, or is of another
 *         family, and ::GNIO_ERR_UNSUPPORTED for a socket of a family or
 *         protocol cutil cannot represent.
 */
GNIO_API GNIO_Result gnio_server_adopt_listener(GNIO_Server * server,
    GCU_Socket_Native native, GCU_Socket_Family family,
    const GNIO_ListenerConfig * config, GNIO_Listener ** out_listener);

/**
 * @brief Accept on a listening socket another process described with cutil's
 *        gcu_socket_share(): how one process passes a listener to another on
 *        Windows, where a handle's number means nothing elsewhere.
 *
 * The other process holds the socket too and closes its own handle when it
 * likes. Until it does, the socket goes on listening whatever this server
 * does.
 *
 * **One server, once.** Windows ties a socket to the first completion port it
 * is used with, for as long as any process has it open. So the process that
 * passes a listener must only have made it (bound and listening) and never have
 * accepted on it with an event loop, and a socket one server has taken cannot
 * be passed to a second, even after the first has ended: make a new socket for
 * that. A listener that comes too late is reported as
 * ::GNIO_SERVER_EVENT_LISTENER_FAILED, not by this call, since the loop finds
 * it out.
 *
 * @param server The server.
 * @param shared The description, made for this process and not used before.
 *        It opens one socket only: whatever the result, do not pass it again,
 *        except after ::GNIO_ERR_INVALID for a NULL or a refused @p config or
 *        @p family, which open nothing. On any failure after the socket was
 *        opened it is closed, and the other process's is not affected.
 * @param family As for gnio_server_adopt_listener().
 * @param config As for gnio_server_adopt_listener().
 * @param out_listener Receives the listener; may be NULL.
 * @return As gnio_server_adopt_listener(), with ::GNIO_ERR_INVALID also for a
 *         description that is not one, ::GNIO_ERR_IO when the system did not
 *         open it (used already, or meant for another process), and
 *         ::GNIO_ERR_UNSUPPORTED on every platform but Windows, where a
 *         descriptor is passed as itself.
 */
GNIO_API GNIO_Result gnio_server_adopt_shared_listener(GNIO_Server * server,
    const GCU_Socket_Shared * shared, GCU_Socket_Family family,
    const GNIO_ListenerConfig * config, GNIO_Listener ** out_listener);

/**
 * @brief The address a listener is bound to (its port, when the system
 *        chose it).
 *
 * @param listener The listener.
 * @param out Receives the address.
 * @return ::GNIO_OK, or ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_listener_address(const GNIO_Listener * listener,
    GCU_Socket_Address * out);

/**
 * @brief Close one listener and give it back, while the server and its other
 *        listeners go on.
 *
 * The call only asks: the loop that accepts for the listener closes the
 * socket, and ::GNIO_SERVER_EVENT_LISTENER_CLOSED says that it has, from when
 * the address can be listened on again. For a listener that had closed already
 * (it failed, the server stopped, its loop was destroyed) the event comes from
 * inside this call. Either way it comes once.
 *
 * - Connections the listener accepted go on, one whose accept had completed
 *   and one still on its way to its loop included. A client that the system
 *   had connected and the listener had not accepted is refused by the system,
 *   as at a stop.
 * - `on_closed` comes as ever: once those connections are gone.
 * - A stop that comes meanwhile closes the listener with the others, and ends
 *   its connections as it ends theirs.
 * - For an adopted listener it is the server's handle that is closed. When
 *   another process holds one to the same socket (the parent that passed it
 *   on), the socket goes on listening and its clients wait for that process.
 *
 * Callable from any thread, from inside a callback too, and once for each
 * listener. **The listener is not the caller's to use from the call on**, except
 * in the `on_closed` that is still to come: net frees it after that. One never
 * given back is freed by gnio_server_destroy(), so a server that opens and
 * closes listeners as it runs gives each back, a failed one too.
 *
 * @param listener The listener.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL; ::GNIO_ERR_IO when the system
 *         would not wake the loop: nothing has changed then, the listener is
 *         open and the caller's still, and the call can be made again.
 *         ::GNIO_ERR_REFUSED for a listener given back already that has not
 *         been freed yet, which no caller is to rely on.
 */
GNIO_API GNIO_Result gnio_listener_close(GNIO_Listener * listener);

/**
 * @brief Change the server's limits. The caps apply to connections accepted
 *        from now on, and a lowered cap closes none that are open; the
 *        buffer sizes apply to new connections; the budget's limit and
 *        pressure share change at once (gnio_budget_set_limit(),
 *        gnio_budget_set_pressure()). Callable from any thread.
 *
 * @param server The server.
 * @param limits The new limits; copied.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL, a `hold_bytes` or
 *         `max_output_bytes` of zero, or a `budget_pressure_permille`
 *         over 1000 (0 selects 875); nothing changes.
 */
GNIO_API GNIO_Result gnio_server_set_limits(GNIO_Server * server,
    const GNIO_Limits * limits);

/**
 * @brief An application's own settings, kept with the server's: a layer above
 *        the server that has settings of its own gives them here, so that a
 *        connection is told the ones that were in force when it was accepted.
 *
 * A connection is asked for its protocol some time after its accept: on
 * another loop, and on a PROXY listener only once the header has arrived,
 * which the client times. A change made in between is not that connection's.
 */
typedef struct GNIO_SettingsData {
  /** Handed to `on_accept` as `GNIO_ConnInfo.settings`. Not NULL. */
  void * data;
  /**
   * Called once with @p data, when a later change has replaced it and every
   * connection accepted under it has been asked for its protocol or has
   * ended, or when the server is destroyed. It may run on any loop's thread
   * and inside gnio_server_reconfigure() and gnio_server_destroy(), never
   * under a lock of the server's. NULL for no call.
   */
  void (*release)(void * data);
} GNIO_SettingsData;

/**
 * @brief Change the server's limits, its timeouts, the application's
 *        settings, or any of the three, as one step: all are checked before
 *        any is applied, and no accept takes part of a change. Callable from
 *        any thread.
 *
 * The limits apply as gnio_server_set_limits() says. A server reads two of
 * the timeouts, `handshake_ms` and `proxy_header_ms`, when it accepts a
 * connection: a connection keeps the two it was accepted with, and new ones
 * take the new ones. The dialer's fields are not the server's: a dialer is
 * given its own.
 *
 * @param server The server.
 * @param limits The new limits, copied; NULL to leave them.
 * @param timeouts The new timeouts, copied; NULL to leave them.
 *        `proxy_header_ms` is at least 1; a `handshake_ms` of 0 selects the
 *        default.
 * @param settings The application's settings, the server's to release from a
 *        success on; NULL to leave the ones it has. See ::GNIO_SettingsData.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL server or settings that
 *         are refused, and ::GNIO_ERR_OOM for want of memory to hold
 *         @p settings (never without them). After a failure nothing has
 *         changed and `settings->data` is still the caller's.
 */
GNIO_API GNIO_Result gnio_server_reconfigure(GNIO_Server * server,
    const GNIO_Limits * limits, const GNIO_Timeouts * timeouts,
    const GNIO_SettingsData * settings);

/**
 * @brief The limits in force. Callable from any thread.
 *
 * @param server The server.
 * @param out Receives them.
 * @return ::GNIO_OK, or ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_server_limits(GNIO_Server * server,
    GNIO_Limits * out);

/**
 * @brief The timeouts in force. Callable from any thread.
 *
 * @param server The server.
 * @param out Receives them.
 * @return ::GNIO_OK, or ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_server_timeouts(GNIO_Server * server,
    GNIO_Timeouts * out);

/**
 * @brief Stop: close every listener, tell every connection (`on_stop`),
 *        and once @p drain_ms has passed end each one still open
 *        (::GNIO_END_STOPPED). Hand-offs not yet taken are closed. Each
 *        loop is drained when it holds nothing more; when every loop is,
 *        `on_stopped` is called and the server's own threads finish.
 *        Callable from any thread; a second call does nothing.
 *
 * @param server The server.
 * @param drain_ms How long open connections have to finish.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_server_stop(GNIO_Server * server, uint64_t drain_ms);

/**
 * @brief Post an operation to one of the server's loops, whichever takes it:
 *        the first attached that is not being destroyed.
 *
 * It is gcu_loop_post() without a loop to name, which a caller on a thread of
 * its own has no safe way to do: a loop of the server's may be destroyed at
 * any moment. It allocates nothing. A posted operation is always completed,
 * with ::GCU_LOOP_CANCELLED when the loop is destroyed first, and its
 * callback runs on that loop's thread, never inside this call. While the
 * server's loops stay the same, operations posted one after another go to one
 * loop and run in that order. That loop is not passed over while it is busy: a
 * callback that holds it up delays what is posted here, although other loops
 * are free. A server that is stopping takes one for as long as it has a loop.
 * The server does not count it: gnio_server_outstanding() is the same before
 * and after.
 *
 * @param server The server.
 * @param op The operation, made with gcu_loop_op_init(); it must stay valid
 *        until its callback is called.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL; ::GNIO_ERR_REFUSED when no
 *         loop took it, and then its callback is never called.
 */
GNIO_API GNIO_Result gnio_server_post(GNIO_Server * server, GCU_Loop_Op * op);

/**
 * @brief Destroy a server that holds nothing.
 *
 * @param server The server; NULL does nothing.
 * Everything that can refuse is decided before anything is freed: a
 * refused destroy leaves the server as it was, usable and destroyable
 * again later.
 *
 * @param out_outstanding Receives, when refused, how many things it still
 *        holds: connections (a hand-off not yet taken is one), listeners
 *        not yet closed, attached loops, detached loops whose cutil loop
 *        has not yet let go of the server's timer, threads not joined, and
 *        one more while memory from gnio_server_budget() is held outside
 *        the server (a TLS endpoint allocated from it, or a dialer made with
 *        it, say, which must be destroyed first, with every connection that
 *        dialer made). May be NULL.
 * @return ::GNIO_OK, freed; ::GNIO_ERR_REFUSED while it holds anything
 *         (stop it, let its loops drain, detach them, join its threads, and
 *         free what was allocated from its budget); ::GNIO_ERR_INTERNAL
 *         only for a defect in this library.
 */
GNIO_API GNIO_Result gnio_server_destroy(GNIO_Server * server,
    size_t * out_outstanding);

/**
 * @brief How many things the server holds now: the count
 *        gnio_server_destroy() reports when it refuses, read without
 *        destroying anything.
 *
 * Connections (a hand-off not yet taken is one), listeners not yet closed,
 * attached loops, detached loops whose cutil loop has not yet let go of the
 * server's timer, threads not joined, and one while memory from
 * gnio_server_budget() is held outside the server. Callable from any thread; the
 * count is a snapshot, which loop threads may change at once.
 *
 * @param server The server; NULL gives 0.
 * @return The count; 0 means gnio_server_destroy() would free it now.
 */
GNIO_API size_t gnio_server_outstanding(GNIO_Server * server);

/**
 * @brief Read the server's counts.
 *
 * @param server The server.
 * @param out Receives them.
 * @return ::GNIO_OK, or ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_server_stats(GNIO_Server * server,
    GNIO_ServerStats * out);

/**
 * @brief The budget everything the server holds is allocated from.
 *
 * @param server The server.
 * @return The budget, or NULL for NULL.
 */
GNIO_API GNIO_Budget * gnio_server_budget(GNIO_Server * server);

/**
 * @brief Who a connection is with.
 *
 * A connection a listener made belongs to the server: gnio_conn_destroy() on
 * it closes it (::GNIO_END_LOCAL, after which `on_end` is called), and the
 * server frees it once its socket is released.
 *
 * @param conn The connection.
 * @return Its information; for a dialed connection, its addresses only, with no
 *         listener's name and no `loop` (gnio_conn_loop() has it). NULL for a
 *         connection that neither a listener nor a dialer made.
 */
GNIO_API const GNIO_ConnInfo * gnio_conn_info(const GNIO_Conn * conn);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SERVER_H
