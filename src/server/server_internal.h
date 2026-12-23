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
 * The server's private structures, shared by the server (loops, listeners,
 * accept, stop) and the link (a connection's socket transport).
 *
 * Threads. The server's mutex guards every field marked (lock): the caps,
 * the counts, the loop and listener lists, the limits. A loop's own fields
 * (loop) are touched only on its thread. A link is touched only on its
 * loop's thread, from the moment the loop takes it; before that it belongs
 * to the posted record that carries it there.
 */

#ifndef GHOTI_IO_GNIO_SRC_SERVER_SERVER_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_SERVER_SERVER_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/cutil/thread.h>
#include <ghoti.io/net/server.h>

#include "../caps/caps_internal.h"
#include "../observe/counter_internal.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GNIO_Link GNIO_Link;

/** An application's settings, held by the server while they are in force and
 *  by each link accepted under them until its protocol has been asked. */
typedef struct GNIO_Settings {
  GNIO_SettingsData given;
  size_t refs; // (lock)
} GNIO_Settings;

/** The server's counts: GNIO_ServerStats, each an atomic. */
#define GNIO_SERVER_COUNTS(X) \
  X(connections) X(handoffs) X(accepted) X(refused_total) X(refused_address) \
  X(refused_proxy) X(refused_memory) X(refused_pressure) X(refused_source) \
  X(refused_header) X(refused_by_protocol) X(refused_stopping) \
  X(accept_errors) X(backoffs) X(stopped_at_deadline) X(handshakes) \
  X(refused_handshakes)

typedef struct GNIO_ServerCounters {
#define GNIO_SERVER_COUNT_MEMBER(name) GNIO_Counter name;
  GNIO_SERVER_COUNTS(GNIO_SERVER_COUNT_MEMBER)
#undef GNIO_SERVER_COUNT_MEMBER
  GNIO_ConnCounters conns; // added to by the server's connections
} GNIO_ServerCounters;

struct GNIO_Loop {
  GNIO_Server * server;
  GCU_Loop * gcu;
  size_t index;          // order of attaching
  GNIO_Loop * next;      // (lock) the server's list
  size_t load;           // (lock) links on it and hand-offs to it
  size_t incoming;       // (lock) hand-offs posted to it, not yet taken
  size_t links;          // (lock) links it has taken, not yet freed
  size_t own_ops;        // (lock) its stop record or drain timer in flight
  bool drained;          // (lock) a stop has nothing more to wait for here
  bool gone;             // (lock) the cutil loop is being destroyed: nothing
                         // more is posted to it, and no hand-off chooses it
  bool detached;         // (lock) detached while its watch was in flight;
                         // freed when the watch completes
  bool helper;           // run by one of the server's threads
  // (loop)
  GNIO_Link * link_list; // links it has taken
  size_t handshakes;     // TLS handshakes in progress
  GNIO_HandshakeCounter counter; // begin and end on this loop's count
  bool stopping;
  bool drain_armed;
  GCU_Loop_Op stop_op;
  GCU_Loop_Op drain_op;
  // A timer that never fires in practice, in flight for as long as the loop
  // is attached: destroying the cutil loop cancels it, and its completion,
  // delivered before the loop is freed, is how the server learns the loop
  // is going (cutil has no other notice of it).
  GCU_Loop_Op watch_op;
};

struct GNIO_Listener {
  GNIO_Server * server;
  GNIO_Loop * loop;      // the accepting loop
  GNIO_Listener * next;  // (lock) the server's list; a listener stays in it
                         // until it is given back and finished, or the server
                         // is destroyed, so a link, which holds a reference,
                         // may keep a pointer to the one that made it
  bool closed;           // (lock) its socket is closed
  bool given_back;       // (lock) by gnio_listener_close(): freed once finished
  bool close_posted;     // (lock) close_op is on its way to the loop
  char * name;
  GNIO_AcceptCallback on_accept;
  void * ctx;
  GNIO_ListenerClosedCallback on_closed;
  // (lock) What keeps on_closed waiting: one while the listener is open, one
  // for each of its links, one for each of their connections.
  size_t refs;
  size_t links;          // (lock) of those, the links
  bool finished;         // (lock) on_closed has returned, or there is none
  bool proxy;
  GNIO_TlsEndpoint * tls; // held (gnio_tls_endpoint_hold) until closed
  GNIO_AddressPrefix * sources;
  size_t source_count;
  GNIO_AddressPrefix * forwarders;
  size_t forwarder_count;
  GCU_Socket_Address address;
  // (loop: the accepting loop's)
  GCU_Socket * sock;
  GCU_Loop_Op start_op;
  GCU_Loop_Op accept_op;
  GCU_Loop_Op backoff_op;
  GCU_Loop_Op close_op;  // posted from any thread, under the lock
  uint64_t backoff_ms;   // the last pause; 0 after a success
  bool closing;
  bool ended;            // closed, and nothing of it is on its way
};

/** The most sockets a server keeps after their connections. */
#define GNIO_LINGER_MOST 256

/**
 * A socket that goes on after its connection, to tell the peer why TLS failed:
 * its place in the limits, which it has until it is freed or until a new
 * connection needs it, whichever comes first (server.c, "Sockets that
 * linger"). Part of its link.
 */
typedef struct GNIO_Lingering {
  // (lock)
  struct GNIO_Lingering * prev; ///< The older.
  struct GNIO_Lingering * next;
  bool listed;           ///< It still has its place.
  bool told;             ///< `op` is on its way to the loop.
  GNIO_CapTable * table; ///< Where its client is counted, or NULL.
  GNIO_ClientKey key;
  GNIO_Loop * loop;
  size_t bytes;          ///< What freeing it gives back.
  GCU_Loop_Op op;        ///< Has the loop close it.
} GNIO_Lingering;

struct GNIO_Server {
  GNIO_ServerConfig config;
  const GNIO_Allocator * base;
  GNIO_Budget * budget;
  const GNIO_Allocator * alloc; // the budget's
  // The server's own blocks (listeners and their names, loops, the thread
  // list, the cap tables) are taken through this, over the budget, which
  // counts them in own_bytes as the budget counts them; so destroy can tell
  // the server's memory from memory anyone else holds from the budget, before
  // it frees anything.
  GNIO_Allocator own;
  GCU_Atomic_Size own_bytes;
  GCU_MUTEX_T lock;
  // (lock)
  GNIO_Limits limits;
  GNIO_Timeouts timeouts;
  GNIO_Settings * settings; // or NULL
  GNIO_CapTable by_address;
  GNIO_CapTable by_proxy;
  GNIO_Loop * loops;
  size_t loop_count;
  size_t next_index;
  GNIO_Listener * listeners;
  size_t listener_count;
  GNIO_Lingering * linger_oldest;
  GNIO_Lingering * linger_newest;
  size_t lingering;
  bool stopping;
  uint64_t drain_until;  // monotonic ms
  size_t loops_running;  // attached and not drained
  bool stopped_reported;
  GNIO_ServerCounters counts; // atomics; the gauges also change under lock
  size_t loops_releasing; // detached, their watch not yet completed
  GCU_Thread * threads;
  size_t thread_count;
  size_t threads_unjoined;
  // Held for the whole of gnio_server_run_threads(), so that two calls at
  // once do not both grow the thread array.
  GCU_MUTEX_T thread_lock;
  // How the server starts its own timers (the drain, the accept backoff).
  // gcu_loop_timer_start(); a test replaces it to make a timer fail.
  GCU_Loop_Result (*timer_start)(GCU_Loop * loop, GCU_Loop_Op * op,
      uint64_t delay_ms);
  // How a listener's close reaches its loop: gcu_loop_post(); a test replaces
  // it to make the post fail.
  GCU_Loop_Result (*close_post)(GCU_Loop * loop, GCU_Loop_Op * op);
  // How a listener starts an accept: gcu_loop_accept(); a test replaces it
  // to make the start fail.
  GCU_Loop_Result (*accept_start)(GCU_Loop * loop, GCU_Loop_Op * op,
      GCU_Socket * listener);
  // How a connection shed from the backlog is reset and closed, after it
  // was counted: gnio_server_shed_close(); a test wraps it to see the order.
  void (*shed_close)(GNIO_Server * server, intptr_t handle);
  // Called, when not NULL, by a listen that has started its listener, after
  // letting go of the lock and before returning; a test waits there for what
  // the listener's loop does meanwhile.
  void (*listen_returning)(GNIO_Server * server);
};

/* ---- The link (link.c) -------------------------------------------------- */

/** What the accept path hands to the link. */
typedef struct GNIO_LinkStart {
  GNIO_Listener * listener;
  GNIO_Loop * loop;
  GCU_Socket * sock;
  GCU_Socket_Address peer;
  /** The table the connection is counted in at accept (NULL on a PROXY
   *  listener, which counts it once the header names the client). */
  GNIO_CapTable * table;
  GNIO_ClientKey key;
  size_t hold_bytes;
  size_t max_output_bytes;
  uint64_t max_unsent_bytes;
  uint64_t max_unread_bytes;
  uint64_t proxy_header_ms;
  uint64_t handshake_ms;
} GNIO_LinkStart;

/** Allocate a link for an accepted socket, which takes a reference of its
 *  listener's; NULL for want of memory. Under the server's lock. */
GNIO_INTERNAL_API GNIO_Link * gnio_link_create(GNIO_Server * server,
    const GNIO_LinkStart * start);

/** Free a link that was never posted (its socket is not closed); NULL does
 *  nothing. */
GNIO_INTERNAL_API void gnio_link_discard(GNIO_Link * link);

/** Post the link to its loop; on failure it is still the caller's. Under
 *  the server's lock, to a loop not gone. */
GNIO_INTERNAL_API GCU_Loop_Result gnio_link_post(GNIO_Link * link);

/** The loop is stopping: tell the link's protocol, or close a link that has
 *  no protocol yet. On the loop's thread. */
GNIO_INTERNAL_API void gnio_link_stop(GNIO_Link * link);

/** The drain time is over: end the link. On the loop's thread. */
GNIO_INTERNAL_API void gnio_link_end(GNIO_Link * link);

/** The next link in its loop's list. */
GNIO_INTERNAL_API GNIO_Link * gnio_link_next(const GNIO_Link * link);

/* ---- Shared by the two --------------------------------------------------- */

/** Let go of a reference to an application's settings, releasing them with the
 *  last; NULL does nothing. Without the server's lock. */
GNIO_INTERNAL_API void gnio_server_settings_unref(GNIO_Server * server,
    GNIO_Settings * settings);

/** A socket is to linger, with the place its connection had: `table`, `key`,
 *  `loop`, `bytes` and `op` are set. The oldest makes room when there are as
 *  many as there may be. On the socket's loop. */
GNIO_INTERNAL_API void gnio_server_linger_begin(
    GNIO_Server * server, GNIO_Lingering * lingering);

/** Close the oldest, whose memory another is to have. Any thread. */
GNIO_INTERNAL_API void gnio_server_linger_shed(GNIO_Server * server);

/** It is closed: give back the place, unless a new connection has taken it.
 *  False while its `op` is on its way, whose completion, after
 *  gnio_server_linger_told(), is to come back here. On its loop. */
GNIO_INTERNAL_API bool gnio_server_linger_end(
    GNIO_Server * server, GNIO_Lingering * lingering);

/** Its `op` has completed. */
GNIO_INTERNAL_API void gnio_server_linger_told(
    GNIO_Server * server, GNIO_Lingering * lingering);

/** Close a socket at once with a reset (`SO_LINGER` 0). */
GNIO_INTERNAL_API void gnio_server_reset_socket(GCU_Socket * sock);

/** Reset and close a connection taken from the backlog by its native
 *  handle (a descriptor, or a SOCKET on Windows). */
GNIO_INTERNAL_API void gnio_server_shed_close(GNIO_Server * server,
    intptr_t handle);

/** A link is gone: return its counts and its cap. @p counted is false for one
 *  that lingered, whose place gnio_server_linger_end() saw to. Any thread. */
GNIO_INTERNAL_API void gnio_server_link_gone(GNIO_Server * server,
    GNIO_Loop * loop, GNIO_CapTable * table, const GNIO_ClientKey * key,
    bool taken, bool counted);

/** Take one of @p listener's references for a connection it accepted. */
GNIO_INTERNAL_API void gnio_server_listener_hold(GNIO_Listener * listener);

/** Give back a reference of @p listener's, a link's when @p link; the last
 *  one tells on_closed. Under no lock. */
GNIO_INTERNAL_API void gnio_server_listener_unref(GNIO_Listener * listener,
    bool link);

/** A loop took a hand-off: it is a link of the loop's now. */
GNIO_INTERNAL_API void gnio_server_link_taken(GNIO_Loop * loop);

/** Count a connection once its PROXY header is read: against the
 *  per-address cap for the client it names, or, when @p by_proxy (the header
 *  names no client), against the per-proxy cap for the proxy. Returns
 *  ::GNIO_ERR_LIMIT or ::GNIO_ERR_OOM (counted as refused) when it may not. */
GNIO_INTERNAL_API GNIO_Result gnio_server_take_client(GNIO_Server * server,
    const GNIO_ClientKey * key, bool by_proxy);

/** Count one of the server's counts. */
GNIO_INTERNAL_API void gnio_server_count(GNIO_Server * server,
    GNIO_Counter * counter);

/** What a failed accept means (see server.c, classify()). */
typedef enum {
  GNIO_ACCEPT_RETRY,   ///< The new connection's own error: take the next.
  GNIO_ACCEPT_BACKOFF, ///< A resource ran out, or unknown: pause.
  GNIO_ACCEPT_FATAL,   ///< The listening socket is unusable: close it.
} GNIO_AcceptError;

/** The class of a failed accept's POSIX errno. */
GNIO_INTERNAL_API GNIO_AcceptError gnio_accept_classify_posix(int error);

/** The class of a failed accept's Winsock or Windows error code; compiled
 *  on every platform, so that its table is tested everywhere. */
GNIO_INTERNAL_API GNIO_AcceptError gnio_accept_classify_winsock(int error);

/** A loop's link list changed, or its listeners did: see whether a stopping
 *  loop has drained. On the loop's thread. */
GNIO_INTERNAL_API void gnio_loop_check_drained(GNIO_Loop * loop);

/** Begin a TLS handshake on @p loop: ::GNIO_ERR_LIMIT when
 *  `max_handshakes_per_loop` are already in progress there. On the loop's
 *  thread. */
GNIO_INTERNAL_API GNIO_Result gnio_loop_handshake_begin(GNIO_Loop * loop);

/** A handshake on @p loop ended. On the loop's thread. */
GNIO_INTERNAL_API void gnio_loop_handshake_end(GNIO_Loop * loop);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_SERVER_SERVER_INTERNAL_H
