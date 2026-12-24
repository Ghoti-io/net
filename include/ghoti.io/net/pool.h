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
 * @file pool.h
 *
 * Connections kept and shared by the requests of a client. A pool (GNIO_Pool)
 * belongs to one loop and decides which request gets which connection, when
 * another is opened, who waits, and when a connection that nobody uses is
 * closed. It speaks no protocol and touches no socket: the protocol's runtime
 * opens and closes connections when the pool asks, and says how many more
 * uses each can take.
 *
 * A **place** (GNIO_PoolPlace) is a connection, being opened or open. A
 * **wait** (GNIO_PoolWait) is a request for one, from gnio_pool_acquire()
 * until its outcome.
 *
 * Every callback is made from the pool's turn on its loop (or from
 * gnio_pool_tick()) and none from inside another call of this file, so any
 * of these calls may be made from a callback, but for gnio_pool_destroy(),
 * which only `on_empty` may make.
 *
 * **A loop that is destroyed** drains its pool. From then on there are no more turns,
 * and callbacks do come from inside the calls that cause them: a gnio_pool_remove() may
 * free the place, and with `on_empty` the pool, before it returns.
 *
 * Everything here is called on the loop's thread, except the calls on a
 * GNIO_PoolTotal and gnio_pool_stats().
 *
 * **Order.** Waits for one key are served first come, first served. A place
 * that is in use and has room goes first, the oldest such place; else the idle
 * one used last. Where the cap on all connections is what is waited for, the
 * order is that of all the keys' waits together, and pools that share a total
 * take turns.
 */

#ifndef GHOTI_IO_GNIO_POOL_H
#define GHOTI_IO_GNIO_POOL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/dial.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The connections of one loop. */
typedef struct GNIO_Pool GNIO_Pool;
/** @brief What several pools may hold between them. */
typedef struct GNIO_PoolTotal GNIO_PoolTotal;
/** @brief A connection, being opened or open. Valid from the `connect` that
 *         opens it until its `gone` returns. */
typedef struct GNIO_PoolPlace GNIO_PoolPlace;
/** @brief One wait for a connection. Valid from gnio_pool_acquire() until its
 *         outcome has been told, or a cancel. */
typedef struct GNIO_PoolWait GNIO_PoolWait;

// ---- What pools share --------------------------------------------------------

/**
 * @brief Make a total for the pools of one client, one for each of its loops.
 *
 * @param allocator Where it is allocated; NULL for the default.
 * @param max_connections The places all its pools may have; at least 1.
 * @param max_waiting The waits all its pools may have; at least 1. Every request
 *        for a place is one until its outcome, however soon that comes.
 * @param out_total Receives it.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_pool_total_create(const GNIO_Allocator * allocator,
    size_t max_connections, size_t max_waiting, GNIO_PoolTotal ** out_total);

/** @brief Destroy a total. ::GNIO_ERR_REFUSED while a pool uses it; NULL does
 *         nothing and is ::GNIO_OK. */
GNIO_API GNIO_Result gnio_pool_total_destroy(GNIO_PoolTotal * total);

/** @brief The places its pools have now, those being closed included. */
GNIO_API size_t gnio_pool_total_connections(GNIO_PoolTotal * total);

// ---- A pool -------------------------------------------------------------------

/**
 * @brief Which connections a request may use: those opened for an equal target.
 *
 * What a client offers in ALPN goes with its TLS endpoint, which `dial` has.
 */
typedef struct GNIO_PoolTarget {
  GNIO_PoolKey dial; ///< gnio_dial_pool_key().
  /** Whatever else keeps requests apart, compared octet by octet: the rule for
   *  the addresses they may reach, say. Borrowed in a call; may be NULL. */
  const void * partition;
  size_t partition_len; ///< Its length.
  /**
   * For a target whose connections may take many uses at once: while the first is
   * being opened, the target's other waits hold back this long before they open
   * more. 0 for none. No part of what is compared: the first wait's counts for as
   * long as the pool remembers the target.
   */
  uint64_t hold_back_ms;
  /** Places for this target, instead of the pool's GNIO_PoolConfig::max_per_key; 0 for
   *  that. No part of what is compared, and kept as `hold_back_ms` is. */
  size_t max_places;
} GNIO_PoolTarget;

/** @brief Why the pool asks for a connection to be closed. */
typedef enum GNIO_PoolClose {
  GNIO_POOL_CLOSE_IDLE = 0, ///< Nobody used it for the idle time.
  GNIO_POOL_CLOSE_AGED,     ///< It is as old as one may be, and not in use.
  GNIO_POOL_CLOSE_ROOM,     ///< Another connection needs its place.
  GNIO_POOL_CLOSE_DRAINED,  ///< The pool is draining, or was told to let go.
  GNIO_POOL_CLOSE_COUNT     ///< Number of values; not itself one.
} GNIO_PoolClose;

/** @brief Which places a wait can be given. */
typedef enum GNIO_PoolUse {
  GNIO_POOL_ANY = 0, ///< Any for its target.
  /**
   * One that nobody has used yet: for a request that is made again because a
   * connection kept for reuse had died, which may be true of the others too. Waits
   * behind it can be served before it. When the target has as many places as it may,
   * one of its idle ones is closed.
   */
  GNIO_POOL_NEW,
  /**
   * One that is open and has room now. None is opened for it: without one the outcome is
   * ::GNIO_POOL_NONE. For a request that has another way to go.
   */
  GNIO_POOL_OPEN
} GNIO_PoolUse;

/** @brief What came of a wait. */
typedef enum GNIO_PoolOutcome {
  GNIO_POOL_READY = 0, ///< The place is one the request may use.
  /** The connection opened for it failed. One that was begun for another wait, since
   *  canceled, does not count: this one is given an attempt of its own then. */
  GNIO_POOL_FAILED,
  GNIO_POOL_TIMED_OUT, ///< No place came free in its time.
  GNIO_POOL_DRAINING,  ///< The pool gives out nothing more.
  GNIO_POOL_NONE       ///< With ::GNIO_POOL_OPEN: no place is open and has room.
} GNIO_PoolOutcome;

/**
 * @brief The outcome of a wait, told once, unless it was canceled.
 *
 * @param user As given to gnio_pool_acquire().
 * @param wait The wait, over when this returns.
 * @param outcome What came of it.
 * @param place With ::GNIO_POOL_READY, the place, one use of which is now the
 *        caller's until gnio_pool_release(). With ::GNIO_POOL_FAILED, the one that
 *        failed, valid during the call, or NULL when there was no memory for one.
 *        Else NULL.
 * @param result With ::GNIO_POOL_FAILED, what gnio_pool_remove() was given or
 *        `connect` returned; else ::GNIO_OK.
 */
typedef void (*GNIO_PoolReadyFn)(void * user, GNIO_PoolWait * wait,
    GNIO_PoolOutcome outcome, GNIO_PoolPlace * place, GNIO_Result result);

/** @brief A pool's settings. */
typedef struct GNIO_PoolConfig {
  const GNIO_Allocator * allocator; ///< NULL for the default.
  /** The calling thread's loop; NULL for a pool driven by
   *  gnio_pool_next_wakeup() and gnio_pool_tick(). */
  GCU_Loop * loop;
  const GNIO_Clock * clock; ///< NULL for the system's.
  GNIO_PoolTotal * total;   ///< Required; must outlive the pool.
  size_t max_per_key;       ///< Places for one target; at least 1.
  uint64_t idle_ms; ///< How long a place nobody uses is kept; ::GNIO_NEVER.
  uint64_t life_ms; ///< How old a place may be and be given out; ::GNIO_NEVER.
  /**
   * Open a connection for @p place, and say what comes of it later with
   * gnio_pool_opened() or gnio_pool_remove(). Another result than ::GNIO_OK means
   * that nothing was begun, and is told to @p wait. @p wait_user is what the wait
   * was given; the place may in the end go to another. Required.
   */
  GNIO_Result (*connect)(void * user, GNIO_PoolPlace * place,
      const GNIO_PoolTarget * target, void * wait_user);
  /** Close the connection of @p place, which nobody uses and which may be still
   *  being opened, and call
   *  gnio_pool_remove() once it has ended, from inside this or later. Until then
   *  the place counts. Required. */
  void (*close)(void * user, GNIO_PoolPlace * place, GNIO_PoolClose why);
  /** The place is no more; its data can be freed. After the outcome of a wait
   *  that it failed. May be NULL. */
  void (*gone)(void * user, GNIO_PoolPlace * place);
  /** Nothing is left, neither a place nor a wait. The last thing in a turn, each time
   *  that comes to be, and after gnio_pool_drain() on a pool that has nothing. **The
   *  pool may be destroyed from inside this**, and from no other callback. May be
   *  NULL. */
  void (*on_empty)(void * user);
  void * user; ///< Passed to all of these.
} GNIO_PoolConfig;

/** @brief Set every field of @p config: 6 places a target, 60 s idle, 30 minutes of
 *         life, no holding back; NULL or 0 for the rest. */
GNIO_API void gnio_pool_config_default(GNIO_PoolConfig * config);

/** @brief Counts kept by a pool; see gnio_pool_stats(). */
typedef struct GNIO_PoolStats {
  uint64_t connecting; ///< Places being opened, now.
  uint64_t open;       ///< Places open, now.
  uint64_t idle;       ///< Places nobody uses or waits for, now.
  uint64_t waiting;    ///< Waits, now.
  uint64_t opened;     ///< Places that opened.
  uint64_t failed;     ///< Places that did not.
  uint64_t given;      ///< Waits that got a place.
  uint64_t reused;     ///< Of those, how many got one that had been used before.
  uint64_t timed_out;  ///< Waits that ran out of time.
  uint64_t canceled;   ///< Waits canceled.
  uint64_t refused;    ///< Waits refused because `max_waiting` was reached.
  uint64_t closed[GNIO_POOL_CLOSE_COUNT]; ///< Places the pool asked to close.
} GNIO_PoolStats;

/** @brief Make a pool. ::GNIO_ERR_INVALID for a NULL argument, a setting out of
 *         range or a missing callback; ::GNIO_ERR_OOM. */
GNIO_API GNIO_Result gnio_pool_create(const GNIO_PoolConfig * config,
    GNIO_Pool ** out_pool);

/**
 * @brief Destroy a pool, on its loop's thread; its loop may be gone already.
 *
 * @param pool The pool; NULL does nothing and is ::GNIO_OK.
 * @return ::GNIO_OK; ::GNIO_ERR_REFUSED while it has a place or a wait, and from inside a
 *         callback other than `on_empty`.
 */
GNIO_API GNIO_Result gnio_pool_destroy(GNIO_Pool * pool);

/** @brief Its counts; from any thread. */
GNIO_API GNIO_Result gnio_pool_stats(const GNIO_Pool * pool,
    GNIO_PoolStats * out_stats);

/** @brief Ask for every place nobody uses to be closed
 *         (::GNIO_POOL_CLOSE_DRAINED). */
GNIO_API GNIO_Result gnio_pool_close_idle(GNIO_Pool * pool);

/** @brief Give out nothing more. Waits are told ::GNIO_POOL_DRAINING, idle places and
 *         those being opened are closed, and those in use as they come free.
 *         `on_empty` follows. */
GNIO_API GNIO_Result gnio_pool_drain(GNIO_Pool * pool);

/** @brief When a pool without a loop next has something to do; ::GNIO_NEVER for
 *         nothing. */
GNIO_API uint64_t gnio_pool_next_wakeup(GNIO_Pool * pool);

/** @brief Do what is due. ::GNIO_ERR_INVALID for a pool with a loop, and from
 *         inside a callback. */
GNIO_API GNIO_Result gnio_pool_tick(GNIO_Pool * pool);

/**
 * @brief Take now the turn that the pool would take on its loop's next one, on the
 *        pool's thread.
 *
 * Waits that can be served are told from inside this call, and places are opened and
 * closed. It is for a caller that cannot let the loop run first: a client with TLS early
 * data to send has to have its request before the server's answer is read.
 *
 * From inside one of the pool's own callbacks nothing is done here, and the turn under
 * way takes up what there is. As after gnio_pool_tick(), the pool may be gone if it was
 * draining and this emptied it.
 *
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_pool_serve(GNIO_Pool * pool);

// ---- Waiting for a place -------------------------------------------------------

/**
 * @brief Ask for a place.
 *
 * @param pool The pool.
 * @param target Which; copied, but for the scheme, which must outlive the pool.
 * @param wait_ms How long to wait while no connection is being opened for it;
 *        ::GNIO_NEVER for no limit. The opening has time limits of its own.
 * @param use Which places will do.
 * @param fn Told the outcome, never from inside this call.
 * @param user Passed to @p fn and to `connect`.
 * @param out_wait The wait; may be NULL.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_LIMIT (`max_waiting`);
 *         ::GNIO_ERR_REFUSED (the pool is draining); ::GNIO_ERR_OOM; ::GNIO_ERR_IO
 *         when the loop could not be told.
 */
GNIO_API GNIO_Result gnio_pool_acquire(GNIO_Pool * pool,
    const GNIO_PoolTarget * target, uint64_t wait_ms, GNIO_PoolUse use,
    GNIO_PoolReadyFn fn, void * user, GNIO_PoolWait ** out_wait);

/** @brief Stop waiting: no outcome is told. A connection being opened for it goes to
 *         another wait, or is idle from then on, and kept or closed as such. Not for a wait whose outcome is being
 *         told. */
GNIO_API GNIO_Result gnio_pool_cancel(GNIO_PoolWait * wait);

/** @brief The place being opened for a wait, or NULL while it waits for one to
 *         come free. */
GNIO_API GNIO_PoolPlace * gnio_pool_wait_place(const GNIO_PoolWait * wait);

// ---- What the runtime says of a place ------------------------------------------

/** @brief The connection is open and can take @p room uses. */
GNIO_API GNIO_Result gnio_pool_opened(GNIO_PoolPlace * place, size_t room);

/**
 * @brief How many more uses an open place can take now, beyond those it has.
 *
 * Giving a place out takes one off, and gnio_pool_release() puts none back. A
 * connection for one use at a time is set to 1 when it can be used again. One that
 * is to be used no more is set to 0 and closed by the runtime.
 */
GNIO_API GNIO_Result gnio_pool_set_room(GNIO_PoolPlace * place, size_t room);

/** @brief One use of a place is over. ::GNIO_ERR_INVALID when it has none. */
GNIO_API GNIO_Result gnio_pool_release(GNIO_PoolPlace * place);

/** @brief Keep this place idle for at most @p idle_ms, as a server asked. A longer
 *         time than the pool's changes nothing. */
GNIO_API GNIO_Result gnio_pool_limit_idle(GNIO_PoolPlace * place,
    uint64_t idle_ms);

/**
 * @brief The connection has ended, or was never opened. Its uses are over too.
 *
 * @param place The place; `gone` follows.
 * @param result Why, for the wait that it was being opened for; not ::GNIO_OK.
 */
GNIO_API GNIO_Result gnio_pool_remove(GNIO_PoolPlace * place,
    GNIO_Result result);

/** @brief Tie the runtime's own connection to a place. */
GNIO_API GNIO_Result gnio_pool_place_set_data(GNIO_PoolPlace * place,
    void * data);
/** @brief What was tied to it; NULL for nothing. */
GNIO_API void * gnio_pool_place_data(const GNIO_PoolPlace * place);
/** @brief How often it has been given out. 1 is a connection's first use. */
GNIO_API uint64_t gnio_pool_place_uses(const GNIO_PoolPlace * place);
/** @brief How long nobody has used it; 0 while someone does. */
GNIO_API uint64_t gnio_pool_place_idle_ms(const GNIO_PoolPlace * place);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_POOL_H
