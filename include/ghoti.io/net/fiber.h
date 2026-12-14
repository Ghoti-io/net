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
 * @file fiber.h
 *
 * A connection used from a fiber, which waits by parking: for bytes, for
 * room to write, or for a deadline.
 *
 * A ::GNIO_FiberConn is a connection's protocol. Give its handler and context
 * (gnio_fiber_conn_handler()) to gnio_conn_create(), to a dial's options or
 * from a listener's `on_accept`. At the connection's first callback it calls
 * the start function, where the caller creates its fiber and switches to it.
 * From then the connection is the adapter's: write through
 * gnio_fiber_conn_conn(), read with gnio_fiber_conn_read(), wait with
 * gnio_fiber_park(), and end it with gnio_fiber_conn_destroy(). The adapter
 * destroys the connection when it ends; what was read stays readable.
 *
 * Which fiber runs when is the scheduler's (::GNIO_FiberScheduler).
 * gnio_fiber_scheduler_loop() is one for fibers resumed by a cutil loop.
 *
 * **STARTTLS.** gnio_conn_start_tls() on gnio_fiber_conn_conn() is refused,
 * ending the connection, while the adapter holds a byte the fiber has not
 * read (RFC 3207, section 4.2). A fiber that keeps bytes it has read and not
 * acted on passes their count as `GNIO_TlsStart.trailing`.
 *
 * **One thread.** A connection's callbacks run on one thread, recorded at the
 * first of them, and every park and read is made on it: on another they are
 * ::GNIO_ERR_INVALID and touch nothing.
 */

#ifndef GHOTI_IO_GNIO_FIBER_H
#define GHOTI_IO_GNIO_FIBER_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A connection used from a fiber. */
typedef struct GNIO_FiberConn GNIO_FiberConn;

/** @brief No deadline, for gnio_fiber_park() and ::GNIO_FiberScheduler. */
#define GNIO_FIBER_NO_DEADLINE UINT64_MAX

/** @brief What a fiber parks for. */
typedef enum GNIO_FiberWait {
  /** Buffered bytes, the peer's end of stream, or the connection's end. */
  GNIO_FIBER_READABLE = 0,
  /** Room to write (gnio_conn_output_room()), or the connection's end. */
  GNIO_FIBER_WRITABLE,
  GNIO_FIBER_WAIT_COUNT ///< Number of values; not itself one.
} GNIO_FiberWait;

/** @brief Why a park returned. */
typedef enum GNIO_FiberWake {
  /** What was parked for holds: bytes or the end of the peer's stream for
   *  ::GNIO_FIBER_READABLE, room for ::GNIO_FIBER_WRITABLE. */
  GNIO_FIBER_WAKE_READY = 0,
  GNIO_FIBER_WAKE_DEADLINE, ///< The deadline passed first.
  /** The connection ended, with nothing left to read for
   *  ::GNIO_FIBER_READABLE. */
  GNIO_FIBER_WAKE_ENDED,
  /** The server that accepted the connection is stopping
   *  (gnio_server_stop()), and what was parked for does not hold: finish
   *  what is in hand and close. Said by one park, the one waiting or the
   *  next to wait; gnio_fiber_conn_stopping() stays true. */
  GNIO_FIBER_WAKE_STOPPING,
  GNIO_FIBER_WAKE_COUNT ///< Number of values; not itself one.
} GNIO_FiberWake;

/** @brief The record of one park, kept in the ::GNIO_FiberConn. It stays
 *  valid until the scheduler's `park` returns. */
typedef struct GNIO_FiberPark {
  void * data;        ///< The scheduler's own.
  GCU_Loop_Op timer;  ///< For a scheduler over a cutil loop.
} GNIO_FiberPark;

/**
 * @brief Who suspends and resumes fibers.
 */
typedef struct GNIO_FiberScheduler {
  void * ctx; ///< Passed to both functions.
  /**
   * Suspend the running fiber until `wake` is called for @p park or
   * @p delay_ms milliseconds pass (::GNIO_FIBER_NO_DEADLINE for no limit),
   * then return ::GNIO_OK on it. Returning early is harmless: the condition
   * is checked again and the fiber parked again. Any other result is
   * returned by gnio_fiber_park() as it is.
   */
  GNIO_Result (*park)(void * ctx, GNIO_FiberPark * park, uint64_t delay_ms);
  /**
   * Make the fiber parked on @p park runnable. Called at most once per park,
   * from inside one of the connection's callbacks: it must not switch to the
   * fiber before it returns.
   */
  void (*wake)(void * ctx, GNIO_FiberPark * park);
} GNIO_FiberScheduler;

/**
 * @brief Told once, at the connection's first callback: create the fiber
 *        that serves @p fc here, and switch to it.
 */
typedef void (*GNIO_FiberStartFn)(void * user, GNIO_FiberConn * fc);

/**
 * @brief Make an adapter, to be one connection's protocol.
 *
 * @param allocator For the adapter and what it buffers; NULL means
 *        gnio_allocator_default(). Kept.
 * @param scheduler Copied; what its `ctx` names must outlive the adapter.
 * @param start Told when the connection is there.
 * @param user Passed to @p start.
 * @param out_fc The adapter.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID (a NULL scheduler, scheduler
 *         function, @p start or @p out_fc); ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_fiber_conn_create(const GNIO_Allocator * allocator,
    const GNIO_FiberScheduler * scheduler, GNIO_FiberStartFn start,
    void * user, GNIO_FiberConn ** out_fc);

/**
 * @brief The callbacks and context to give the connection.
 *
 * @param fc The adapter.
 * @param out_handler The callbacks.
 * @param out_ctx The context they are passed.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL argument.
 */
GNIO_API GNIO_Result gnio_fiber_conn_handler(GNIO_FiberConn * fc,
    GNIO_ConnHandler * out_handler, void ** out_ctx);

/**
 * @brief The connection, for writing, deadlines and its accessors.
 *
 * Do not destroy it, and do not pause or resume its reading: the adapter
 * does both.
 *
 * @return The connection; NULL before the first callback and after its end.
 */
GNIO_API GNIO_Conn * gnio_fiber_conn_conn(const GNIO_FiberConn * fc);

/** @brief Why the connection ended; ::GNIO_END_OPEN while it has not. */
GNIO_API GNIO_EndReason gnio_fiber_conn_end_reason(const GNIO_FiberConn * fc);

/** @brief Whether the server that accepted the connection is stopping: its
 *         drain time runs, after which the connection ends with
 *         ::GNIO_END_STOPPED. False for NULL. */
GNIO_API bool gnio_fiber_conn_stopping(const GNIO_FiberConn * fc);

/** @brief Whether the peer's end of stream has been reached and everything
 *  before it read. */
GNIO_API bool gnio_fiber_conn_eof(const GNIO_FiberConn * fc);

/**
 * @brief Park the running fiber until what it waits for holds, the
 *        connection ends, or a deadline passes.
 *
 * Returns at once when it already holds. The condition is checked again
 * after every resume, so a wake that does not satisfy it parks again.
 *
 * @param fc The adapter.
 * @param what What to wait for.
 * @param deadline_ms When to give up, on the connection's clock
 *        (`monotonic_ms`); ::GNIO_FIBER_NO_DEADLINE for never.
 * @param out_why Why it returned, with ::GNIO_OK.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID (a NULL argument, no callback yet,
 *         a thread other than the connection's, or a fiber already parked
 *         here); ::GNIO_ERR_CANCELLED (the default scheduler's loop is being
 *         destroyed); otherwise what the scheduler's `park` returned.
 */
GNIO_API GNIO_Result gnio_fiber_park(GNIO_FiberConn * fc, GNIO_FiberWait what,
    uint64_t deadline_ms, GNIO_FiberWake * out_why);

/**
 * @brief Take buffered bytes, without parking.
 *
 * The buffer holds about `GNIO_Limits.hold_bytes`: at that bound reading from
 * the peer pauses, and it resumes once a read brings the buffer below it. One
 * delivery may pass the bound.
 *
 * @param fc The adapter.
 * @param buffer Where to put them.
 * @param length Its size.
 * @param out_length How many were put there; 0 when none are buffered.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID (a NULL argument, no callback yet, or
 *         a thread other than the connection's).
 */
GNIO_API GNIO_Result gnio_fiber_conn_read(GNIO_FiberConn * fc, void * buffer,
    size_t length, size_t * out_length);

/**
 * @brief End the connection if it has not ended, and free the adapter.
 *
 * Call it once, from the fiber or from outside it: after the connection's
 * first callback, or when there will be none (a failed dial). NULL does
 * nothing and is ::GNIO_OK.
 *
 * @return ::GNIO_OK; ::GNIO_ERR_REFUSED while a fiber is parked on it.
 */
GNIO_API GNIO_Result gnio_fiber_conn_destroy(GNIO_FiberConn * fc);

/**
 * @brief The scheduler over a cutil loop.
 *
 * A park is a loop timer the fiber waits on (`gcu_loop_fiber_wait()`), and a
 * wake cancels it. It is for connections whose callbacks run on @p loop.
 *
 * @param loop The loop; it must outlive every adapter given the scheduler.
 * @param out_scheduler The scheduler.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL argument;
 *         ::GNIO_ERR_UNSUPPORTED where cutil has no fibers or no loop. Its
 *         `park` is ::GNIO_ERR_INVALID off a fiber.
 */
GNIO_API GNIO_Result gnio_fiber_scheduler_loop(GCU_Loop * loop,
    GNIO_FiberScheduler * out_scheduler);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_FIBER_H
