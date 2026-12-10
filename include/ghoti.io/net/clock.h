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
 * @file clock.h
 *
 * The two clocks a connection reads, and the virtual clock a test drives.
 *
 * A connection reads time through a ::GNIO_Clock, never from the operating
 * system directly, so that a test can drive it: the virtual clock below moves
 * only when the test says so. Two clocks, because they answer different
 * questions. Every deadline, timeout and progress window is on the monotonic
 * millisecond, which never goes backwards and never jumps; the Unix second
 * (wall time) is only for what has to name a calendar time - a TLS ticket's
 * age, a certificate's validity, a protocol's date header - and may jump when
 * the system's time is set.
 */

#ifndef GHOTI_IO_GNIO_CLOCK_H
#define GHOTI_IO_GNIO_CLOCK_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/core.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A monotonic time that never arrives: "no deadline", "no wakeup". */
#define GNIO_NEVER UINT64_MAX

/**
 * @brief A source of the two clocks.
 *
 * Both functions must be non-NULL and are called on the thread that drives
 * the connection reading them. gnio_clock_system() gives the operating
 * system's; gnio_virtual_clock_clock() gives one a test drives.
 */
typedef struct GNIO_Clock {
  void * ctx; ///< Passed to each function.
  /**
   * Milliseconds on a clock that never goes backwards, from an arbitrary
   * origin. Never ::GNIO_NEVER.
   */
  uint64_t (*monotonic_ms)(void * ctx);
  /** Seconds since 1970-01-01T00:00:00Z, which may jump either way. */
  int64_t (*unix_s)(void * ctx);
} GNIO_Clock;

/**
 * @brief Read the monotonic clock.
 *
 * @param clock The clock; must not be NULL.
 * @return Its monotonic milliseconds.
 */
GNIO_API uint64_t gnio_clock_monotonic_ms(const GNIO_Clock * clock);

/**
 * @brief Read the wall clock.
 *
 * @param clock The clock; must not be NULL.
 * @return Its Unix seconds.
 */
GNIO_API int64_t gnio_clock_unix_s(const GNIO_Clock * clock);

/**
 * @brief The operating system's two clocks.
 *
 * The monotonic millisecond is cutil's monotonic clock, the one its event
 * loop's timers run on, so a deadline read from this clock and a loop timer
 * started for the time left until it agree. The Unix second is the C
 * library's calendar time (`timespec_get` with `TIME_UTC`). Both may be read
 * from any thread.
 *
 * @return A clock valid for the life of the process; never NULL.
 */
GNIO_API const GNIO_Clock * gnio_clock_system(void);

/**
 * @brief A clock that moves only when it is told to.
 *
 * Advancing it moves both clocks together, the Unix second by every whole
 * second the milliseconds accumulate; setting the wall time moves only the
 * Unix second, as a system clock being set does, and never the monotonic
 * one. It is used from one thread at a time.
 */
typedef struct GNIO_VirtualClock GNIO_VirtualClock;

/**
 * @brief Create a virtual clock.
 *
 * @param allocator Where it is allocated from; NULL means
 *        gnio_allocator_default().
 * @param start_ms The monotonic time it starts at; below ::GNIO_NEVER.
 * @param start_unix_s The Unix time it starts at.
 * @param out_clock Receives the clock on success.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p out_clock or a
 *         @p start_ms of ::GNIO_NEVER; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_virtual_clock_create(const GNIO_Allocator * allocator,
    uint64_t start_ms, int64_t start_unix_s, GNIO_VirtualClock ** out_clock);

/**
 * @brief Destroy a virtual clock. Nothing may read it afterwards. NULL does
 *        nothing.
 *
 * @param clock The clock.
 */
GNIO_API void gnio_virtual_clock_destroy(GNIO_VirtualClock * clock);

/**
 * @brief The clock as a ::GNIO_Clock, to hand to a connection.
 *
 * @param clock The virtual clock.
 * @return A pointer valid until the virtual clock is destroyed; NULL if
 *         @p clock is NULL.
 */
GNIO_API const GNIO_Clock * gnio_virtual_clock_clock(GNIO_VirtualClock * clock);

/**
 * @brief Move both clocks forward.
 *
 * @param clock The clock.
 * @param ms Milliseconds to add to the monotonic clock. The Unix clock gains
 *        one second for every 1000 ms accumulated since it was created or last
 *        set.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p clock or an advance
 *         that would reach ::GNIO_NEVER, in which case nothing moves.
 */
GNIO_API GNIO_Result gnio_virtual_clock_advance(GNIO_VirtualClock * clock,
    uint64_t ms);

/**
 * @brief Move both clocks forward to a monotonic time.
 *
 * @param clock The clock.
 * @param at_ms The monotonic time to move to; not before the current one, and
 *        below ::GNIO_NEVER.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p clock or a time before
 *         now or at ::GNIO_NEVER, in which case nothing moves.
 */
GNIO_API GNIO_Result gnio_virtual_clock_advance_to(GNIO_VirtualClock * clock,
    uint64_t at_ms);

/**
 * @brief Set the wall time, leaving the monotonic clock where it is.
 *
 * @param clock The clock.
 * @param unix_s The new Unix time, earlier or later.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p clock.
 */
GNIO_API GNIO_Result gnio_virtual_clock_set_unix(GNIO_VirtualClock * clock,
    int64_t unix_s);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_CLOCK_H
