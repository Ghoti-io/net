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
 * @file budget.h
 *
 * The memory budget: a counting wrapper of the caller's allocator.
 *
 * Everything a server holds on its peers' behalf - connections, their
 * buffers, TLS state, the stores a TLS context reads - is allocated through
 * one budget's allocator, so that the bytes it holds are counted in one place
 * and an allocation that would pass the limit fails instead of succeeding.
 * `documentation/design.md`, *Memory*, says what is counted and why.
 */

#ifndef GHOTI_IO_GNIO_BUDGET_H
#define GHOTI_IO_GNIO_BUDGET_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief A memory budget: a limit, a count of the bytes held under it, and
 *        the allocator that keeps the count.
 *
 * The allocator gnio_budget_allocator() returns may be used from any thread:
 * the counts are kept with atomic operations, and an allocation reserves its
 * bytes under the limit before it asks the underlying allocator for them, so
 * the bytes held never pass the limit in force when they were allocated,
 * however many threads allocate at once. gnio_budget_set_limit() may be called
 * from any thread too. Creating and destroying the budget are not
 * thread-safe.
 */
typedef struct GNIO_Budget GNIO_Budget;

/**
 * @brief Create a budget over an allocator.
 *
 * @param base The allocator the budget's allocator forwards to; NULL means
 *        gnio_allocator_default(). The budget itself is allocated from it, and
 *        is not counted in its own limit.
 * @param limit_bytes The most bytes the budget's allocator may hold at once.
 *        A value above `SIZE_MAX` is taken as `SIZE_MAX`. Zero refuses every
 *        allocation.
 * @param out_budget Receives the budget on success.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID if @p out_budget is NULL;
 *         ::GNIO_ERR_OOM if the budget could not be allocated.
 */
GNIO_API GNIO_Result gnio_budget_create(const GNIO_Allocator * base,
    uint64_t limit_bytes, GNIO_Budget ** out_budget);

/**
 * @brief Destroy a budget, if nothing is allocated through it.
 *
 * A budget with a live block is not destroyed: the block would later be freed
 * through a destroyed budget, by whoever still holds it. The budget is left as
 * it was, and the caller learns that something it allocated was not released.
 *
 * @param budget The budget; NULL does nothing.
 * @return ::GNIO_OK, destroyed (or NULL); ::GNIO_ERR_REFUSED, not destroyed,
 *         because a block allocated through it is still live (or an
 *         allocation is in progress on another thread).
 */
GNIO_API GNIO_Result gnio_budget_destroy(GNIO_Budget * budget);

/**
 * @brief Change the limit.
 *
 * Applies to the next allocation, from any thread. Lowering it below what is
 * already held frees nothing: the blocks held stay valid, and allocations are
 * refused until frees bring the bytes held under the new limit. A server
 * shedding load lowers it; one recovering raises it.
 *
 * @param budget The budget; NULL does nothing.
 * @param limit_bytes The new limit; above `SIZE_MAX` is taken as `SIZE_MAX`.
 */
GNIO_API void gnio_budget_set_limit(GNIO_Budget * budget,
    uint64_t limit_bytes);

/**
 * @brief The counting allocator.
 *
 * Every block it allocates is counted, as its requested size plus
 * gnio_budget_overhead(), until it is freed; a reallocation counts the
 * difference between the old and new sizes. A request that would take the
 * bytes held past the limit returns NULL without calling the underlying
 * allocator, as does a request too large to count (a size near `SIZE_MAX`, or
 * a `calloc_fn` whose product overflows); each is counted by
 * gnio_budget_refused(). `free_fn(NULL)`
 * does nothing. A block must be freed or reallocated only through this
 * allocator, never through the underlying one.
 *
 * @param budget The budget.
 * @return The allocator, valid until the budget is destroyed; NULL if
 *         @p budget is NULL.
 */
GNIO_API const GNIO_Allocator * gnio_budget_allocator(GNIO_Budget * budget);

/**
 * @brief Bytes held through the budget's allocator now, overhead included.
 *
 * @param budget The budget; NULL gives 0.
 * @return The count.
 */
GNIO_API size_t gnio_budget_in_use(const GNIO_Budget * budget);

/**
 * @brief The most bytes held at once since the budget was created.
 *
 * Counts only bytes the underlying allocator handed out: a request it
 * refused never raises the peak.
 *
 * @param budget The budget; NULL gives 0.
 * @return The high-water mark, never above the highest limit in force.
 */
GNIO_API size_t gnio_budget_peak(const GNIO_Budget * budget);

/**
 * @brief The limit now, as gnio_budget_create() or gnio_budget_set_limit()
 *        last set it.
 *
 * @param budget The budget; NULL gives 0.
 * @return The limit in bytes.
 */
GNIO_API size_t gnio_budget_limit(const GNIO_Budget * budget);

/**
 * @brief The share of the limit at which the budget counts as pressed: the
 *        default, in thousandths, for a budget gnio_budget_set_pressure()
 *        has not changed. 875, seven-eighths.
 */
#define GNIO_BUDGET_PRESSURE_DEFAULT 875

/**
 * @brief Set the share of the limit at which the budget is pressed.
 *
 * The budget is pressed (gnio_budget_pressed()) once the bytes it holds reach
 * @p permille thousandths of its limit. A server refuses new connections
 * while its budget is pressed, so that what memory is left goes to the
 * connections already admitted, whose finishing is what frees it. Applies at
 * once, from any thread.
 *
 * @param budget The budget.
 * @param permille Thousandths of the limit, 1 to 1000; 1000 is pressed only
 *        when the budget is full.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p budget, or a
 *         @p permille of 0 or above 1000, and nothing changes.
 */
GNIO_API GNIO_Result gnio_budget_set_pressure(GNIO_Budget * budget,
    uint64_t permille);

/**
 * @brief The share of the limit at which the budget is pressed, in
 *        thousandths.
 *
 * @param budget The budget; NULL gives 0.
 * @return The value gnio_budget_set_pressure() last set, or
 *         ::GNIO_BUDGET_PRESSURE_DEFAULT.
 */
GNIO_API uint64_t gnio_budget_pressure(const GNIO_Budget * budget);

/**
 * @brief Whether the budget is pressed: the bytes it holds now
 *        (gnio_budget_in_use()) are at least the pressure share of its
 *        limit, rounded up to a whole byte.
 *
 * What a socket holds that goes on after its connection, to tell the peer why
 * TLS failed, is not counted here, though it is in gnio_budget_in_use(): it is
 * bounded by itself, and never a reason to refuse anybody.
 *
 * A budget whose limit is 0 is always pressed. The answer reads two counts
 * that other threads may be changing, so it is a snapshot: right for the
 * moment it was read, and a guide, not a promise, for the next allocation.
 *
 * @param budget The budget; NULL gives false.
 * @return true when pressed.
 */
GNIO_API bool gnio_budget_pressed(const GNIO_Budget * budget);

/**
 * @brief How many allocations the budget has refused: past the limit, or too
 *        large to count.
 *
 * @param budget The budget; NULL gives 0.
 * @return The count since the budget was created.
 */
GNIO_API size_t gnio_budget_refused(const GNIO_Budget * budget);

/**
 * @brief The bytes counted for each live block beyond its requested size.
 *
 * The budget keeps each block's size in a header in front of it, so that a
 * free and a reallocation know what to subtract; the header is memory the
 * process holds, so it is counted.
 *
 * @return The per-block overhead in bytes.
 */
GNIO_API size_t gnio_budget_overhead(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_BUDGET_H
