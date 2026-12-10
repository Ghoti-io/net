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
 * the bytes held never pass the limit, however many threads allocate at once.
 * Creating and destroying the budget are not thread-safe.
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
 * @brief Destroy a budget.
 *
 * Every block allocated through its allocator must have been freed first
 * (gnio_budget_in_use() is zero): a block freed afterwards would be freed
 * through a destroyed budget. NULL does nothing.
 *
 * @param budget The budget.
 */
GNIO_API void gnio_budget_destroy(GNIO_Budget * budget);

/**
 * @brief The counting allocator.
 *
 * Every block it allocates is counted, as its requested size plus
 * gnio_budget_overhead(), until it is freed; a reallocation counts the
 * difference between the old and new sizes. A request that would take the
 * bytes held past the limit returns NULL without calling the underlying
 * allocator, as does a `calloc_fn` whose product overflows. `free_fn(NULL)`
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
 * @param budget The budget; NULL gives 0.
 * @return The high-water mark, never above gnio_budget_limit().
 */
GNIO_API size_t gnio_budget_peak(const GNIO_Budget * budget);

/**
 * @brief The limit, as gnio_budget_create() took it.
 *
 * @param budget The budget; NULL gives 0.
 * @return The limit in bytes.
 */
GNIO_API size_t gnio_budget_limit(const GNIO_Budget * budget);

/**
 * @brief How many allocations the limit has refused.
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
