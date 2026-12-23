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
 * The part of the budget that holds sockets whose connections have ended.
 *
 * Private to the library; tests reach it through the static archive.
 */

#ifndef GHOTI_IO_GNIO_SRC_MEMORY_BUDGET_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_MEMORY_BUDGET_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/budget.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most a budget lets such sockets hold, however large it is. */
#define GNIO_BUDGET_LINGER_MOST ((size_t)4 << 20)

/**
 * Say that @p bytes already held from @p budget belong to a socket that
 * lingers. They are counted against the limit as before, but not by
 * gnio_budget_pressed(): such a socket is never why new work is refused. For
 * that to leave the work its room, they may be at most half of what lies
 * between the pressure share and the limit, and ::GNIO_BUDGET_LINGER_MOST.
 *
 * @return Whether there was room; when not, nothing has changed. A NULL
 *         @p budget has room.
 */
GNIO_INTERNAL_API bool gnio_budget_linger_begin(
    GNIO_Budget * budget, size_t bytes);

/** The @p bytes of a gnio_budget_linger_begin() have been freed. */
GNIO_INTERNAL_API void gnio_budget_linger_end(
    GNIO_Budget * budget, size_t bytes);

/** How far what is held, lingering sockets included, is past the pressure
 *  share: what freeing them is to win back. */
GNIO_INTERNAL_API size_t gnio_budget_excess(const GNIO_Budget * budget);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_MEMORY_BUDGET_INTERNAL_H
