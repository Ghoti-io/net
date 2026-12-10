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
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GNIO_NAMESPACE_H
#define GHOTI_IO_GNIO_NAMESPACE_H

#include <ghoti.io/net/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's, and cutil has already renamed them. */
#define GNIO_Allocator GHOTIIO_NET(GNIO_Allocator)
#define GNIO_Budget GHOTIIO_NET(GNIO_Budget)
#define GNIO_Limits GHOTIIO_NET(GNIO_Limits)
#define GNIO_Result GHOTIIO_NET(GNIO_Result)
#define GNIO_Timeouts GHOTIIO_NET(GNIO_Timeouts)

/* Public functions. */
#define gnio_allocator_default GHOTIIO_NET(gnio_allocator_default)
#define gnio_budget_allocator GHOTIIO_NET(gnio_budget_allocator)
#define gnio_budget_create GHOTIIO_NET(gnio_budget_create)
#define gnio_budget_destroy GHOTIIO_NET(gnio_budget_destroy)
#define gnio_budget_in_use GHOTIIO_NET(gnio_budget_in_use)
#define gnio_budget_limit GHOTIIO_NET(gnio_budget_limit)
#define gnio_budget_overhead GHOTIIO_NET(gnio_budget_overhead)
#define gnio_budget_peak GHOTIIO_NET(gnio_budget_peak)
#define gnio_budget_refused GHOTIIO_NET(gnio_budget_refused)
#define gnio_limits_default GHOTIIO_NET(gnio_limits_default)
#define gnio_result_string GHOTIIO_NET(gnio_result_string)
#define gnio_timeouts_default GHOTIIO_NET(gnio_timeouts_default)
#define gnio_version_number GHOTIIO_NET(gnio_version_number)
#define gnio_version_string GHOTIIO_NET(gnio_version_string)

/// @endcond

#endif // GHOTI_IO_GNIO_NAMESPACE_H
