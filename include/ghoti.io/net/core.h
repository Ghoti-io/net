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
 * @file core.h
 *
 * Result codes and the version this build reports.
 */

#ifndef GHOTI_IO_GNIO_CORE_H
#define GHOTI_IO_GNIO_CORE_H

#include <ghoti.io/net/macros.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Result of an operation.
 *
 * Zero is success. ::GNIO_RESULT_COUNT closes the enum so that a test can
 * check the string table is complete. This is the vocabulary the Ghoti.io
 * libraries share, in their order, so a value means the same thing in each of
 * them. No function of this library returns one yet, because none of them can
 * fail; a code this library comes to need is added before
 * ::GNIO_RESULT_COUNT, so the values here keep their numbers.
 */
typedef enum {
  GNIO_OK = 0,          ///< Operation succeeded.
  GNIO_ERR_IO,          ///< A read, a write or an operating-system call failed.
  GNIO_ERR_FORMAT,      ///< The input is not in a format this library handles.
  GNIO_ERR_UNSUPPORTED, ///< A feature this library does not implement.
  GNIO_ERR_LIMIT,       ///< A limit was exceeded; nothing is truncated instead.
  GNIO_ERR_CORRUPT,     ///< The format is right and the bytes are wrong.
  GNIO_ERR_OOM,         ///< The allocator returned NULL.
  GNIO_ERR_INVALID,     ///< A caller-supplied argument is wrong.
  GNIO_ERR_INTERNAL,    ///< The library's own invariant failed; a bug.
  GNIO_RESULT_COUNT     ///< Number of result codes; not itself one.
} GNIO_Result;

/**
 * @brief Convert a result code to a human-readable string.
 *
 * @param result The result code, including a value outside the enum.
 * @return A static description, never NULL; it must not be freed. Every code
 *         has its own, and a value outside the enum is "Unknown error".
 */
GNIO_API const char * gnio_result_string(GNIO_Result result);

/**
 * @brief The version of the library that is linked.
 *
 * ::GNIO_VERSION_STRING is the version of the headers a program was
 * compiled against; this is the version of the library it runs with.
 *
 * @return A static string such as "1.2.3", never NULL.
 */
GNIO_API const char * gnio_version_string(void);

/**
 * @brief The linked library's version, packed as ::GNIO_MAKE_VERSION.
 *
 * @return The packed version, which compares with `<` and `==`.
 */
GNIO_API unsigned gnio_version_number(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_CORE_H
