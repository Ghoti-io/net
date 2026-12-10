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
 * Result strings.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/core.h>

const char * gnio_result_string(GNIO_Result result) {
  switch (result) {
  case GNIO_OK:
    return "No error";
  case GNIO_ERR_IO:
    return "I/O error";
  case GNIO_ERR_FORMAT:
    return "Invalid format";
  case GNIO_ERR_UNSUPPORTED:
    return "Unsupported feature";
  case GNIO_ERR_LIMIT:
    return "Limit exceeded";
  case GNIO_ERR_CORRUPT:
    return "Corrupt data";
  case GNIO_ERR_OOM:
    return "Out of memory";
  case GNIO_ERR_INVALID:
    return "Invalid argument";
  case GNIO_ERR_INTERNAL:
    return "Internal error";
  case GNIO_RESULT_COUNT:
    break;
  }
  return "Unknown error";
}
