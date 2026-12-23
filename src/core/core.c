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
 * Result strings, and the default limits and timeouts.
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
  case GNIO_ERR_REFUSED:
    return "Refused";
  case GNIO_ERR_CANCELLED:
    return "Canceled";
  case GNIO_RESULT_COUNT:
    break;
  }
  return "Unknown error";
}

void gnio_limits_default(GNIO_Limits * limits) {
  if (!limits) {
    return;
  }
  // The reasons for each number are in documentation/design.md, "Limits and
  // timeouts"; a change here changes that table in the same commit.
  limits->max_connections = 10000;
  limits->max_connections_per_address = 256;
  limits->max_connections_per_proxy = 10000;
  limits->max_handshakes_per_loop = 256;
  limits->hold_bytes = 16u * 1024u;
  limits->max_output_bytes = 64u * 1024u;
  limits->max_unsent_bytes = 128u * 1024u;
  limits->max_unread_bytes = 2u * 1024u * 1024u;
  limits->budget_bytes = (uint64_t)512u * 1024u * 1024u;
  limits->budget_pressure_permille = 875;
  limits->max_dial_lookups = 256;
  limits->first_address_family_count = 1;
}

void gnio_timeouts_default(GNIO_Timeouts * timeouts) {
  if (!timeouts) {
    return;
  }
  timeouts->handshake_ms = 10000;
  timeouts->proxy_header_ms = 10000;
  timeouts->dial_ms = 30000;
  timeouts->resolution_delay_ms = 50;
  timeouts->connection_attempt_delay_ms = 250;
  timeouts->hop_ms = 10000;
}
