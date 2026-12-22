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
 * Reading the text of an address strictly, where it stands among other octets.
 */

#ifndef GHOTI_IO_GNIO_SRC_ADDRESS_ADDRESS_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_ADDRESS_ADDRESS_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * A decimal number of at most @p max_digits digits, no leading zero unless it
 * is "0" alone, at most @p max. A leading zero is refused because some readers
 * take it for octal (proxy-protocol.txt, section 2.1).
 */
GNIO_INTERNAL_API bool gnio_decimal(const uint8_t * s, size_t n,
    unsigned max_digits, unsigned long max, unsigned long * out);

/** Exactly four decimal parts in [0, 255], one dot between each. */
GNIO_INTERNAL_API bool gnio_ipv4_text(const uint8_t * s, size_t n,
    uint8_t out[4]);

/**
 * RFC 4291, section 2.2: eight groups of one to four hexadecimal digits, one
 * "::" standing for one or more groups of zeros, and the last 32 bits
 * optionally as a dotted-quad IPv4 address. No zone, no brackets.
 */
GNIO_INTERNAL_API bool gnio_ipv6_text(const uint8_t * s, size_t n,
    uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_ADDRESS_ADDRESS_INTERNAL_H
