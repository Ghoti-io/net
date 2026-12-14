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
 * RFC 6724, section 6: the order to try destination addresses in, and RFC
 * 8305, section 4: the order's interleaving by family.
 */

#ifndef GHOTI_IO_GNIO_SRC_DIAL_SORT_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_DIAL_SORT_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/dial.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The source address that would be used for a destination. */
typedef struct GNIO_SortSource {
  bool known;        ///< The rest says something; else nothing is known.
  bool available;    ///< There is one: false means unreachable (Rule 1).
  GCU_Socket_Address address;
  bool deprecated;   ///< Rule 3.
  bool home;         ///< Rule 4: a mobility home address.
  /** Rule 4: a mobility care-of address. No platform tells the dialer this,
   *  so it is false in use. */
  bool care_of;
  bool encapsulated; ///< Rule 7: reached through an encapsulation.
  unsigned prefix_length; ///< Rule 9: of the source's subnet; 0 unknown.
} GNIO_SortSource;

/** One destination to order. */
typedef struct GNIO_SortEntry {
  GCU_Socket_Address destination;
  GNIO_SortSource source;
  uint32_t order; ///< Rule 10: its place as it was given.
} GNIO_SortEntry;

/** One row of a policy table, its prefix as sixteen bytes. */
typedef struct GNIO_PolicyRow {
  uint8_t prefix[16];
  uint8_t bits;
  uint32_t precedence;
  uint32_t label;
} GNIO_PolicyRow;

/** The row for one row of a caller's table; false when its family or length
 *  is out of range. */
GNIO_INTERNAL_API bool gnio_dial_policy_row(const GNIO_AddressPolicy * from,
    GNIO_PolicyRow * out);

/** The precedence and label of a policy table (RFC 6724, section 2.1) for an
 *  address; IPv4 is looked up as IPv4-mapped. A NULL @p table is the default
 *  one; any other holds a row of no bits. */
GNIO_INTERNAL_API void gnio_dial_policy(const GNIO_PolicyRow * table,
    size_t rows, const GCU_Socket_Address * a, unsigned * precedence,
    unsigned * label);

/** The scope of RFC 6724, section 3.1: 0x2 link-local, 0x5 site-local,
 *  0xE global, or a multicast address's. */
GNIO_INTERNAL_API unsigned gnio_dial_scope(const GCU_Socket_Address * a);

/** Rules 1 to 9: negative when `a` comes first, positive when `b` does, 0
 *  when they do not say (Rule 10 then keeps the order). */
GNIO_INTERNAL_API int gnio_dial_compare(const GNIO_PolicyRow * table,
    size_t rows, const GNIO_SortEntry * a, const GNIO_SortEntry * b);

/** Sort the indexes `order[0..count)` into `entries` by section 6, under the
 *  policy table (as for gnio_dial_policy()). */
GNIO_INTERNAL_API void gnio_dial_sort(const GNIO_PolicyRow * table,
    size_t rows, const GNIO_SortEntry * entries, uint16_t * order,
    size_t count);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_DIAL_SORT_INTERNAL_H
