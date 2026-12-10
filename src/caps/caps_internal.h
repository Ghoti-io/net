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
 * Who a connection counts against: the client key an address is capped
 * under, and the table of connections open per key.
 *
 * Private to the library; tests reach it through the static archive.
 */

#ifndef GHOTI_IO_GNIO_SRC_CAPS_CAPS_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_CAPS_CAPS_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The bytes of a client key: a family byte (4 or 6) and 16 address bytes. */
#define GNIO_CLIENT_KEY_BYTES 17

/**
 * The key a client address is capped under. An IPv4-mapped IPv6 address
 * (`::ffff:a.b.c.d`, RFC 4291 section 2.5.5.2) is keyed as its IPv4
 * address, since it is that IPv4 client reaching a dual-stack socket; an
 * IPv6 address is keyed by its first 64 bits, the network one subscriber is
 * usually given, so that the 2^64 addresses of one /64 count as one client;
 * a zone (scope) is not part of a key.
 */
typedef struct GNIO_ClientKey {
  uint8_t b[GNIO_CLIENT_KEY_BYTES];
} GNIO_ClientKey;

/**
 * Make @p address's key. An address of no family this library knows gets a
 * key of its own (family byte 0), so it is still capped, as one client.
 */
GNIO_INTERNAL_API void gnio_client_key(const GCU_Socket_Address * address,
    GNIO_ClientKey * out);

/** A node of the table; see gnio_cap_table_take(). */
typedef struct GNIO_CapNode GNIO_CapNode;

/**
 * Connections open per client key: a balanced search tree (an AA tree), so
 * that every operation is O(log n) in the number of keys whatever addresses
 * the clients choose. A hash table would need a secret key to stay fast
 * against clients that choose colliding addresses; a tree needs none. A key
 * is in the table while it has connections, so the table holds at most one
 * node per open connection. Not thread-safe: the caller locks.
 */
typedef struct GNIO_CapTable {
  GNIO_CapNode * root;
  const GNIO_Allocator * alloc;
  size_t keys;
} GNIO_CapTable;

/** An empty table whose nodes come from @p alloc (NULL: the default). */
GNIO_INTERNAL_API void gnio_cap_table_init(GNIO_CapTable * table,
    const GNIO_Allocator * alloc);

/**
 * Count one more connection for @p key if that keeps it within @p limit.
 *
 * @return ::GNIO_OK, counted; ::GNIO_ERR_LIMIT when @p key already has
 *         @p limit connections (a limit of 0 refuses every one), nothing
 *         counted; ::GNIO_ERR_OOM when a new key's node could not be
 *         allocated, nothing counted.
 */
GNIO_INTERNAL_API GNIO_Result gnio_cap_table_take(GNIO_CapTable * table,
    const GNIO_ClientKey * key, uint64_t limit);

/** Count one connection fewer for @p key; its node is freed at zero. A key
 *  with none counted is left alone. */
GNIO_INTERNAL_API void gnio_cap_table_give(GNIO_CapTable * table,
    const GNIO_ClientKey * key);

/** The connections counted for @p key. */
GNIO_INTERNAL_API uint64_t gnio_cap_table_count(const GNIO_CapTable * table,
    const GNIO_ClientKey * key);

/**
 * Whether the tree keeps its shape: keys in order, every count above zero,
 * `keys` nodes, and the AA tree's level rules (a left child one level
 * down, a right child at most one level down and never two right links at
 * one level, a leaf at level 1), which are what bound its depth by about
 * 2 log2(n). For tests.
 */
GNIO_INTERNAL_API bool gnio_cap_table_valid(const GNIO_CapTable * table);

/** Free every node. */
GNIO_INTERNAL_API void gnio_cap_table_clear(GNIO_CapTable * table);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_CAPS_CAPS_INTERNAL_H
