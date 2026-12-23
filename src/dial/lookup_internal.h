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
 * A lookup, as a dialer starts it and as a resolver that asks another one does.
 */

#ifndef GHOTI_IO_GNIO_SRC_DIAL_LOOKUP_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_DIAL_LOOKUP_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/address.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/resolve.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct GNIO_Lookup {
  GNIO_Dial * dial; ///< Whose lookup it is; NULL for one that is relayed.
  /** Takes the answers of a relayed lookup, which is that resolver's and may
   *  be freed by the call; NULL for a dial's. */
  void (*relay)(void * relay_ctx, const GNIO_ResolveAnswer * answer);
  void * relay_ctx; ///< `relay`'s own.
  void * data;      ///< gnio_lookup_set_data()'s.
  bool live;        ///< Started, and neither answered finally nor canceled.
};

/** What judges the answers of `inner`: a whole resolver's, or one dial's. */
typedef struct GNIO_Judge {
  const GNIO_Allocator * alloc;
  GNIO_Resolver inner;
  GNIO_AddressRule rule;
} GNIO_Judge;

/** ::GNIO_Resolver.start and .cancel over a ::GNIO_Judge, their `ctx`. It has to
 *  live until the lookup was answered finally or canceled, and no longer. */
GNIO_INTERNAL_API GNIO_Result gnio_judge_start(void * ctx, GNIO_Lookup * lookup, GCU_Loop * loop,
    const char * name, size_t name_len, uint16_t port);
GNIO_INTERNAL_API void gnio_judge_cancel(void * ctx, GNIO_Lookup * lookup);

#endif // GHOTI_IO_GNIO_SRC_DIAL_LOOKUP_INTERNAL_H
