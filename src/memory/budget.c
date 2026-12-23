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
 * The memory budget: a counting wrapper of the caller's allocator.
 */

#include <ghoti.io/net/macros.h>

#include "budget_internal.h"

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/net/budget.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Each block carries its requested size in a header in front of it, so that a
 * free and a reallocation know what to subtract. The header is a whole number
 * of the strictest fundamental alignment, so the pointer handed out is as
 * aligned as the underlying allocator's.
 */
#define HEADER_ALIGN (alignof(max_align_t))
#define HEADER \
  (((sizeof(size_t) + HEADER_ALIGN - 1) / HEADER_ALIGN) * HEADER_ALIGN)

struct GNIO_Budget {
  GNIO_Allocator iface;        // what gnio_budget_allocator() hands out
  const GNIO_Allocator * base; // where the bytes come from
  GCU_Atomic_Size limit;
  // Bytes taken under the limit, including those whose underlying
  // allocation is still in progress; what the limit is checked against.
  GCU_Atomic_Size reserved;
  // Bytes the underlying allocator has actually handed out and not yet
  // taken back: what gnio_budget_in_use() and the peak report.
  GCU_Atomic_Size held;
  GCU_Atomic_Size peak;
  GCU_Atomic_Size refused;
  GCU_Atomic_Size pressure; // thousandths of the limit; 1 to 1000
  // Of the bytes held, those of sockets whose connections have ended.
  GCU_Atomic_Size lingering;
};

static void refuse(GNIO_Budget * budget) {
  gcu_atomic_size_fetch_add(&budget->refused, 1);
}

/*
 * Take n bytes under the limit before the underlying allocator is asked for
 * them. Reserving first, with a compare-and-swap, is what keeps the bytes
 * reserved at or below the limit when several threads allocate at once: a
 * check followed by an add would let two of them both pass a check that only
 * one fits under. The limit is read on each attempt, so a lowered limit
 * applies to the next allocation.
 */
static bool reserve(GNIO_Budget * budget, size_t n) {
  size_t current = gcu_atomic_size_load(&budget->reserved);
  for (;;) {
    size_t limit = gcu_atomic_size_load(&budget->limit);
    if (n > limit || current > limit - n) {
      refuse(budget);
      return false;
    }
    if (gcu_atomic_size_compare_exchange(&budget->reserved, &current,
            current + n)) {
      return true;
    }
  }
}

/* A reservation the underlying allocator did not fill: give it back. */
static void unreserve(GNIO_Budget * budget, size_t n) {
  gcu_atomic_size_fetch_sub(&budget->reserved, n);
}

/*
 * The underlying allocator handed out n more bytes. Only now do they count
 * as held, and only now can they raise the peak: a reservation that the
 * underlying allocator refused was never memory the process held.
 */
static void hold(GNIO_Budget * budget, size_t n) {
  size_t now = gcu_atomic_size_fetch_add(&budget->held, n) + n;
  size_t peak = gcu_atomic_size_load(&budget->peak);
  while (peak < now
      && !gcu_atomic_size_compare_exchange(&budget->peak, &peak, now)) {
  }
}

static void release(GNIO_Budget * budget, size_t n) {
  gcu_atomic_size_fetch_sub(&budget->held, n);
  gcu_atomic_size_fetch_sub(&budget->reserved, n);
}

static void * finish(void * block, size_t size) {
  *(size_t *)block = size;
  return (unsigned char *)block + HEADER;
}

static unsigned char * header_of(void * ptr) {
  return (unsigned char *)ptr - HEADER;
}

static size_t size_of(void * ptr) {
  return *(size_t *)(void *)header_of(ptr);
}

static void * budget_malloc(void * ctx, size_t size) {
  GNIO_Budget * budget = ctx;
  if (size > SIZE_MAX - HEADER) {
    refuse(budget);
    return NULL;
  }
  size_t total = size + HEADER;
  if (!reserve(budget, total)) {
    return NULL;
  }
  void * block = budget->base->malloc_fn(budget->base->ctx, total);
  if (!block) {
    unreserve(budget, total);
    return NULL;
  }
  hold(budget, total);
  return finish(block, size);
}

static void * budget_calloc(void * ctx, size_t nitems, size_t size) {
  GNIO_Budget * budget = ctx;
  if (size != 0 && nitems > SIZE_MAX / size) {
    refuse(budget);
    return NULL;
  }
  size_t bytes = nitems * size;
  if (bytes > SIZE_MAX - HEADER) {
    refuse(budget);
    return NULL;
  }
  size_t total = bytes + HEADER;
  if (!reserve(budget, total)) {
    return NULL;
  }
  void * block = budget->base->calloc_fn(budget->base->ctx, 1, total);
  if (!block) {
    unreserve(budget, total);
    return NULL;
  }
  hold(budget, total);
  return finish(block, bytes);
}

static void * budget_realloc(void * ctx, void * ptr, size_t size) {
  GNIO_Budget * budget = ctx;
  if (!ptr) {
    return budget_malloc(ctx, size);
  }
  if (size > SIZE_MAX - HEADER) {
    refuse(budget);
    return NULL;
  }
  size_t old = size_of(ptr);
  if (size > old) {
    // Growing: the difference is reserved first, and given back if the
    // underlying allocator cannot grow the block (which is then unchanged).
    size_t delta = size - old;
    if (!reserve(budget, delta)) {
      return NULL;
    }
    void * block = budget->base->realloc_fn(budget->base->ctx,
        header_of(ptr), size + HEADER);
    if (!block) {
      unreserve(budget, delta);
      return NULL;
    }
    hold(budget, delta);
    return finish(block, size);
  }
  // Shrinking: counted only once it has happened, since a failed shrink
  // leaves the block, and its bytes, where they were.
  void * block = budget->base->realloc_fn(budget->base->ctx, header_of(ptr),
      size + HEADER);
  if (!block) {
    return NULL;
  }
  release(budget, old - size);
  return finish(block, size);
}

static void budget_free(void * ctx, void * ptr) {
  GNIO_Budget * budget = ctx;
  if (!ptr) {
    return;
  }
  size_t old = size_of(ptr);
  release(budget, old + HEADER);
  budget->base->free_fn(budget->base->ctx, header_of(ptr));
}

GNIO_Result gnio_budget_create(const GNIO_Allocator * base,
    uint64_t limit_bytes, GNIO_Budget ** out_budget) {
  if (!out_budget) {
    return GNIO_ERR_INVALID;
  }
  if (!base) {
    base = gnio_allocator_default();
  }
  GNIO_Budget * budget = base->malloc_fn(base->ctx, sizeof *budget);
  if (!budget) {
    return GNIO_ERR_OOM;
  }
  budget->iface.ctx = budget;
  budget->iface.malloc_fn = budget_malloc;
  budget->iface.calloc_fn = budget_calloc;
  budget->iface.realloc_fn = budget_realloc;
  budget->iface.free_fn = budget_free;
  budget->base = base;
  gcu_atomic_size_init(&budget->limit,
      limit_bytes > SIZE_MAX ? SIZE_MAX : (size_t)limit_bytes);
  gcu_atomic_size_init(&budget->reserved, 0);
  gcu_atomic_size_init(&budget->held, 0);
  gcu_atomic_size_init(&budget->peak, 0);
  gcu_atomic_size_init(&budget->refused, 0);
  gcu_atomic_size_init(&budget->pressure, GNIO_BUDGET_PRESSURE_DEFAULT);
  gcu_atomic_size_init(&budget->lingering, 0);
  *out_budget = budget;
  return GNIO_OK;
}

GNIO_Result gnio_budget_destroy(GNIO_Budget * budget) {
  if (!budget) {
    return GNIO_OK;
  }
  // A live block would later be freed through a destroyed budget, by a user
  // that still holds it: refuse, and leave the budget as it was.
  if (gcu_atomic_size_load(&budget->reserved) != 0) {
    return GNIO_ERR_REFUSED;
  }
  const GNIO_Allocator * base = budget->base;
  base->free_fn(base->ctx, budget);
  return GNIO_OK;
}

void gnio_budget_set_limit(GNIO_Budget * budget, uint64_t limit_bytes) {
  if (budget) {
    gcu_atomic_size_store(&budget->limit,
        limit_bytes > SIZE_MAX ? SIZE_MAX : (size_t)limit_bytes);
  }
}

const GNIO_Allocator * gnio_budget_allocator(GNIO_Budget * budget) {
  return budget ? &budget->iface : NULL;
}

size_t gnio_budget_in_use(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->held) : 0;
}

size_t gnio_budget_peak(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->peak) : 0;
}

size_t gnio_budget_limit(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->limit) : 0;
}

size_t gnio_budget_refused(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->refused) : 0;
}

GNIO_Result gnio_budget_set_pressure(GNIO_Budget * budget,
    uint64_t permille) {
  if (!budget || permille == 0 || permille > 1000) {
    return GNIO_ERR_INVALID;
  }
  gcu_atomic_size_store(&budget->pressure, (size_t)permille);
  return GNIO_OK;
}

uint64_t gnio_budget_pressure(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->pressure) : 0;
}

/*
 * The pressure share of the limit, rounded up: limit * permille / 1000
 * without the product, which can pass SIZE_MAX. Splitting the limit into
 * whole thousands and a remainder keeps each part in range, and rounding up
 * the remainder's share makes "reach" exact: the bytes held are at least
 * the share itself, not its truncation.
 */
static size_t pressure_bytes(size_t limit, size_t permille) {
  size_t thousands = limit / 1000;
  size_t rest = limit % 1000;
  return thousands * permille + (rest * permille + 999) / 1000;
}

bool gnio_budget_pressed(const GNIO_Budget * budget) {
  if (!budget) {
    return false;
  }
  size_t limit = gcu_atomic_size_load(&budget->limit);
  size_t permille = gcu_atomic_size_load(&budget->pressure);
  // Read first: what lingers is freed before it is counted off.
  size_t lingering = gcu_atomic_size_load(&budget->lingering);
  size_t held = gcu_atomic_size_load(&budget->held);
  held = held > lingering ? held - lingering : 0;
  return held >= pressure_bytes(limit, permille);
}

bool gnio_budget_linger_begin(GNIO_Budget * budget, size_t bytes) {
  if (!budget) {
    return true;
  }
  size_t limit = gcu_atomic_size_load(&budget->limit);
  size_t share =
      pressure_bytes(limit, gcu_atomic_size_load(&budget->pressure));
  size_t most = limit > share ? (limit - share) / 2 : 0;
  if (most > GNIO_BUDGET_LINGER_MOST) {
    most = GNIO_BUDGET_LINGER_MOST;
  }
  size_t now = gcu_atomic_size_load(&budget->lingering);
  do {
    if (bytes > most || now > most - bytes) {
      return false;
    }
  } while (!gcu_atomic_size_compare_exchange(
      &budget->lingering, &now, now + bytes));
  return true;
}

void gnio_budget_linger_end(GNIO_Budget * budget, size_t bytes) {
  if (budget) {
    gcu_atomic_size_fetch_sub(&budget->lingering, bytes);
  }
}

size_t gnio_budget_excess(const GNIO_Budget * budget) {
  size_t share = pressure_bytes(gcu_atomic_size_load(&budget->limit),
      gcu_atomic_size_load(&budget->pressure));
  size_t held = gcu_atomic_size_load(&budget->held);
  return held >= share ? held - share + 1 : 0;
}

size_t gnio_budget_overhead(void) {
  return HEADER;
}
