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
  size_t limit;
  GCU_Atomic_Size in_use;
  GCU_Atomic_Size peak;
  GCU_Atomic_Size refused;
};

/*
 * Take n bytes under the limit before the underlying allocator is asked for
 * them. Reserving first, with a compare-and-swap, is what keeps the bytes held
 * at or below the limit when several threads allocate at once: a check
 * followed by an add would let two of them both pass a check that only one
 * fits under.
 */
static bool reserve(GNIO_Budget * budget, size_t n) {
  size_t current = gcu_atomic_size_load(&budget->in_use);
  for (;;) {
    if (n > budget->limit || current > budget->limit - n) {
      gcu_atomic_size_fetch_add(&budget->refused, 1);
      return false;
    }
    if (gcu_atomic_size_compare_exchange(&budget->in_use, &current,
            current + n)) {
      break;
    }
  }
  size_t now = current + n;
  size_t peak = gcu_atomic_size_load(&budget->peak);
  while (peak < now
      && !gcu_atomic_size_compare_exchange(&budget->peak, &peak, now)) {
  }
  return true;
}

static void release(GNIO_Budget * budget, size_t n) {
  gcu_atomic_size_fetch_sub(&budget->in_use, n);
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
    return NULL;
  }
  size_t total = size + HEADER;
  if (!reserve(budget, total)) {
    return NULL;
  }
  void * block = budget->base->malloc_fn(budget->base->ctx, total);
  if (!block) {
    release(budget, total);
    return NULL;
  }
  return finish(block, size);
}

static void * budget_calloc(void * ctx, size_t nitems, size_t size) {
  GNIO_Budget * budget = ctx;
  if (size != 0 && nitems > SIZE_MAX / size) {
    return NULL;
  }
  size_t bytes = nitems * size;
  if (bytes > SIZE_MAX - HEADER) {
    return NULL;
  }
  size_t total = bytes + HEADER;
  if (!reserve(budget, total)) {
    return NULL;
  }
  void * block = budget->base->calloc_fn(budget->base->ctx, 1, total);
  if (!block) {
    release(budget, total);
    return NULL;
  }
  return finish(block, bytes);
}

static void * budget_realloc(void * ctx, void * ptr, size_t size) {
  GNIO_Budget * budget = ctx;
  if (!ptr) {
    return budget_malloc(ctx, size);
  }
  if (size > SIZE_MAX - HEADER) {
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
      release(budget, delta);
      return NULL;
    }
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
  budget->limit = limit_bytes > SIZE_MAX ? SIZE_MAX : (size_t)limit_bytes;
  gcu_atomic_size_init(&budget->in_use, 0);
  gcu_atomic_size_init(&budget->peak, 0);
  gcu_atomic_size_init(&budget->refused, 0);
  *out_budget = budget;
  return GNIO_OK;
}

void gnio_budget_destroy(GNIO_Budget * budget) {
  if (!budget) {
    return;
  }
  const GNIO_Allocator * base = budget->base;
  base->free_fn(base->ctx, budget);
}

const GNIO_Allocator * gnio_budget_allocator(GNIO_Budget * budget) {
  return budget ? &budget->iface : NULL;
}

size_t gnio_budget_in_use(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->in_use) : 0;
}

size_t gnio_budget_peak(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->peak) : 0;
}

size_t gnio_budget_limit(const GNIO_Budget * budget) {
  return budget ? budget->limit : 0;
}

size_t gnio_budget_refused(const GNIO_Budget * budget) {
  return budget ? gcu_atomic_size_load(&budget->refused) : 0;
}

size_t gnio_budget_overhead(void) {
  return HEADER;
}
