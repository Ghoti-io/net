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
 * The clock interface and the virtual clock.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/clock.h>

#include <ghoti.io/cutil/clock.h>
#include <time.h>

struct GNIO_VirtualClock {
  GNIO_Clock iface;
  const GNIO_Allocator * allocator;
  uint64_t now_ms;
  int64_t unix_s;
  // Milliseconds advanced since the Unix second last moved, below 1000, so
  // that many small advances move it as one large one does.
  uint64_t carry_ms;
};

uint64_t gnio_clock_monotonic_ms(const GNIO_Clock * clock) {
  return clock->monotonic_ms(clock->ctx);
}

int64_t gnio_clock_unix_s(const GNIO_Clock * clock) {
  return clock->unix_s(clock->ctx);
}

static uint64_t system_monotonic_ms(void * ctx) {
  (void)ctx;
  // Never negative (cutil's promise), so the conversion keeps the value.
  return (uint64_t)gcu_clock_monotonic_ms();
}

static int64_t system_unix_s(void * ctx) {
  (void)ctx;
  // time(), not timespec_get(): the second is all that is read, and the
  // MinGW headers do not declare timespec_get under -std=c17. POSIX and the
  // Windows C runtime both count it from the Unix epoch.
  time_t t = time(NULL);
  if (t == (time_t)-1) {
    // Nothing here can do better than the epoch; the Unix second is never
    // used to time anything.
    return 0;
  }
  return (int64_t)t;
}

static const GNIO_Clock system_clock = {
  NULL, system_monotonic_ms, system_unix_s,
};

const GNIO_Clock * gnio_clock_system(void) {
  return &system_clock;
}

static uint64_t virtual_monotonic_ms(void * ctx) {
  return ((GNIO_VirtualClock *)ctx)->now_ms;
}

static int64_t virtual_unix_s(void * ctx) {
  return ((GNIO_VirtualClock *)ctx)->unix_s;
}

GNIO_Result gnio_virtual_clock_create(const GNIO_Allocator * allocator,
    uint64_t start_ms, int64_t start_unix_s, GNIO_VirtualClock ** out_clock) {
  if (!out_clock || start_ms == GNIO_NEVER) {
    return GNIO_ERR_INVALID;
  }
  if (!allocator) {
    allocator = gnio_allocator_default();
  }
  GNIO_VirtualClock * clock = allocator->malloc_fn(allocator->ctx,
      sizeof *clock);
  if (!clock) {
    return GNIO_ERR_OOM;
  }
  clock->iface.ctx = clock;
  clock->iface.monotonic_ms = virtual_monotonic_ms;
  clock->iface.unix_s = virtual_unix_s;
  clock->allocator = allocator;
  clock->now_ms = start_ms;
  clock->unix_s = start_unix_s;
  clock->carry_ms = 0;
  *out_clock = clock;
  return GNIO_OK;
}

void gnio_virtual_clock_destroy(GNIO_VirtualClock * clock) {
  if (!clock) {
    return;
  }
  clock->allocator->free_fn(clock->allocator->ctx, clock);
}

const GNIO_Clock * gnio_virtual_clock_clock(GNIO_VirtualClock * clock) {
  return clock ? &clock->iface : NULL;
}

GNIO_Result gnio_virtual_clock_advance(GNIO_VirtualClock * clock,
    uint64_t ms) {
  if (!clock || ms >= GNIO_NEVER - clock->now_ms) {
    return GNIO_ERR_INVALID;
  }
  clock->now_ms += ms;
  uint64_t total = clock->carry_ms + ms % 1000;
  uint64_t seconds = ms / 1000 + total / 1000;
  clock->carry_ms = total % 1000;
  // Saturate rather than overflow: a test that runs a clock past the year
  // 292 billion has asked for nothing a connection can check. seconds is
  // below 2^55 (ms is a uint64_t), so from a negative start it always fits.
  if (clock->unix_s >= 0 && seconds > (uint64_t)(INT64_MAX - clock->unix_s)) {
    clock->unix_s = INT64_MAX;
  } else {
    clock->unix_s += (int64_t)seconds;
  }
  return GNIO_OK;
}

GNIO_Result gnio_virtual_clock_advance_to(GNIO_VirtualClock * clock,
    uint64_t at_ms) {
  if (!clock || at_ms < clock->now_ms || at_ms == GNIO_NEVER) {
    return GNIO_ERR_INVALID;
  }
  return gnio_virtual_clock_advance(clock, at_ms - clock->now_ms);
}

GNIO_Result gnio_virtual_clock_set_unix(GNIO_VirtualClock * clock,
    int64_t unix_s) {
  if (!clock) {
    return GNIO_ERR_INVALID;
  }
  clock->unix_s = unix_s;
  clock->carry_ms = 0;
  return GNIO_OK;
}
