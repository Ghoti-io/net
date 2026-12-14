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
 * The counts a server and a dialer keep. Each is an atomic 64-bit value in a
 * wrapper, so that a plain `++` does not compile, and touched only through
 * the functions below (`tools/check-counters.py` checks that). The explicit
 * alignment is what the atomics require on a 32-bit host, where a
 * `uint64_t` inside a struct is aligned to 4.
 */

#ifndef GHOTI_IO_GNIO_SRC_OBSERVE_COUNTER_INTERNAL_H
#define GHOTI_IO_GNIO_SRC_OBSERVE_COUNTER_INTERNAL_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/net/conn.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define GNIO_ALIGNAS8 alignas(8)
#else
#define GNIO_ALIGNAS8 _Alignas(8)
#endif

/** One count. */
typedef struct GNIO_Counter {
  GNIO_ALIGNAS8 uint64_t value;
} GNIO_Counter;

static inline void gnio_counter_add(GNIO_Counter * c, uint64_t n) {
  (void)gcu_atomic_fetch_add_u64(&c->value, n);
}

static inline void gnio_counter_sub(GNIO_Counter * c, uint64_t n) {
  (void)gcu_atomic_fetch_sub_u64(&c->value, n);
}

static inline uint64_t gnio_counter_read(const GNIO_Counter * c) {
  return gcu_atomic_load_relaxed_u64(&c->value);
}

/** What a connection adds to, for the server or dialer that drives it. */
typedef struct GNIO_ConnCounters {
  GNIO_Counter handshakes_started;
  GNIO_Counter handshakes_completed;
  GNIO_Counter handshakes_failed;
  GNIO_Counter handshakes_timed_out;
  GNIO_Counter ends[GNIO_END_COUNT];
  GNIO_Counter bytes_in;
  GNIO_Counter bytes_out;
} GNIO_ConnCounters;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SRC_OBSERVE_COUNTER_INTERNAL_H
