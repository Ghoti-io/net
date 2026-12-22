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
 * The scheduler over a cutil loop: a park is a timer the fiber waits on, and
 * a wake cancels it.
 */

#include <ghoti.io/net/fiber.h>

#include <ghoti.io/cutil/fiber.h>

#if GCU_FIBER_SUPPORTED && GCU_LOOP_SUPPORTED

static GNIO_Result of_loop(GCU_Loop_Result r) {
  switch (r) {
  case GCU_LOOP_OK:
    return GNIO_OK;
  case GCU_LOOP_ERR_OOM:
    return GNIO_ERR_OOM;
  case GCU_LOOP_ERR_STATE:
    return GNIO_ERR_CANCELLED; // the loop is being destroyed
  default:
    return GNIO_ERR_INVALID;
  }
}

// TODO(windows): cutil's fibers are Windows's own there, resumed from a
// completion port; run under Wine, never on a Windows machine.
static GNIO_Result loop_park(void * ctx, GNIO_FiberPark * park,
    uint64_t delay_ms) {
  GCU_Loop * loop = ctx;
  if (!gcu_fiber_current()) {
    return GNIO_ERR_INVALID;
  }
  gcu_loop_op_init(&park->timer, NULL, NULL);
  GCU_Loop_Result r = gcu_loop_timer_start(loop, &park->timer, delay_ms);
  if (r != GCU_LOOP_OK) {
    return of_loop(r);
  }
  // Completed or canceled, either is a return to check the condition.
  return of_loop(gcu_loop_fiber_wait(&park->timer));
}

static void loop_wake(void * ctx, GNIO_FiberPark * park) {
  // A timer that has already fired resumes the fiber with its completion.
  (void)gcu_loop_timer_cancel(ctx, &park->timer);
}

GNIO_Result gnio_fiber_scheduler_loop(GCU_Loop * loop,
    GNIO_FiberScheduler * out_scheduler) {
  if (!loop || !out_scheduler) {
    return GNIO_ERR_INVALID;
  }
  out_scheduler->ctx = loop;
  out_scheduler->park = loop_park;
  out_scheduler->wake = loop_wake;
  return GNIO_OK;
}

#else

GNIO_Result gnio_fiber_scheduler_loop(GCU_Loop * loop,
    GNIO_FiberScheduler * out_scheduler) {
  return loop && out_scheduler ? GNIO_ERR_UNSUPPORTED : GNIO_ERR_INVALID;
}

#endif
