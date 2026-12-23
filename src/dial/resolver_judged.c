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
 * gnio_resolver_judged(): a ::GNIO_Resolver that asks another one and judges
 * every address it answers. Nothing is passed on until the last answer is in,
 * and then all of it or none: a name that answers a public address and a
 * private one is refused, whichever family each is in, rather than left to
 * whichever the dialer's attempts reach first. The dialer connects to the
 * addresses it is given and never looks the name up again, so what was judged
 * is what is connected to.
 */

#include <ghoti.io/net/macros.h>

#include "lookup_internal.h"

#include <ghoti.io/net/address.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/resolve.h>

#include <stdint.h>
#include <string.h>

enum { V6, V4 };

// The resolver gnio_resolver_judged() makes.
typedef struct JudgeResolver {
  GNIO_Judge judge; // first: its address is the resolver's `ctx`
  bool own_inner;
} JudgeResolver;

typedef struct Judged {
  GNIO_Lookup asked;    // what the inner resolver answers
  GNIO_Lookup * lookup; // the dialer's
  GNIO_Judge * judge;           // gone once `over`
  const GNIO_Allocator * alloc; // outlives it
  GNIO_ResolveStatus status[2];
  int os_error[2];
  GCU_Socket_Address * addresses[2];
  size_t count[2];
  bool refused;
  bool starting;   // the inner resolver's start has not returned
  bool delivering;
  bool over;       // told finally, or canceled: nothing is due
} Judged;

static void free_judged(Judged * j) {
  const GNIO_Allocator * a = j->alloc;
  for (int f = V6; f <= V4; f++) {
    if (j->addresses[f]) {
      a->free_fn(a->ctx, j->addresses[f]);
    }
  }
  a->free_fn(a->ctx, j);
}

// Freed by whichever of these is the last to need it.
static void settle(Judged * j) {
  if (j->over && !j->starting && !j->delivering) {
    free_judged(j);
  }
}

// Take part of an answer. Every address is judged, whatever becomes of it: one
// there is no memory to keep, and one that comes after memory ran out.
static void take(Judged * j, int f, const GNIO_ResolveAnswer * answer) {
  if (answer->status != GNIO_RESOLVE_OK || !answer->addresses
      || !answer->count) {
    return;
  }
  for (size_t i = 0; i < answer->count; i++) {
    if (!gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {
      j->refused = true;
    }
  }
  if (j->status[f] == GNIO_RESOLVE_OOM) {
    return;
  }
  const GNIO_Allocator * a = j->alloc;
  const size_t most = SIZE_MAX / sizeof(GCU_Socket_Address);
  GCU_Socket_Address * grown = NULL;
  if (answer->count <= most - j->count[f]) {
    grown = a->realloc_fn(a->ctx, j->addresses[f],
        (j->count[f] + answer->count) * sizeof *grown);
  }
  if (!grown) {
    j->status[f] = GNIO_RESOLVE_OOM;
    return;
  }
  memcpy(grown + j->count[f], answer->addresses,
      answer->count * sizeof *grown);
  j->addresses[f] = grown;
  j->count[f] += answer->count;
}

// Tell the dialer one thing of family `f`.
static void tell(Judged * j, int f, GNIO_ResolveStatus status, int os_error,
    bool final) {
  if (j->over) {
    return; // it withdrew the lookup at the answer before this one
  }
  GNIO_ResolveAnswer out;
  memset(&out, 0, sizeof out);
  out.family = f == V6 ? GCU_SOCKET_IPV6 : GCU_SOCKET_IPV4;
  out.status = status;
  out.os_error = os_error;
  if (status == GNIO_RESOLVE_OK) {
    out.addresses = j->addresses[f];
    out.count = j->count[f];
  }
  out.final = final;
  if (final) {
    j->over = true;
  }
  gnio_lookup_deliver(j->lookup, &out);
}

// Everything is in: tell the dialer, whole or not at all.
static void deliver(Judged * j) {
  j->delivering = true;
  for (int f = V6; f <= V4; f++) {
    const bool last = f == V4;
    if (j->refused) {
      tell(j, f, GNIO_RESOLVE_NOT_ALLOWED, 0, last);
    } else if (j->status[f] != GNIO_RESOLVE_OK && j->count[f]) {
      // Part of the family came before what failed.
      tell(j, f, GNIO_RESOLVE_OK, 0, false);
      tell(j, f, j->status[f], j->os_error[f], last);
    } else {
      tell(j, f, j->status[f], j->os_error[f], last);
    }
  }
  j->delivering = false;
  settle(j);
}

static void relay(void * relay_ctx, const GNIO_ResolveAnswer * answer) {
  Judged * j = relay_ctx;
  const int f = answer->family == GCU_SOCKET_IPV6 ? V6 : V4;
  if (j->status[f] != GNIO_RESOLVE_OOM) {
    j->status[f] = answer->status;
    j->os_error[f] = answer->os_error;
  }
  take(j, f, answer);
  if (answer->final) {
    deliver(j);
  }
}

GNIO_Result gnio_judge_start(void * ctx, GNIO_Lookup * lookup, GCU_Loop * loop,
    const char * name, size_t name_len, uint16_t port) {
  GNIO_Judge * s = ctx;
  Judged * j = s->alloc->malloc_fn(s->alloc->ctx, sizeof *j);
  if (!j) {
    return GNIO_ERR_OOM;
  }
  memset(j, 0, sizeof *j);
  j->judge = s;
  j->alloc = s->alloc;
  j->lookup = lookup;
  j->asked.relay = relay;
  j->asked.relay_ctx = j;
  j->asked.live = true;
  // A family that is never answered has no address.
  j->status[V6] = j->status[V4] = GNIO_RESOLVE_NOT_FOUND;
  gnio_lookup_set_data(lookup, j);
  j->starting = true;
  GNIO_Result r =
      s->inner.start(s->inner.ctx, &j->asked, loop, name, name_len, port);
  j->starting = false;
  if (r != GNIO_OK) {
    j->over = true;
  }
  settle(j);
  return r;
}

void gnio_judge_cancel(void * ctx, GNIO_Lookup * lookup) {
  GNIO_Judge * s = ctx;
  Judged * j = gnio_lookup_data(lookup);
  j->over = true;
  if (j->asked.live) {
    j->asked.live = false;
    s->inner.cancel(s->inner.ctx, &j->asked);
  }
  settle(j);
}

static void destroy(void * ctx) {
  JudgeResolver * s = ctx;
  if (s->own_inner && s->judge.inner.destroy) {
    s->judge.inner.destroy(s->judge.inner.ctx);
  }
  s->judge.alloc->free_fn(s->judge.alloc->ctx, s);
}

GNIO_Result gnio_resolver_judged(const GNIO_Allocator * allocator,
    const GNIO_Resolver * inner, bool own_inner, const GNIO_AddressRule * rule,
    GNIO_Resolver * out_resolver) {
  if (!out_resolver || (inner && (!inner->start || !inner->cancel))) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a = allocator ? allocator : gnio_allocator_default();
  JudgeResolver * s = a->malloc_fn(a->ctx, sizeof *s);
  if (!s) {
    return GNIO_ERR_OOM;
  }
  memset(s, 0, sizeof *s);
  s->judge.alloc = a;
  s->own_inner = own_inner;
  if (rule) {
    s->judge.rule = *rule;
  }
  if (inner) {
    s->judge.inner = *inner;
  } else {
    s->own_inner = true;
    GNIO_Result r = gnio_resolver_system(a, NULL, &s->judge.inner);
    if (r != GNIO_OK) {
      a->free_fn(a->ctx, s);
      return r;
    }
  }
  out_resolver->ctx = s;
  out_resolver->start = gnio_judge_start;
  out_resolver->cancel = gnio_judge_cancel;
  out_resolver->destroy = destroy;
  return GNIO_OK;
}
