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
 * gnio_resolver_system(): cutil's system resolver as a ::GNIO_Resolver. Each
 * lookup is two of cutil's, IPv6 started first and then IPv4 (RFC 8305,
 * section 3), and each family's answer is delivered as it comes.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/core.h>
#include <ghoti.io/net/resolve.h>

#include <ghoti.io/cutil/resolver.h>

#include <string.h>

enum { V6, V4 };

typedef struct System {
  const GNIO_Allocator * alloc;
  GCU_Resolver * resolver;
} System;

typedef struct Lookup {
  System * system;
  GNIO_Lookup * lookup;
  GCU_Resolver_Lookup family[2];
  bool answered[2];
  char name[GCU_RESOLVER_NAME_MAX + 1];
} Lookup;

static void free_lookup(Lookup * l) {
  const GNIO_Allocator * a = l->system->alloc;
  a->free_fn(a->ctx, l);
}

static GNIO_ResolveStatus status_of(GCU_Resolver_Result r) {
  switch (r) {
  case GCU_RESOLVER_OK:
    return GNIO_RESOLVE_OK;
  case GCU_RESOLVER_NOT_FOUND:
    return GNIO_RESOLVE_NOT_FOUND;
  case GCU_RESOLVER_TRY_AGAIN:
    return GNIO_RESOLVE_TRY_AGAIN;
  case GCU_RESOLVER_ERR_OOM:
    return GNIO_RESOLVE_OOM;
  default:
    return GNIO_RESOLVE_FAILED;
  }
}

static void answered(GCU_Resolver_Lookup * record,
    const GCU_Resolver_Answer * answer, void * ud) {
  Lookup * l = ud;
  int f = record == &l->family[V6] ? V6 : V4;
  l->answered[f] = true;
  GNIO_ResolveAnswer out;
  memset(&out, 0, sizeof out);
  out.family = f == V6 ? GCU_SOCKET_IPV6 : GCU_SOCKET_IPV4;
  out.status = status_of(answer->status);
  out.os_error = answer->error ? answer->error : answer->os_error;
  out.addresses = answer->addresses;
  out.count = answer->count;
  out.final = l->answered[V6] && l->answered[V4];
  GNIO_Lookup * lookup = l->lookup;
  bool final = out.final;
  // The answer is cutil's until this returns; the record may be canceled,
  // and so freed, from inside the delivery, unless it was the last.
  gnio_lookup_deliver(lookup, &out);
  if (final) {
    free_lookup(l);
  }
}

static GNIO_Result result_of(GCU_Resolver_Result r) {
  switch (r) {
  case GCU_RESOLVER_ERR_OOM:
    return GNIO_ERR_OOM;
  case GCU_RESOLVER_ERR_LIMIT:
    return GNIO_ERR_LIMIT;
  case GCU_RESOLVER_ERR_UNSUPPORTED:
    return GNIO_ERR_UNSUPPORTED;
  case GCU_RESOLVER_ERR_OS:
    return GNIO_ERR_IO;
  default:
    return GNIO_ERR_INVALID;
  }
}

// TODO(windows): the two lookups are Winsock's getaddrinfo there; run under
// Wine, never on a Windows machine.
static GNIO_Result start(void * ctx, GNIO_Lookup * lookup, GCU_Loop * loop,
    const char * name, size_t name_len, uint16_t port) {
  System * s = ctx;
  if (name_len > GCU_RESOLVER_NAME_MAX || !loop) {
    return GNIO_ERR_INVALID;
  }
  Lookup * l = s->alloc->malloc_fn(s->alloc->ctx, sizeof *l);
  if (!l) {
    return GNIO_ERR_OOM;
  }
  memset(l, 0, sizeof *l);
  l->system = s;
  l->lookup = lookup;
  memcpy(l->name, name, name_len);
  GCU_Socket_Family families[2] = {GCU_SOCKET_IPV6, GCU_SOCKET_IPV4};
  for (int f = V6; f <= V4; f++) {
    gcu_resolver_lookup_init(&l->family[f], answered, l);
    GCU_Resolver_Result r = gcu_resolver_lookup_start(s->resolver, loop,
        &l->family[f], l->name, port, families[f], GCU_SOCKET_STREAM);
    if (r != GCU_RESOLVER_OK) {
      if (f == V4) {
        (void)gcu_resolver_lookup_cancel(&l->family[V6]);
      }
      free_lookup(l);
      return result_of(r);
    }
  }
  gnio_lookup_set_data(lookup, l);
  return GNIO_OK;
}

static void cancel(void * ctx, GNIO_Lookup * lookup) {
  (void)ctx;
  Lookup * l = gnio_lookup_data(lookup);
  for (int f = V6; f <= V4; f++) {
    if (!l->answered[f]) {
      (void)gcu_resolver_lookup_cancel(&l->family[f]);
    }
  }
  free_lookup(l);
}

static void destroy(void * ctx) {
  System * s = ctx;
  gcu_resolver_destroy(s->resolver);
  const GNIO_Allocator * a = s->alloc;
  a->free_fn(a->ctx, s);
}

GNIO_Result gnio_resolver_system(const GNIO_Allocator * allocator,
    const GCU_Resolver_Config * config, GNIO_Resolver * out_resolver) {
  if (!out_resolver) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a =
      allocator ? allocator : gnio_allocator_default();
  System * s = a->malloc_fn(a->ctx, sizeof *s);
  if (!s) {
    return GNIO_ERR_OOM;
  }
  s->alloc = a;
  s->resolver = NULL;
  GCU_Resolver_Config defaults;
  if (!config) {
    // As many lookups of this kind wait as a dialer makes by default.
    GNIO_Limits limits;
    gnio_limits_default(&limits);
    gcu_resolver_config_default(&defaults);
    defaults.max_queued = (size_t)limits.max_dial_lookups * 2;
    config = &defaults;
  }
  GCU_Resolver_Result r = gcu_resolver_create(&s->resolver, config);
  if (r != GCU_RESOLVER_OK) {
    a->free_fn(a->ctx, s);
    return result_of(r);
  }
  out_resolver->ctx = s;
  out_resolver->start = start;
  out_resolver->cancel = cancel;
  out_resolver->destroy = destroy;
  return GNIO_OK;
}
