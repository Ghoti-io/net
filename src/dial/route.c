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
 * Routes: the proxies a dial goes through.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/net/route.h>
#include <ghoti.io/security/secret.h>

#include "../tls/tls_internal.h"
#include "hop_internal.h"

#include <stddef.h>
#include <string.h>

static char lower(char c) {
  return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static GNIO_Result copy_hop(const GNIO_Hop * in, GNIO_RouteHop * out) {
  if ((in->kind != GNIO_HOP_SOCKS5 && in->kind != GNIO_HOP_EXCHANGE)
      || !in->port || in->host_len > GNIO_NAME_MAX + 1) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Result r =
      gnio_dial_name_host(in->host, in->host_len, in->port, out->host);
  if (r != GNIO_OK) {
    return r;
  }
  for (size_t i = 0; i < in->host_len; i++) {
    out->name[i] = lower(in->host[i]);
  }
  out->name_len = in->host_len;
  for (char * c = out->host; *c; c++) {
    *c = lower(*c);
  }
  out->kind = in->kind;
  out->port = in->port;
  if (in->tls) {
    const char * name = in->tls_host ? in->tls_host : out->host;
    const size_t len = in->tls_host ? in->tls_host_len : strlen(out->host);
    if (gnio_tls_endpoint_role(in->tls) != GTLS_ROLE_CLIENT
        || !gnio_dial_tls_name(name, len, out->tls_host, &out->tls_host_len)) {
      return GNIO_ERR_INVALID;
    }
    for (char * c = out->tls_host; *c; c++) {
      *c = lower(*c);
    }
  }
  if (in->kind == GNIO_HOP_EXCHANGE) {
    if (!in->exchange.begin || !in->exchange.feed || !in->exchange.end
        || in->username || in->password) {
      return GNIO_ERR_INVALID;
    }
    out->exchange = in->exchange;
    return GNIO_OK;
  }
  if (!in->username != !in->password
      || (in->username
          && (in->username_len < 1 || in->username_len > 255
              || in->password_len < 1 || in->password_len > 255))) {
    return GNIO_ERR_INVALID; // RFC 1929, section 2
  }
  if (in->username) {
    memcpy(out->username, in->username, in->username_len);
    memcpy(out->password, in->password, in->password_len);
    out->username_len = (uint8_t)in->username_len;
    out->password_len = (uint8_t)in->password_len;
  }
  return GNIO_OK;
}

static void free_route(GNIO_Route * r) {
  const GNIO_Allocator * a = r->alloc;
  (void)gsec_wipe(r->hops, r->count * sizeof *r->hops);
  a->free_fn(a->ctx, r);
}

GNIO_Result gnio_route_create(const GNIO_Allocator * allocator,
    const GNIO_Hop * hops, size_t count, GNIO_Route ** out_route) {
  if (!out_route) {
    return GNIO_ERR_INVALID;
  }
  *out_route = NULL;
  if (!hops || count < 1 || count > GNIO_ROUTE_HOPS_MAX) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a = allocator ? allocator : gnio_allocator_default();
  const size_t size = offsetof(GNIO_Route, hops) + count * sizeof(GNIO_RouteHop);
  GNIO_Route * r = a->malloc_fn(a->ctx, size);
  if (!r) {
    return GNIO_ERR_OOM;
  }
  memset(r, 0, size);
  r->refs = 1;
  r->alloc = a;
  r->count = count;
  for (size_t i = 0; i < count; i++) {
    const GNIO_Result result = copy_hop(&hops[i], &r->hops[i]);
    if (result != GNIO_OK) {
      free_route(r);
      return result;
    }
  }
  // Held only now, so that a failure has nothing to give back.
  for (size_t i = 0; i < count; i++) {
    r->hops[i].tls = hops[i].tls;
    if (hops[i].tls) {
      gnio_tls_endpoint_hold(hops[i].tls);
    }
  }
  *out_route = r;
  return GNIO_OK;
}

void gnio_route_retain(const GNIO_Route * route) {
  if (route) {
    (void)gcu_atomic_fetch_add_u32(&((GNIO_Route *)(uintptr_t)route)->refs, 1);
  }
}

void gnio_route_release(const GNIO_Route * route) {
  GNIO_Route * r = (GNIO_Route *)(uintptr_t)route;
  if (!r || gcu_atomic_fetch_sub_u32(&r->refs, 1) != 1) {
    return;
  }
  for (size_t i = 0; i < r->count; i++) {
    if (r->hops[i].tls) {
      gnio_tls_endpoint_unhold(r->hops[i].tls);
    }
    if (r->hops[i].exchange.release) {
      r->hops[i].exchange.release(r->hops[i].exchange.ctx);
    }
  }
  free_route(r);
}

static bool same_hop(const GNIO_RouteHop * a, const GNIO_RouteHop * b) {
  return a->kind == b->kind && a->port == b->port
      && !strcmp(a->name, b->name) && a->tls == b->tls
      && !strcmp(a->tls_host, b->tls_host)
      && a->username_len == b->username_len
      && a->password_len == b->password_len
      && !memcmp(a->username, b->username, a->username_len)
      && !memcmp(a->password, b->password, a->password_len)
      && a->exchange.begin == b->exchange.begin
      && a->exchange.feed == b->exchange.feed
      && a->exchange.ctx == b->exchange.ctx;
}

bool gnio_route_equal(const GNIO_Route * a, const GNIO_Route * b) {
  if (a == b) {
    return true;
  }
  if (!a || !b || a->count != b->count) {
    return false;
  }
  for (size_t i = 0; i < a->count; i++) {
    if (!same_hop(&a->hops[i], &b->hops[i])) {
      return false;
    }
  }
  return true;
}
