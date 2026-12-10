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
 * The scripted fetcher: a ::GNIO_TlsFetcher for tests.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/script.h>
#include <string.h>

typedef struct Pending {
  GNIO_Conn * conn;
  GTLS_Conn * tls;
} Pending;

struct GNIO_ScriptFetcher {
  const GNIO_Allocator * alloc;
  GNIO_Script * script;
  GNIO_ScriptFetchMode mode;
  uint64_t delay_ms;
  GNIO_TlsFetcher iface;
  unsigned kind;
  uint8_t * der;
  size_t der_len;
  Pending pending[GNIO_SCRIPT_FETCHER_MAX];
  size_t pending_count;
  GNIO_ScriptFetcherCounts counts;
};

static void finish_call(void * ctx) {
  gnio_script_fetcher_finish(ctx);
}

static void fetch_start(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  GNIO_ScriptFetcher * f = ctx;
  f->counts.starts++;
  if (f->pending_count == GNIO_SCRIPT_FETCHER_MAX) {
    // Not served: the handshake waits for its deadline, as a fetcher with no
    // room for it leaves it.
    return;
  }
  f->pending[f->pending_count].conn = conn;
  f->pending[f->pending_count].tls = tls;
  f->pending_count++;
  if (f->script && f->mode != GNIO_SCRIPT_FETCH_NEVER) {
    if (f->delay_ms) {
      gnio_script_advance(f->script, f->delay_ms);
    }
    gnio_script_call(f->script, finish_call, f);
  }
}

static void fetch_cancel(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls) {
  GNIO_ScriptFetcher * f = ctx;
  f->counts.cancels++;
  for (size_t i = 0; i < f->pending_count; i++) {
    if (f->pending[i].conn == conn && f->pending[i].tls == tls) {
      f->pending[i] = f->pending[f->pending_count - 1];
      f->pending_count--;
      return;
    }
  }
}

GNIO_Result gnio_script_fetcher_create(const GNIO_Allocator * allocator,
    GNIO_Script * script, GNIO_ScriptFetchMode mode, uint64_t delay_ms,
    GNIO_ScriptFetcher ** out) {
  if (!out || (unsigned)mode > (unsigned)GNIO_SCRIPT_FETCH_NEVER) {
    return GNIO_ERR_INVALID;
  }
  if (!allocator) {
    allocator = gnio_allocator_default();
  }
  GNIO_ScriptFetcher * f = allocator->malloc_fn(allocator->ctx, sizeof *f);
  if (!f) {
    return GNIO_ERR_OOM;
  }
  memset(f, 0, sizeof *f);
  f->alloc = allocator;
  f->script = script;
  f->mode = mode;
  f->delay_ms = delay_ms;
  f->iface.ctx = f;
  f->iface.start = fetch_start;
  f->iface.cancel = fetch_cancel;
  *out = f;
  return GNIO_OK;
}

void gnio_script_fetcher_destroy(GNIO_ScriptFetcher * f) {
  if (!f) {
    return;
  }
  if (f->der) {
    f->alloc->free_fn(f->alloc->ctx, f->der);
  }
  f->alloc->free_fn(f->alloc->ctx, f);
}

const GNIO_TlsFetcher * gnio_script_fetcher_fetcher(GNIO_ScriptFetcher * f) {
  return f ? &f->iface : NULL;
}

GNIO_Result gnio_script_fetcher_set_answer(GNIO_ScriptFetcher * f,
    unsigned kind, const void * der, size_t len) {
  if (!f || !der || len == 0) {
    return GNIO_ERR_INVALID;
  }
  uint8_t * copy = f->alloc->malloc_fn(f->alloc->ctx, len);
  if (!copy) {
    return GNIO_ERR_OOM;
  }
  memcpy(copy, der, len);
  if (f->der) {
    f->alloc->free_fn(f->alloc->ctx, f->der);
  }
  f->der = copy;
  f->der_len = len;
  f->kind = kind;
  return GNIO_OK;
}

// Say something for every open want, so that the resume is not refused.
static void settle(GNIO_ScriptFetcher * f, GTLS_Conn * tls) {
  const GTLS_RevocationWant * wants = NULL;
  size_t count = 0;
  if (gtls_conn_revocation_wanted(tls, &wants, &count) != GTLS_OK) {
    return;
  }
  for (size_t i = 0; i < count; i++) {
    if (wants[i].state != GTLS_FETCH_NONE) {
      continue;
    }
    if (f->mode == GNIO_SCRIPT_FETCH_ANSWER && f->der) {
      GTLS_Result r = gtls_conn_revocation_answer(tls, i, f->kind, f->der,
          f->der_len);
      if (r == GTLS_OK) {
        f->counts.answers++;
        continue;
      }
      if (r == GTLS_ERR_OOM) {
        f->counts.oom++;
      }
    }
    // Unavailable: chosen, or the answer could not be handed in. An answer
    // `tls` dropped for its size is unavailable already, and this is then
    // refused, which changes nothing.
    if (wants[i].state == GTLS_FETCH_NONE
        && gtls_conn_revocation_unavailable(tls, i) == GTLS_OK) {
      f->counts.unavailable++;
    }
  }
}

size_t gnio_script_fetcher_finish(GNIO_ScriptFetcher * f) {
  if (!f || f->mode == GNIO_SCRIPT_FETCH_NEVER) {
    return 0;
  }
  // A resume can end its connection, and a connection can suspend again:
  // each fetch is taken off the list before its connection is resumed, and
  // only those pending now are finished.
  size_t n = f->pending_count;
  size_t done = 0;
  for (size_t k = 0; k < n && f->pending_count > 0; k++) {
    Pending p = f->pending[0];
    f->pending[0] = f->pending[f->pending_count - 1];
    f->pending_count--;
    settle(f, p.tls);
    f->counts.resumes++;
    done++;
    gnio_conn_tls_resume(p.conn);
  }
  return done;
}

GNIO_ScriptFetcherCounts gnio_script_fetcher_counts(
    const GNIO_ScriptFetcher * f) {
  GNIO_ScriptFetcherCounts c;
  memset(&c, 0, sizeof c);
  if (f) {
    c = f->counts;
    c.pending = f->pending_count;
  }
  return c;
}
