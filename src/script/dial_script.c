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
 * A resolver and a connector that do as told at virtual times, and the loop
 * that runs a dialer against them.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/script.h>

#include <string.h>

/* One answer a resolver gives. */
typedef struct Answer {
  uint64_t after_ms;
  GNIO_ResolveAnswer answer;
  GCU_Socket_Address * addresses;
} Answer;

/* One answer still due to one lookup. */
typedef struct Due {
  struct Due * next;
  GNIO_Lookup * lookup; // NULL once canceled or delivered
  uint64_t at;
  size_t answer;
} Due;

struct GNIO_ScriptResolver {
  const GNIO_Allocator * alloc;
  const GNIO_Clock * clock;
  GNIO_Resolver iface;
  Answer * answers;
  size_t answer_count;
  Due * due;
  GNIO_Result fail;
  GNIO_ScriptResolverCounts counts;
};

typedef struct Plan {
  GNIO_ScriptAttemptPlan plan;
  bool used;
} Plan;

typedef struct Record {
  struct Record * next;
  GNIO_ScriptAttempt info;
  GNIO_Attempt * attempt; // NULL once completed
  uint64_t due;           // when it completes; GNIO_NEVER for never
  GNIO_Result result;
  int os_error;
  GNIO_Transport transport;
  uint64_t cancel_ms;
} Record;

typedef struct Source {
  GCU_Socket_Address destination;
  GCU_Socket_Source source;
} Source;

struct GNIO_ScriptConnector {
  const GNIO_Allocator * alloc;
  const GNIO_Clock * clock;
  GNIO_Connector iface;
  Plan * plans;
  size_t plan_count;
  Record * records; // in the order started
  Record * last;
  size_t record_count;
  Source * sources;
  size_t source_count;
};

static void * salloc(const GNIO_Allocator * a, size_t size) {
  void * p = a->malloc_fn(a->ctx, size);
  if (p) {
    memset(p, 0, size);
  }
  return p;
}

static void sfree(const GNIO_Allocator * a, void * p) {
  if (p) {
    a->free_fn(a->ctx, p);
  }
}

/* Make room for one more element of `size` bytes. */
static void * one_more(const GNIO_Allocator * a, void * old, size_t count,
    size_t size) {
  void * p = salloc(a, (count + 1) * size);
  if (p && count) {
    memcpy(p, old, count * size);
  }
  if (p) {
    sfree(a, old);
  }
  return p;
}

/* ---- The resolver ------------------------------------------------------------ */

static void deliver(GNIO_ScriptResolver * r, Due * d) {
  GNIO_Lookup * lookup = d->lookup;
  if (!lookup) {
    return;
  }
  d->lookup = NULL;
  GNIO_ResolveAnswer answer = r->answers[d->answer].answer;
  gnio_lookup_deliver(lookup, &answer);
}

static GNIO_Result resolver_start(void * ctx, GNIO_Lookup * lookup,
    GCU_Loop * loop, const char * name, size_t name_len, uint16_t port) {
  (void)loop;
  GNIO_ScriptResolver * r = ctx;
  r->counts.starts++;
  size_t len = name_len < sizeof r->counts.last_name - 1
      ? name_len
      : sizeof r->counts.last_name - 1;
  memcpy(r->counts.last_name, name, len);
  r->counts.last_name[len] = 0;
  r->counts.last_port = port;
  if (r->fail != GNIO_OK) {
    return r->fail;
  }
  uint64_t now = gnio_clock_monotonic_ms(r->clock);
  Due ** tail = &r->due;
  while (*tail) {
    tail = &(*tail)->next;
  }
  Due ** mine = tail; // where this lookup's answers begin
  Due * first = NULL;
  for (size_t i = 0; i < r->answer_count; i++) {
    Due * d = salloc(r->alloc, sizeof *d);
    if (!d) {
      // The lookup was not started: nothing may be left that names it.
      while (*mine) {
        Due * next = (*mine)->next;
        sfree(r->alloc, *mine);
        *mine = next;
      }
      return GNIO_ERR_OOM;
    }
    d->lookup = lookup;
    d->answer = i;
    d->at = r->answers[i].after_ms == GNIO_SCRIPT_IN_START
        ? GNIO_NEVER
        : now + r->answers[i].after_ms;
    *tail = d;
    tail = &d->next;
    if (!first) {
      first = d;
    }
  }
  for (Due * d = first; d; d = d->next) {
    if (r->answers[d->answer].after_ms == GNIO_SCRIPT_IN_START) {
      deliver(r, d);
    }
  }
  return GNIO_OK;
}

static void resolver_cancel(void * ctx, GNIO_Lookup * lookup) {
  GNIO_ScriptResolver * r = ctx;
  r->counts.cancels++;
  for (Due * d = r->due; d; d = d->next) {
    if (d->lookup == lookup) {
      d->lookup = NULL;
    }
  }
}

static void resolver_destroy(void * ctx) {
  GNIO_ScriptResolver * r = ctx;
  r->counts.destroys++;
}

GNIO_Result gnio_script_resolver_create(const GNIO_Allocator * allocator,
    const GNIO_Clock * clock, GNIO_ScriptResolver ** out_resolver) {
  if (!clock || !out_resolver) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a =
      allocator ? allocator : gnio_allocator_default();
  GNIO_ScriptResolver * r = salloc(a, sizeof *r);
  *out_resolver = r;
  if (!r) {
    return GNIO_ERR_OOM;
  }
  r->alloc = a;
  r->clock = clock;
  r->iface.ctx = r;
  r->iface.start = resolver_start;
  r->iface.cancel = resolver_cancel;
  r->iface.destroy = resolver_destroy;
  return GNIO_OK;
}

void gnio_script_resolver_destroy(GNIO_ScriptResolver * r) {
  if (!r) {
    return;
  }
  while (r->due) {
    Due * next = r->due->next;
    sfree(r->alloc, r->due);
    r->due = next;
  }
  for (size_t i = 0; i < r->answer_count; i++) {
    sfree(r->alloc, r->answers[i].addresses);
  }
  sfree(r->alloc, r->answers);
  sfree(r->alloc, r);
}

const GNIO_Resolver * gnio_script_resolver_resolver(GNIO_ScriptResolver * r) {
  return r ? &r->iface : NULL;
}

GNIO_Result gnio_script_resolver_answer(GNIO_ScriptResolver * r,
    uint64_t after_ms, const GNIO_ResolveAnswer * answer) {
  if (!r || !answer || (answer->count && !answer->addresses)) {
    return GNIO_ERR_INVALID;
  }
  GCU_Socket_Address * copy = NULL;
  if (answer->count) {
    copy = salloc(r->alloc, answer->count * sizeof *copy);
    if (!copy) {
      return GNIO_ERR_OOM;
    }
    memcpy(copy, answer->addresses, answer->count * sizeof *copy);
  }
  Answer * grown =
      one_more(r->alloc, r->answers, r->answer_count, sizeof *grown);
  if (!grown) {
    sfree(r->alloc, copy);
    return GNIO_ERR_OOM;
  }
  r->answers = grown;
  Answer * a = &grown[r->answer_count++];
  a->after_ms = after_ms;
  a->answer = *answer;
  a->answer.addresses = copy;
  a->addresses = copy;
  return GNIO_OK;
}

void gnio_script_resolver_fail_start(GNIO_ScriptResolver * r,
    GNIO_Result result) {
  if (r) {
    r->fail = result;
  }
}

uint64_t gnio_script_resolver_next_wakeup(const GNIO_ScriptResolver * r) {
  uint64_t at = GNIO_NEVER;
  for (const Due * d = r ? r->due : NULL; d; d = d->next) {
    if (d->lookup && d->at < at) {
      at = d->at;
    }
  }
  return at;
}

void gnio_script_resolver_run(GNIO_ScriptResolver * r) {
  if (!r) {
    return;
  }
  uint64_t now = gnio_clock_monotonic_ms(r->clock);
  for (;;) {
    // The earliest due, the first added among those of one time.
    Due * next = NULL;
    for (Due * d = r->due; d; d = d->next) {
      if (d->lookup && d->at <= now && (!next || d->at < next->at)) {
        next = d;
      }
    }
    if (!next) {
      return;
    }
    deliver(r, next);
  }
}

GNIO_ScriptResolverCounts gnio_script_resolver_counts(
    const GNIO_ScriptResolver * r) {
  GNIO_ScriptResolverCounts none;
  memset(&none, 0, sizeof none);
  return r ? r->counts : none;
}

/* ---- The connector -------------------------------------------------------------- */

static void complete(GNIO_ScriptConnector * c, Record * r) {
  GNIO_Attempt * attempt = r->attempt;
  if (!attempt) {
    return;
  }
  r->attempt = NULL;
  r->due = GNIO_NEVER;
  r->info.completed_ms = gnio_clock_monotonic_ms(c->clock);
  GNIO_Transport t = r->transport;
  memset(&r->transport, 0, sizeof r->transport);
  gnio_attempt_complete(attempt, r->result, r->os_error, t);
}

static bool same_address(const GCU_Socket_Address * a,
    const GCU_Socket_Address * b) {
  return a->family == b->family && a->port == b->port
      && a->scope_id == b->scope_id
      && !memcmp(a->bytes, b->bytes, sizeof a->bytes);
}

static void connector_start(void * ctx, GNIO_Attempt * attempt,
    GCU_Loop * loop, const GCU_Socket_Address * address) {
  (void)loop;
  GNIO_ScriptConnector * c = ctx;
  Record * r = salloc(c->alloc, sizeof *r);
  if (!r) {
    GNIO_Transport none;
    memset(&none, 0, sizeof none);
    gnio_attempt_complete(attempt, GNIO_ERR_OOM, 0, none);
    return;
  }
  uint64_t now = gnio_clock_monotonic_ms(c->clock);
  r->info.address = *address;
  r->info.started_ms = now;
  r->info.canceled_ms = GNIO_NEVER;
  r->info.completed_ms = GNIO_NEVER;
  r->attempt = attempt;
  r->due = GNIO_NEVER;
  r->result = GNIO_ERR_IO;
  gnio_attempt_set_data(attempt, r);
  if (c->last) {
    c->last->next = r;
  } else {
    c->records = r;
  }
  c->last = r;
  c->record_count++;
  for (size_t i = 0; i < c->plan_count; i++) {
    Plan * p = &c->plans[i];
    if (p->used
        || (p->plan.address.family
            && !same_address(&p->plan.address, address))) {
      continue;
    }
    p->used = true;
    r->result = p->plan.result;
    r->os_error = p->plan.os_error;
    r->transport = p->plan.transport;
    r->cancel_ms = p->plan.cancel_ms;
    if (p->plan.after_ms == 0) {
      complete(c, r);
    } else if (p->plan.after_ms != GNIO_NEVER) {
      r->due = now + p->plan.after_ms;
    }
    break;
  }
}

static void connector_cancel(void * ctx, GNIO_Attempt * attempt) {
  GNIO_ScriptConnector * c = ctx;
  Record * r = gnio_attempt_data(attempt);
  if (!r || r->attempt != attempt) {
    return;
  }
  uint64_t now = gnio_clock_monotonic_ms(c->clock);
  r->info.canceled_ms = now;
  // One already decided keeps its result; else it completes as canceled.
  if (r->due > now) {
    if (r->result == GNIO_OK && r->transport.close) {
      r->transport.close(r->transport.ctx, false);
    }
    memset(&r->transport, 0, sizeof r->transport);
    r->result = GNIO_ERR_IO;
    r->os_error = 0;
    r->due = now + r->cancel_ms;
  }
}

static bool connector_sources(void * ctx,
    const GCU_Socket_Address * destinations, size_t count,
    GCU_Socket_Source * out) {
  GNIO_ScriptConnector * c = ctx;
  if (!c->source_count) {
    return false;
  }
  for (size_t i = 0; i < count; i++) {
    out[i].available = false;
    for (size_t j = 0; j < c->source_count; j++) {
      if (same_address(&c->sources[j].destination, &destinations[i])) {
        out[i] = c->sources[j].source;
      }
    }
  }
  return true;
}

GNIO_Result gnio_script_connector_create(const GNIO_Allocator * allocator,
    const GNIO_Clock * clock, GNIO_ScriptConnector ** out_connector) {
  if (!clock || !out_connector) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a =
      allocator ? allocator : gnio_allocator_default();
  GNIO_ScriptConnector * c = salloc(a, sizeof *c);
  *out_connector = c;
  if (!c) {
    return GNIO_ERR_OOM;
  }
  c->alloc = a;
  c->clock = clock;
  c->iface.ctx = c;
  c->iface.start = connector_start;
  c->iface.cancel = connector_cancel;
  c->iface.sources = connector_sources;
  return GNIO_OK;
}

void gnio_script_connector_destroy(GNIO_ScriptConnector * c) {
  if (!c) {
    return;
  }
  while (c->records) {
    Record * next = c->records->next;
    if (c->records->transport.close) {
      c->records->transport.close(c->records->transport.ctx, false);
    }
    sfree(c->alloc, c->records);
    c->records = next;
  }
  for (size_t i = 0; i < c->plan_count; i++) {
    if (!c->plans[i].used && c->plans[i].plan.transport.close) {
      c->plans[i].plan.transport.close(c->plans[i].plan.transport.ctx, false);
    }
  }
  sfree(c->alloc, c->plans);
  sfree(c->alloc, c->sources);
  sfree(c->alloc, c);
}

const GNIO_Connector * gnio_script_connector_connector(
    GNIO_ScriptConnector * c) {
  return c ? &c->iface : NULL;
}

GNIO_Result gnio_script_connector_plan(GNIO_ScriptConnector * c,
    const GNIO_ScriptAttemptPlan * plan) {
  if (!c || !plan) {
    return GNIO_ERR_INVALID;
  }
  Plan * grown = one_more(c->alloc, c->plans, c->plan_count, sizeof *grown);
  if (!grown) {
    return GNIO_ERR_OOM;
  }
  c->plans = grown;
  c->plans[c->plan_count++].plan = *plan;
  return GNIO_OK;
}

GNIO_Result gnio_script_connector_source(GNIO_ScriptConnector * c,
    const GCU_Socket_Address * destination, const GCU_Socket_Source * source) {
  if (!c || !destination || !source) {
    return GNIO_ERR_INVALID;
  }
  Source * grown =
      one_more(c->alloc, c->sources, c->source_count, sizeof *grown);
  if (!grown) {
    return GNIO_ERR_OOM;
  }
  c->sources = grown;
  c->sources[c->source_count].destination = *destination;
  c->sources[c->source_count].source = *source;
  c->source_count++;
  return GNIO_OK;
}

size_t gnio_script_connector_attempts(const GNIO_ScriptConnector * c) {
  return c ? c->record_count : 0;
}

GNIO_ScriptAttempt gnio_script_connector_attempt(
    const GNIO_ScriptConnector * c, size_t index) {
  GNIO_ScriptAttempt none;
  memset(&none, 0, sizeof none);
  const Record * r = c ? c->records : NULL;
  while (r && index) {
    r = r->next;
    index--;
  }
  return r ? r->info : none;
}

uint64_t gnio_script_connector_next_wakeup(const GNIO_ScriptConnector * c) {
  uint64_t at = GNIO_NEVER;
  for (const Record * r = c ? c->records : NULL; r; r = r->next) {
    if (r->attempt && r->due < at) {
      at = r->due;
    }
  }
  return at;
}

void gnio_script_connector_run(GNIO_ScriptConnector * c) {
  if (!c) {
    return;
  }
  uint64_t now = gnio_clock_monotonic_ms(c->clock);
  for (;;) {
    // The earliest due, the first started among those of one time.
    Record * next = NULL;
    for (Record * r = c->records; r; r = r->next) {
      if (r->attempt && r->due <= now && (!next || r->due < next->due)) {
        next = r;
      }
    }
    if (!next) {
      return;
    }
    complete(c, next);
  }
}

/* ---- The loop ---------------------------------------------------------------- */

GNIO_Result gnio_script_dial_run(GNIO_VirtualClock * clock,
    GNIO_Dialer * dialer, GNIO_ScriptResolver * resolver,
    GNIO_ScriptConnector * connector, uint64_t until_ms) {
  if (!clock || !dialer) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Clock * c = gnio_virtual_clock_clock(clock);
  // A dial that stays due without moving is a fault of the dialer's: stop
  // rather than spin.
  unsigned stuck = 0;
  uint64_t last = GNIO_NEVER;
  for (;;) {
    uint64_t now = gnio_clock_monotonic_ms(c);
    uint64_t at = gnio_script_resolver_next_wakeup(resolver);
    uint64_t other = gnio_script_connector_next_wakeup(connector);
    at = other < at ? other : at;
    other = gnio_dialer_next_wakeup(dialer);
    at = other < at ? other : at;
    if (at > until_ms) {
      return until_ms > now ? gnio_virtual_clock_advance_to(clock, until_ms)
                            : GNIO_OK;
    }
    if (at > now) {
      GNIO_Result r = gnio_virtual_clock_advance_to(clock, at);
      if (r != GNIO_OK) {
        return r;
      }
      now = at;
    }
    stuck = now == last ? stuck + 1 : 0;
    last = now;
    if (stuck > 1000) {
      return GNIO_ERR_INTERNAL;
    }
    gnio_script_resolver_run(resolver);
    gnio_script_connector_run(connector);
    (void)gnio_dialer_tick(dialer);
  }
}
