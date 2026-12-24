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
 * The dialer: names and addresses in, a connection or a reason out, by RFC
 * 8305 (Happy Eyeballs). Everything it does is driven by three inputs
 * (resolver answers, attempt completions and time), so that a test drives
 * the whole of it with scripts and a virtual clock.
 *
 * A dial is advanced by one function, advance(), which is never entered
 * twice at once for one dial: what arrives while it runs (a resolver that
 * answers from within its start, a connect that fails at once) is recorded
 * and taken up by the pass already running. No outcome is told from inside
 * the call that made the dial.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/cutil/once.h>
#include <ghoti.io/cutil/tls.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/script.h>

#include "../server/dialed.h"
#include "../tls/tls_internal.h"
#include "connector_internal.h"
#include "hop_internal.h"
#include "lookup_internal.h"
#include "../conn/conn_internal.h"
#include "../observe/counter_internal.h"
#include "sort_internal.h"

#include <string.h>

/** Addresses of one family past which more are ignored: a dial's whole time
 *  holds fewer attempts than this at the recommended stagger. */
#define MAX_ADDRESSES 128 // of each family
#define MAX_ENTRIES (2 * MAX_ADDRESSES)
#define MAX_NAME GNIO_NAME_MAX
/** RFC 8305, section 5: "MUST NOT be started within 10 milliseconds". */
#define MIN_ATTEMPT_GAP_MS 10
#define MIN_ATTEMPT_DELAY_MS 10
#define MAX_ATTEMPT_DELAY_MS 2000

enum { V6 = 0, V4 = 1 };

/** What the dialer and the connections it made share: the counts, which a
 *  connection adds to after the dialer may be gone. */
typedef struct Shared {
  uint32_t refs;
  const GNIO_Allocator * alloc;
  GNIO_ConnCounters conns;
} Shared;

#define DIALER_COUNTS(X) \
  X(dials) X(attempts) X(lookups) X(lookups_in_flight) X(connected) \
  X(canceled) X(refused_pressure) X(refused_lookups)

typedef struct DialerCounters {
#define DIALER_COUNT_MEMBER(name) GNIO_Counter name;
  DIALER_COUNTS(DIALER_COUNT_MEMBER)
#undef DIALER_COUNT_MEMBER
  GNIO_Counter failures[GNIO_DIAL_FAILURE_COUNT];
} DialerCounters;

#define COUNT(dialer, field) gnio_counter_add(&(dialer)->counts.field, 1)

struct GNIO_Attempt {
  GNIO_Dial * dial;
  GNIO_Attempt * next;
  uint64_t number; // 1 for the dial's first
  GCU_Socket_Address address;
  GCU_Socket_Address local;
  bool completed;  // the connector has reported
  bool handled;    // and advance() has taken it up
  bool canceled;
  GNIO_Result result;
  int os_error;
  GNIO_Transport transport;
  void * data;
};

struct GNIO_Dial {
  GNIO_Dialer * dialer;
  char tls_host[MAX_NAME + 1]; // what TLS verifies, when options.tls
  size_t tls_host_len;
  GNIO_Dial * prev;
  GNIO_Dial * next;
  GCU_Loop * loop;
  GNIO_DialOptions options;

  GNIO_Resolver resolver; // the dialer's, or `judge` over it
  GNIO_Judge judge;       // with options.address_rule
  bool not_allowed;       // an address given is one the rule does not allow
  GNIO_Lookup lookup;
  bool answered[2];
  GNIO_ResolveStatus status[2];
  int resolve_error;

  // The addresses, in the order they arrived, and those not yet tried, in
  // the order they will be.
  GNIO_SortEntry * entries;
  uint16_t * untried;
  size_t capacity;
  size_t count;
  size_t asked;    // entries whose source has been asked for
  size_t count_of[2]; // entries of each family
  size_t pending;  // entries not yet attempted
  bool * tried;    // by entry
  bool by_address;
  bool attempting; // attempts have begun
  bool resorted;   // entries arrived since untried was ordered
  size_t tried_of[2];
  int last_family;

  GNIO_Attempt * attempts;
  size_t in_progress; // attempts the connector has not reported
  uint64_t attempt_number;
  uint64_t started_ms;
  uint64_t deadline;
  uint64_t resolution_at;
  uint64_t next_at;
  uint64_t last_start;
  int last_error;
  GNIO_DialFailure last_failure;
  bool lost;    // addresses there was no memory to keep, or to try
  bool stalled; // no memory to start an attempt

  // The route, once its first proxy is connected to.
  char dest[MAX_NAME + 1]; // what the last is asked for
  uint16_t dest_port;
  bool walking;
  size_t hop_at;      // the proxy that is asked
  GNIO_HopLink * hop; // it, until it is open
  GCU_Socket_Address peer;
  GCU_Socket_Address local;

  bool canceled;
  bool done;
  bool input;     // something arrived that advance() has not looked at
  uint32_t busy;  // advance(), or a call that must not release the dial
  uint64_t ticked;

  GCU_Loop_Op timer;
  uint64_t timer_at;
};

struct GNIO_Dialer {
  GNIO_Limits limits;
  GNIO_Timeouts timeouts;
  GNIO_EndHook end_hook;
  GNIO_Budget * budget;
  const GNIO_Allocator * alloc;
  const GNIO_Clock * clock;
  GNIO_Resolver resolver;
  bool own_resolver;
  GNIO_PolicyRow * policy; // the caller's table, or NULL for the default
  size_t policy_count;
  GNIO_Connector connector;
  bool system_connector; // `connector` is this dialer's own
  GCU_MUTEX_T lock;
  GNIO_Dial * dials; // (lock)
  size_t dial_count; // (lock)
  uint64_t tick;
  DialerCounters counts;
  Shared * shared;
};

/* ---- The mark around a call into the resolver ----------------------------- */

typedef struct Mark {
  const GNIO_Dialer * dialer;
  struct Mark * prev;
} Mark;

static GCU_Once mark_once = GCU_ONCE_INIT;
static GCU_TLS mark_key;
static bool mark_key_made;

static void mark_make(void) {
  mark_key_made = gcu_tls_create(&mark_key, NULL) == 0;
}

static void mark_enter(Mark * m, const GNIO_Dialer * dialer) {
  m->dialer = dialer;
  m->prev = gcu_tls_get(mark_key);
  (void)gcu_tls_set(mark_key, m);
}

static void mark_leave(const Mark * m) {
  (void)gcu_tls_set(mark_key, m->prev);
}

/* Whether this thread is inside a call into @p dialer's resolver. */
static bool marked(const GNIO_Dialer * dialer) {
  for (const Mark * m = gcu_tls_get(mark_key); m; m = m->prev) {
    if (m->dialer == dialer) {
      return true;
    }
  }
  return false;
}

/* ---- Small things --------------------------------------------------------- */

static void * dalloc(const GNIO_Allocator * a, size_t size) {
  void * p = a->malloc_fn(a->ctx, size);
  if (p) {
    memset(p, 0, size);
  }
  return p;
}

static void dfree(const GNIO_Allocator * a, void * p) {
  if (p) {
    a->free_fn(a->ctx, p);
  }
}

static void lock(GNIO_Dialer * d) {
  GCU_MUTEX_LOCK(d->lock);
}

static void unlock(GNIO_Dialer * d) {
  GCU_MUTEX_UNLOCK(d->lock);
}

static uint64_t now_ms(const GNIO_Dialer * d) {
  return gnio_clock_monotonic_ms(d->clock);
}

static uint64_t after(uint64_t now, uint64_t ms) {
  return ms > GNIO_NEVER - 1 - now ? GNIO_NEVER - 1 : now + ms;
}

static void shared_release(void * owner) {
  Shared * s = owner;
  if (gcu_atomic_fetch_sub_u32(&s->refs, 1) == 1) {
    s->alloc->free_fn(s->alloc->ctx, s);
  }
}

const char * gnio_dial_failure_string(GNIO_DialFailure failure) {
  switch (failure) {
  case GNIO_DIAL_NONE:
    return "none";
  case GNIO_DIAL_NOT_FOUND:
    return "not found";
  case GNIO_DIAL_TRY_AGAIN:
    return "try again";
  case GNIO_DIAL_REFUSED:
    return "refused";
  case GNIO_DIAL_UNREACHABLE:
    return "unreachable";
  case GNIO_DIAL_DEADLINE:
    return "deadline";
  case GNIO_DIAL_RESOLVER:
    return "resolver";
  case GNIO_DIAL_LOCAL:
    return "local";
  case GNIO_DIAL_NOT_ALLOWED:
    return "not allowed";
  case GNIO_DIAL_HOP_REFUSED:
    return "proxy refused";
  case GNIO_DIAL_HOP_AUTH:
    return "proxy authentication";
  case GNIO_DIAL_HOP_FAILED:
    return "proxy failed";
  case GNIO_DIAL_HOP_TLS:
    return "proxy TLS";
  case GNIO_DIAL_HOP_DEADLINE:
    return "proxy deadline";
  case GNIO_DIAL_FAILURE_COUNT:
    break;
  }
  return "unknown";
}

static GNIO_DialFailure connect_failure(int os_error) {
  return gcu_socket_error_kind(os_error) == GCU_SOCKET_ERROR_REFUSED
      ? GNIO_DIAL_REFUSED
      : GNIO_DIAL_UNREACHABLE;
}

/* ---- Names ---------------------------------------------------------------- */

/* A name as dialed: its length without one trailing dot, and, for a literal,
 * the address. */
typedef struct Name {
  size_t len;
  bool literal;
  GCU_Socket_Address address;
  const char * host; // without brackets
  size_t host_len;
} Name;

/* Whether no label of a name, its one trailing dot already dropped, is
 * empty. */
static bool labels_ok(const char * name, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (name[i] == '.' && (i == 0 || i == len - 1 || name[i - 1] == '.')) {
      return false;
    }
  }
  return true;
}

static GNIO_Result parse_name(const char * name, size_t len, uint16_t port,
    Name * out) {
  memset(out, 0, sizeof *out);
  if (!name) {
    return GNIO_ERR_INVALID;
  }
  if (len && name[len - 1] == '.') {
    len--;
  }
  if (len < 1 || len > MAX_NAME) {
    return GNIO_ERR_INVALID;
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c <= 0x20 || c >= 0x7f) {
      return GNIO_ERR_INVALID;
    }
  }
  out->len = len;
  out->host = name;
  out->host_len = len;
  bool bracketed = name[0] == '[';
  if (bracketed) {
    if (len < 3 || name[len - 1] != ']') {
      return GNIO_ERR_INVALID;
    }
    out->host = name + 1;
    out->host_len = len - 2;
  }
  char text[MAX_NAME + 1];
  memcpy(text, out->host, out->host_len);
  text[out->host_len] = 0;
  if (memchr(text, '[', out->host_len) || memchr(text, ']', out->host_len)) {
    return GNIO_ERR_INVALID;
  }
  bool parsed = gcu_socket_address_parse(&out->address, text, port)
      == GCU_SOCKET_OK;
  if (bracketed) {
    out->literal = true;
    return parsed && out->address.family == GCU_SOCKET_IPV6 ? GNIO_OK
                                                            : GNIO_ERR_INVALID;
  }
  if (parsed && out->address.family == GCU_SOCKET_IPV4) {
    out->literal = true;
    return GNIO_OK;
  }
  // A colon is in no host name, and an IPv6 literal is written in brackets.
  return memchr(text, ':', len) || !labels_ok(name, len) ? GNIO_ERR_INVALID
                                                          : GNIO_OK;
}

GNIO_Result gnio_dial_name_host(
    const char * name, size_t len, uint16_t port, char * host) {
  Name n;
  GNIO_Result r = parse_name(name, len, port, &n);
  if (r == GNIO_OK) {
    memcpy(host, n.host, n.host_len);
    host[n.host_len] = 0;
  }
  return r;
}

/* ---- The dialer ----------------------------------------------------------- */

void gnio_dialer_config_default(GNIO_DialerConfig * config) {
  if (!config) {
    return;
  }
  memset(config, 0, sizeof *config);
  gnio_limits_default(&config->limits);
  gnio_timeouts_default(&config->timeouts);
}

/* A caller's policy table is usable: every row in range, and one that every
 * address lies in. */
static bool policy_ok(const GNIO_AddressPolicy * policy, size_t count) {
  if (!policy) {
    return true;
  }
  bool all = false;
  for (size_t i = 0; i < count; i++) {
    GNIO_PolicyRow row;
    if (!gnio_dial_policy_row(&policy[i], &row)) {
      return false;
    }
    all = all || row.bits == 0;
  }
  return all;
}

static bool settings_ok(const GNIO_Limits * l, const GNIO_Timeouts * t) {
  return l->hold_bytes && l->max_output_bytes && l->max_dial_lookups
      && l->first_address_family_count && t->dial_ms && t->hop_ms
      && t->connection_attempt_delay_ms >= MIN_ATTEMPT_DELAY_MS
      && t->connection_attempt_delay_ms <= MAX_ATTEMPT_DELAY_MS
      && t->resolution_delay_ms <= t->dial_ms;
}

GNIO_Result gnio_dialer_create(const GNIO_DialerConfig * config,
    GNIO_Dialer ** out_dialer) {
  if (!out_dialer) {
    return GNIO_ERR_INVALID;
  }
  *out_dialer = NULL;
  if (!config || !settings_ok(&config->limits, &config->timeouts)
      || !policy_ok(config->policy, config->policy_count)) {
    return GNIO_ERR_INVALID;
  }
  if (!GCU_LOOP_SUPPORTED && (!config->resolver || !config->connector)) {
    return GNIO_ERR_UNSUPPORTED;
  }
  if (gcu_once(&mark_once, mark_make) != 0 || !mark_key_made) {
    return GNIO_ERR_OOM;
  }
  const GNIO_Allocator * alloc = config->budget
      ? gnio_budget_allocator(config->budget)
      : config->allocator ? config->allocator
                          : gnio_allocator_default();
  GNIO_Dialer * d = dalloc(alloc, sizeof *d);
  Shared * shared = dalloc(alloc, sizeof *shared);
  if (!d || !shared || GCU_MUTEX_CREATE(d->lock) != 0) {
    dfree(alloc, shared);
    dfree(alloc, d);
    return GNIO_ERR_OOM;
  }
  shared->refs = 1;
  shared->alloc = alloc;
  d->shared = shared;
  d->alloc = alloc;
  d->budget = config->budget;
  d->limits = config->limits;
  d->timeouts = config->timeouts;
  d->end_hook = config->end_hook;
  d->clock = config->clock ? config->clock : gnio_clock_system();
  GNIO_Result made = GNIO_OK;
  if (config->policy) {
    d->policy = config->policy_count <= SIZE_MAX / sizeof *d->policy
        ? dalloc(alloc, config->policy_count * sizeof *d->policy)
        : NULL;
    if (d->policy) {
      for (size_t i = 0; i < config->policy_count; i++) {
        // policy_ok() has seen that each row converts.
        (void)gnio_dial_policy_row(&config->policy[i], &d->policy[i]);
      }
      d->policy_count = config->policy_count;
    } else {
      made = GNIO_ERR_OOM;
    }
  }
  if (made != GNIO_OK) {
    // Nothing more is made.
  } else if (config->resolver) {
    d->resolver = *config->resolver;
    d->own_resolver = config->own_resolver;
  } else {
    GCU_Resolver_Config resolving;
    if (config->resolver_config) {
      resolving = *config->resolver_config;
    } else {
      gcu_resolver_config_default(&resolving);
    }
    // Every lookup the limit allows is two of cutil's, and each must be able
    // to wait: a canceled one still running holds a running place.
    size_t need = d->limits.max_dial_lookups > SIZE_MAX / 4
        ? SIZE_MAX / 2
        : (size_t)d->limits.max_dial_lookups * 2;
    if (resolving.max_queued < need) {
      resolving.max_queued = need;
    }
    // The default allocator: a lookup canceled may outlive the dialer.
    made = gnio_resolver_system(NULL, &resolving, &d->resolver);
    d->own_resolver = made == GNIO_OK;
  }
  if (made == GNIO_OK) {
    if (config->connector) {
      d->connector = *config->connector;
    } else if (gnio_connector_system_create(alloc, &d->connector)) {
      d->system_connector = true;
    } else {
      made = GNIO_ERR_OOM;
      if (!config->resolver) {
        d->resolver.destroy(d->resolver.ctx);
      }
    }
  }
  if (made != GNIO_OK) {
    dfree(alloc, d->policy);
    GCU_MUTEX_DESTROY(d->lock);
    dfree(alloc, shared);
    dfree(alloc, d);
    return made;
  }
  *out_dialer = d;
  return GNIO_OK;
}

GNIO_Result gnio_dialer_destroy(GNIO_Dialer * d, size_t * out_outstanding) {
  if (!d) {
    return GNIO_OK;
  }
  lock(d);
  // A dial is counted until it is released, the one whose outcome is being
  // told included.
  size_t outstanding = d->dial_count;
  unlock(d);
  if (outstanding) {
    if (out_outstanding) {
      *out_outstanding = outstanding;
    }
    return GNIO_ERR_REFUSED;
  }
  if (d->own_resolver && d->resolver.destroy) {
    Mark m;
    mark_enter(&m, d);
    d->resolver.destroy(d->resolver.ctx);
    mark_leave(&m);
  }
  if (d->system_connector) {
    gnio_connector_system_destroy(&d->connector);
  }
  dfree(d->alloc, d->policy);
  GCU_MUTEX_DESTROY(d->lock);
  const GNIO_Allocator * alloc = d->alloc;
  shared_release(d->shared);
  dfree(alloc, d);
  return GNIO_OK;
}

GNIO_SystemConnector * gnio_dialer_system_connector(GNIO_Dialer * d) {
  return d && d->system_connector ? d->connector.ctx : NULL;
}

size_t gnio_dialer_outstanding(GNIO_Dialer * d) {
  if (!d) {
    return 0;
  }
  lock(d);
  size_t n = d->dial_count;
  unlock(d);
  return n;
}

GNIO_Result gnio_dialer_stats(GNIO_Dialer * d, GNIO_DialerStats * out) {
  if (!d || !out) {
    return GNIO_ERR_INVALID;
  }
  lock(d);
#define DIALER_COUNT_COPY(name) out->name = gnio_counter_read(&d->counts.name);
  DIALER_COUNTS(DIALER_COUNT_COPY)
#undef DIALER_COUNT_COPY
  for (size_t i = 0; i < GNIO_DIAL_FAILURE_COUNT; i++) {
    out->failures[i] = gnio_counter_read(&d->counts.failures[i]);
  }
  const GNIO_ConnCounters * c = &d->shared->conns;
  out->handshakes_started = gnio_counter_read(&c->handshakes_started);
  out->handshakes_completed = gnio_counter_read(&c->handshakes_completed);
  out->handshakes_failed = gnio_counter_read(&c->handshakes_failed);
  out->handshakes_timed_out = gnio_counter_read(&c->handshakes_timed_out);
  for (size_t i = 0; i < GNIO_END_COUNT; i++) {
    out->ends[i] = gnio_counter_read(&c->ends[i]);
  }
  out->bytes_in = gnio_counter_read(&c->bytes_in);
  out->bytes_out = gnio_counter_read(&c->bytes_out);
  unlock(d);
  return GNIO_OK;
}

/* ---- A dial's addresses --------------------------------------------------- */

static int family_of(const GCU_Socket_Address * a) {
  return a->family == GCU_SOCKET_IPV6 ? V6 : V4;
}

static bool grow(GNIO_Dial * d, size_t need) {
  if (need <= d->capacity) {
    return true;
  }
  size_t cap = d->capacity ? d->capacity : 8;
  while (cap < need) {
    cap *= 2;
  }
  const GNIO_Allocator * a = d->dialer->alloc;
  GNIO_SortEntry * entries = dalloc(a, cap * sizeof *entries);
  uint16_t * untried = dalloc(a, cap * sizeof *untried);
  bool * tried = dalloc(a, cap * sizeof *tried);
  if (!entries || !untried || !tried) {
    dfree(a, entries);
    dfree(a, untried);
    dfree(a, tried);
    return false;
  }
  if (d->count) {
    memcpy(entries, d->entries, d->count * sizeof *entries);
    memcpy(untried, d->untried, d->count * sizeof *untried);
    memcpy(tried, d->tried, d->count * sizeof *tried);
  }
  dfree(a, d->entries);
  dfree(a, d->untried);
  dfree(a, d->tried);
  d->entries = entries;
  d->untried = untried;
  d->tried = tried;
  d->capacity = cap;
  return true;
}

static void add_addresses(GNIO_Dial * d, const GCU_Socket_Address * list,
    size_t count) {
  for (size_t i = 0; i < count; i++) {
    int f = family_of(&list[i]);
    if (d->count_of[f] >= MAX_ADDRESSES) {
      continue;
    }
    if (!grow(d, d->count + 1)) {
      d->lost = true;
      return;
    }
    GNIO_SortEntry * e = &d->entries[d->count];
    memset(e, 0, sizeof *e);
    e->destination = list[i];
    // The order given, IPv6 ahead of IPv4: Rule 10's tie.
    e->order = (uint32_t)((f == V6 ? 0 : MAX_ENTRIES) + d->count);
    d->count_of[f]++;
    d->count++;
    d->pending++;
    d->resorted = true;
  }
}

/* The source each new address would be reached from. */
static void ask_sources(GNIO_Dial * d) {
  GNIO_Dialer * dialer = d->dialer;
  size_t n = d->count - d->asked;
  if (!n) {
    return;
  }
  size_t first = d->asked;
  d->asked = d->count;
  if (!dialer->connector.sources) {
    return;
  }
  const GNIO_Allocator * a = dialer->alloc;
  GCU_Socket_Address * to = dalloc(a, n * sizeof *to);
  GCU_Socket_Source * from = dalloc(a, n * sizeof *from);
  if (to && from) {
    for (size_t i = 0; i < n; i++) {
      to[i] = d->entries[first + i].destination;
      from[i].size = sizeof from[i];
    }
    if (dialer->connector.sources(dialer->connector.ctx, to, n, from)) {
      for (size_t i = 0; i < n; i++) {
        GNIO_SortSource * s = &d->entries[first + i].source;
        s->known = true;
        s->available = from[i].available;
        s->address = from[i].address;
        s->deprecated = (from[i].flags & GCU_SOCKET_SOURCE_DEPRECATED) != 0;
        s->home = (from[i].flags & GCU_SOCKET_SOURCE_HOME) != 0;
        s->encapsulated =
            (from[i].flags & GCU_SOCKET_SOURCE_ENCAPSULATED) != 0;
        s->prefix_length = from[i].prefix_length;
      }
    }
  }
  // Without the memory to ask, the sources stay unknown: the order is worse,
  // and every address is still tried.
  dfree(a, to);
  dfree(a, from);
}

/*
 * Order the addresses not yet tried: a dial by address keeps the caller's
 * order; one by name sorts every address by RFC 6724 section 6, then
 * interleaves the families (RFC 8305, section 4), counting what has been
 * tried already.
 */
static void order_untried(GNIO_Dial * d) {
  if (!d->resorted) {
    return;
  }
  d->resorted = false;
  uint16_t all[MAX_ENTRIES];
  for (size_t i = 0; i < d->count; i++) {
    all[i] = (uint16_t)i;
  }
  size_t n = 0;
  if (d->by_address) {
    for (size_t i = 0; i < d->count; i++) {
      if (!d->tried[i]) {
        d->untried[n++] = all[i];
      }
    }
    return;
  }
  ask_sources(d);
  gnio_dial_sort(d->dialer->policy, d->dialer->policy_count, d->entries, all,
      d->count);
  // The two families' untried addresses, each in the sorted order.
  uint16_t queue[2][MAX_ADDRESSES];
  size_t len[2] = {0, 0};
  size_t at[2] = {0, 0};
  for (size_t i = 0; i < d->count; i++) {
    if (!d->tried[all[i]]) {
      int f = family_of(&d->entries[all[i]].destination);
      queue[f][len[f]++] = all[i];
    }
  }
  int first = family_of(&d->entries[all[0]].destination);
  size_t taken_first = d->tried_of[first];
  int last = d->last_family;
  uint64_t lead = d->dialer->limits.first_address_family_count;
  while (n < d->pending) {
    int f = taken_first < lead ? first : !last;
    if (at[f] == len[f]) {
      f = !f;
    }
    d->untried[n++] = queue[f][at[f]++];
    taken_first += f == first;
    last = f;
  }
}

/* ---- The attempts ---------------------------------------------------------- */

static void advance(GNIO_Dial * d);

static void cancel_lookup(GNIO_Dial * d) {
  if (!d->lookup.live) {
    return;
  }
  d->lookup.live = false;
  GNIO_Dialer * dialer = d->dialer;
  lock(dialer);
  gnio_counter_sub(&dialer->counts.lookups_in_flight, 1);
  unlock(dialer);
  Mark m;
  mark_enter(&m, dialer);
  d->resolver.cancel(d->resolver.ctx, &d->lookup);
  mark_leave(&m);
}

static void cancel_attempts(GNIO_Dial * d) {
  for (GNIO_Attempt * a = d->attempts; a; a = a->next) {
    if (!a->completed && !a->canceled) {
      a->canceled = true;
      d->dialer->connector.cancel(d->dialer->connector.ctx, a);
    }
  }
}

/* A connection nobody will use: nothing was cut short, so it is closed in
 * order. */
static void close_unused(GNIO_Attempt * a) {
  if (a->result == GNIO_OK && a->transport.close) {
    a->transport.close(a->transport.ctx, false);
  }
  a->transport.close = NULL;
}

static void start_attempt(GNIO_Dial * d, uint64_t now) {
  GNIO_Dialer * dialer = d->dialer;
  GNIO_Attempt * a = dalloc(dialer->alloc, sizeof *a);
  if (!a) {
    d->stalled = true;
    return;
  }
  size_t entry = d->untried[0];
  memmove(d->untried, d->untried + 1, (d->pending - 1) * sizeof *d->untried);
  d->pending--;
  d->tried[entry] = true;
  a->dial = d;
  a->number = ++d->attempt_number;
  a->address = d->entries[entry].destination;
  a->next = d->attempts;
  d->attempts = a;
  d->in_progress++;
  d->last_family = family_of(&a->address);
  d->tried_of[d->last_family]++;
  d->last_start = now;
  d->next_at = after(now, dialer->timeouts.connection_attempt_delay_ms);
  COUNT(dialer, attempts);
  dialer->connector.start(dialer->connector.ctx, a, d->loop, &a->address);
}

/* When the next attempt may start. */
static uint64_t attempt_due(const GNIO_Dial * d) {
  if (!d->attempt_number) {
    return 0;
  }
  uint64_t floor = after(d->last_start, MIN_ATTEMPT_GAP_MS);
  return d->next_at > floor ? d->next_at : floor;
}

/* ---- The outcome ----------------------------------------------------------- */

static void drop_hop(GNIO_Dial * d) {
  GNIO_HopLink * hop = d->hop;
  d->hop = NULL;
  gnio_hop_drop(hop);
}

/* Whether some of what there was to try never was, for want of memory: what
 * the rest failed with then says nothing of it. */
static bool starved(const GNIO_Dial * d) {
  return d->walking ? false : d->stalled || d->lost || d->status[V6] == GNIO_RESOLVE_OOM
      || d->status[V4] == GNIO_RESOLVE_OOM;
}

static void finish(GNIO_Dial * d, GNIO_Result result,
    GNIO_DialFailure failure, GNIO_Conn * conn) {
  GNIO_Dialer * dialer = d->dialer;
  d->done = true;
  cancel_lookup(d);
  cancel_attempts(d);
  if (result == GNIO_ERR_IO && starved(d)) {
    result = GNIO_ERR_OOM;
    failure = GNIO_DIAL_NONE;
  }
  GNIO_DialReport report;
  memset(&report, 0, sizeof report);
  report.failure = failure;
  report.os_error = result == GNIO_OK ? 0 : d->last_error;
  report.attempts = d->attempt_number;
  report.duration_ms = now_ms(dialer) - d->started_ms;
  report.peer = d->peer;
  if (d->options.route && result != GNIO_OK) {
    report.hop = d->hop_at + 1;
  }
  if (d->hop) {
    GNIO_HopReport hop;
    gnio_hop_report(d->hop, &hop);
    report.hop_reply = hop.reply;
    report.hop_state = hop.state;
    report.hop_tls_failure = hop.tls_failure;
    report.hop_tls_alert = hop.tls_alert;
    report.hop_tls_peer_alert = hop.tls_peer_alert;
  }
  if (result == GNIO_OK) {
    COUNT(dialer, connected);
  } else if (result == GNIO_ERR_IO) {
    COUNT(dialer, failures[failure]);
  }
  d->options.on_dialed(d->options.user, d, result, conn, &report);
  drop_hop(d);
}

/* The connection over @p transport, which is taken, started and handed over. */
static void hand_over(GNIO_Dial * d, const GNIO_Transport * transport) {
  GNIO_Dialer * dialer = d->dialer;
  GNIO_Conn * conn = NULL;
  GNIO_Result r = gnio_conn_create(dialer->alloc, &dialer->limits,
      transport, dialer->clock, &d->options.handler, d->options.ctx,
      &conn);
  if (r != GNIO_OK) {
    // Nothing was cut short, so it is closed in order.
    transport->close(transport->ctx, false);
    finish(d, r, GNIO_DIAL_NONE, NULL);
    return;
  }
  GNIO_ConnObserver o;
  memset(&o, 0, sizeof o);
  o.counters = &dialer->shared->conns;
  o.hook = dialer->end_hook;
  o.dialed = true;
  if (!d->options.route) {
    // Where a proxy connected to is not known.
    o.info.peer = d->peer;
    o.info.local = d->local;
  }
  o.info.socket_peer = d->peer;
  o.info.socket_local = d->local;
  o.release = shared_release;
  o.owner = dialer->shared;
  (void)gcu_atomic_fetch_add_u32(&dialer->shared->refs, 1);
  gnio_conn_set_observer(conn, &o);
  r = gnio_link_attach(transport, conn, &dialer->limits,
      dialer->timeouts.handshake_ms, dialer->clock, dialer->budget);
  if (r != GNIO_OK) {
    gnio_conn_destroy(conn);
    finish(d, r, GNIO_DIAL_NONE, NULL);
    return;
  }
  gnio_hop_attach(transport, conn, dialer->timeouts.handshake_ms);
  // Held until on_dialed returns: on_open may destroy it.
  gnio_conn_hold(conn);
  if (d->options.tls) {
    // The handshake follows, and its failure is the connection's end, as
    // is one that cannot begin for want of memory.
    GNIO_TlsStart start;
    memset(&start, 0, sizeof start);
    start.host = d->tls_host;
    start.host_len = d->tls_host_len;
    start.session = d->options.session;
    start.offer_early_data = d->options.offer_early_data;
    start.handshake_ms = dialer->timeouts.handshake_ms;
    (void)gnio_conn_start_tls(conn, d->options.tls, &start);
  } else {
    (void)gnio_conn_start(conn);
  }
  if (d->canceled) {
    // From one of the connection's own callbacks. A cancel is final:
    // on_dialed is never called, and the connection goes with the dial.
    gnio_conn_destroy(conn);
    gnio_conn_unhold(conn);
    return;
  }
  finish(d, GNIO_OK, GNIO_DIAL_NONE, conn);
  gnio_conn_unhold(conn);
}

/* ---- The route ------------------------------------------------------------- */

static void hop_changed(void * ctx) {
  advance(ctx);
}

/* Ask the proxy at `hop_at` for what comes after it, over @p transport, which is
 * taken. */
static void begin_hop(GNIO_Dial * d, const GNIO_Transport * transport) {
  GNIO_Dialer * dialer = d->dialer;
  const GNIO_Route * route = d->options.route;
  const bool last = d->hop_at + 1 == route->count;
  GNIO_HopConfig config;
  memset(&config, 0, sizeof config);
  config.alloc = dialer->alloc;
  config.limits = &dialer->limits;
  config.clock = dialer->clock;
  config.budget = dialer->budget;
  config.loop = d->loop;
  config.hop_ms = dialer->timeouts.hop_ms;
  config.route = route;
  config.hop = &route->hops[d->hop_at];
  config.host =
      last ? d->dest : route->hops[d->hop_at + 1].host;
  config.port = last ? d->dest_port : route->hops[d->hop_at + 1].port;
  config.changed = hop_changed;
  config.ctx = d;
  const GNIO_Result r = gnio_hop_begin(&config, transport, &d->hop);
  if (r != GNIO_OK) {
    finish(d, r, GNIO_DIAL_NONE, NULL);
  } else if (d->canceled) {
    drop_hop(d); // from inside the exchange, which gnio_dial_cancel() did not see
  }
}

/* Go on where a proxy has answered. */
static void walk(GNIO_Dial * d) {
  while (!d->done && !d->canceled) {
    if (!d->loop) {
      gnio_hop_tick(d->hop);
      if (d->canceled) {
        return;
      }
    }
    GNIO_HopReport report;
    gnio_hop_report(d->hop, &report);
    if (report.step == GNIO_HOP_MORE) {
      return;
    }
    if (report.step != GNIO_HOP_OPEN) {
      finish(d, report.step == GNIO_HOP_OOM ? GNIO_ERR_OOM : GNIO_ERR_IO,
          report.failure, NULL);
      return;
    }
    GNIO_Transport transport;
    gnio_hop_take(d->hop, &transport);
    d->hop = NULL;
    if (d->hop_at + 1 == d->options.route->count) {
      hand_over(d, &transport);
      return;
    }
    d->hop_at++;
    begin_hop(d, &transport);
  }
}

/* The winning attempt: what was dialed, or the first proxy. */
static void succeed(GNIO_Dial * d, GNIO_Attempt * a) {
  const GNIO_Transport transport = a->transport;
  a->transport.close = NULL; // the connection's now
  d->peer = a->address;
  d->local = a->local;
  if (!d->options.route) {
    hand_over(d, &transport);
    return;
  }
  d->walking = true;
  cancel_lookup(d);
  cancel_attempts(d);
  begin_hop(d, &transport);
}

/* Nothing is left to try. */
static void fail_exhausted(GNIO_Dial * d) {
  GNIO_DialFailure f = d->last_failure;
  if (!d->attempt_number) {
    // No address at all: what the two answers said.
    GNIO_ResolveStatus a = d->status[V6];
    GNIO_ResolveStatus b = d->status[V4];
    d->last_error = d->resolve_error;
    f = a == GNIO_RESOLVE_NOT_ALLOWED || b == GNIO_RESOLVE_NOT_ALLOWED
        ? GNIO_DIAL_NOT_ALLOWED
        : a == GNIO_RESOLVE_TRY_AGAIN || b == GNIO_RESOLVE_TRY_AGAIN
        ? GNIO_DIAL_TRY_AGAIN
        : a == GNIO_RESOLVE_FAILED || b == GNIO_RESOLVE_FAILED
            ? GNIO_DIAL_RESOLVER
            : GNIO_DIAL_NOT_FOUND;
  }
  finish(d, GNIO_ERR_IO, f, NULL);
}

/* ---- Advancing ------------------------------------------------------------- */

/* Take up what the connector has reported. */
static void take_completions(GNIO_Dial * d, uint64_t now) {
  for (GNIO_Attempt * a = d->attempts; a; a = a->next) {
    if (!a->completed || a->handled) {
      continue;
    }
    a->handled = true;
    if (d->done || d->canceled || d->walking) {
      close_unused(a);
    } else if (a->result == GNIO_OK) {
      succeed(d, a);
    } else {
      d->last_error = a->os_error;
      // GNIO_ERR_LIMIT: this host could not start it.
      d->last_failure = a->result == GNIO_ERR_LIMIT
          ? GNIO_DIAL_LOCAL
          : connect_failure(a->os_error);
      if (a->result == GNIO_ERR_OOM) {
        d->lost = true;
      }
      // RFC 8305, section 5: the next attempt starts sooner when this one,
      // the latest, fails.
      if (a->number == d->attempt_number) {
        d->next_at = now;
      }
    }
  }
}

/* Whether attempts may begin: RFC 8305, section 3. */
static bool may_attempt(GNIO_Dial * d, uint64_t now) {
  if (d->attempting) {
    return true;
  }
  bool has[2] = {false, false};
  for (size_t i = 0; i < d->count; i++) {
    has[family_of(&d->entries[i].destination)] = true;
  }
  if (d->by_address || has[V6]) {
    return true;
  }
  if (!has[V4]) {
    return false;
  }
  if (d->answered[V6] || !d->lookup.live) {
    return true;
  }
  if (d->resolution_at == GNIO_NEVER) {
    d->resolution_at = after(now, d->dialer->timeouts.resolution_delay_ms);
  }
  return now >= d->resolution_at;
}

/* One pass over everything due. */
static void run(GNIO_Dial * d) {
  while (!d->done && !d->canceled) {
    if (d->not_allowed) {
      finish(d, GNIO_ERR_IO, GNIO_DIAL_NOT_ALLOWED, NULL);
      break;
    }
    uint64_t now = now_ms(d->dialer);
    take_completions(d, now);
    if (d->done || d->canceled) {
      break;
    }
    if (now >= d->deadline) {
      finish(d, GNIO_ERR_IO, GNIO_DIAL_DEADLINE, NULL);
      break;
    }
    if (d->walking) {
      walk(d);
      break;
    }
    if (d->pending && !d->stalled && may_attempt(d, now)) {
      d->attempting = true;
      order_untried(d);
      if (now >= attempt_due(d)) {
        start_attempt(d, now);
        continue;
      }
    }
    if (!d->lookup.live && !d->in_progress
        && (!d->pending || d->stalled)) {
      fail_exhausted(d);
    }
    break;
  }
  // Losers that completed while the outcome was told.
  take_completions(d, now_ms(d->dialer));
}

/* The next time there is something to do; GNIO_NEVER for none. */
static uint64_t wake_of(const GNIO_Dial * d) {
  if (d->done || d->canceled) {
    return GNIO_NEVER;
  }
  if (d->input) {
    return 0;
  }
  uint64_t at = d->deadline;
  uint64_t next = GNIO_NEVER;
  if (d->walking) {
    next = d->hop && !d->loop ? gnio_hop_next_wakeup(d->hop) : GNIO_NEVER;
  } else if (d->pending && !d->stalled) {
    next = d->attempting ? attempt_due(d) : d->resolution_at;
  }
  return next < at ? next : at;
}

/* ---- The loop's timer, and the release ------------------------------------- */

static void timer_done(GCU_Loop_Op * op, void * ud);

/* Set the loop's timer at the dial's next wakeup. */
static GCU_Loop_Result arm(GNIO_Dial * d) {
  if (!d->loop) {
    return GCU_LOOP_OK;
  }
  uint64_t at = wake_of(d);
  if (gcu_loop_op_is_pending(&d->timer)) {
    // Its completion schedules anew.
    if (at != d->timer_at) {
      (void)gcu_loop_timer_cancel(d->loop, &d->timer);
    }
    return GCU_LOOP_OK;
  }
  if (at == GNIO_NEVER) {
    return GCU_LOOP_OK;
  }
  uint64_t now = now_ms(d->dialer);
  d->timer_at = at;
  GCU_Loop_Result r =
      gcu_loop_timer_start(d->loop, &d->timer, at > now ? at - now : 0);
  if (r != GCU_LOOP_OK) {
    d->timer_at = GNIO_NEVER;
  }
  return r;
}

/* The same for a dial already started, which has its outcome to be told: a
 * dial that cannot be timed cannot be held to its deadline, and fails. */
static void schedule(GNIO_Dial * d) {
  if (arm(d) != GCU_LOOP_OK) {
    d->busy++;
    finish(d, GNIO_ERR_OOM, GNIO_DIAL_NONE, NULL);
    d->busy--;
  }
}

/* Give back what set_tls() took: the dial's endpoint, and its route. */
static void release_endpoint(GNIO_Dial * d) {
  gnio_route_release(d->options.route);
  if (d->options.tls) {
    gnio_tls_endpoint_unhold(d->options.tls);
    gnio_tls_session_release(d->options.session);
  }
}

/* Free a finished or canceled dial that nothing will reach again. */
static void release(GNIO_Dial * d) {
  if (d->busy || !(d->done || d->canceled) || d->in_progress
      || d->lookup.live || gcu_loop_op_is_pending(&d->timer)) {
    return;
  }
  GNIO_Dialer * dialer = d->dialer;
  const GNIO_Allocator * a = dialer->alloc;
  while (d->attempts) {
    GNIO_Attempt * next = d->attempts->next;
    close_unused(d->attempts);
    dfree(a, d->attempts);
    d->attempts = next;
  }
  dfree(a, d->entries);
  dfree(a, d->untried);
  dfree(a, d->tried);
  release_endpoint(d);
  lock(dialer);
  *(d->prev ? &d->prev->next : &dialer->dials) = d->next;
  if (d->next) {
    d->next->prev = d->prev;
  }
  dialer->dial_count--;
  unlock(dialer);
  dfree(a, d);
}

/* Run what is due, unless a pass is already running, then set the timer and
 * release the dial if it is over. */
static void advance(GNIO_Dial * d) {
  if (d->busy) {
    d->input = true;
    return;
  }
  d->busy++;
  do {
    d->input = false;
    run(d);
    take_completions(d, now_ms(d->dialer));
  } while (d->input && !d->done && !d->canceled);
  d->busy--;
  schedule(d);
  release(d);
}

static void timer_done(GCU_Loop_Op * op, void * ud) {
  GNIO_Dial * d = ud;
  d->timer_at = GNIO_NEVER;
  if (op->result.status == GCU_LOOP_OK) {
    advance(d);
  } else {
    schedule(d);
    release(d);
  }
}

/* ---- The seams' deliveries -------------------------------------------------- */

void gnio_lookup_set_data(GNIO_Lookup * lookup, void * data) {
  if (lookup) {
    lookup->data = data;
  }
}

void * gnio_lookup_data(const GNIO_Lookup * lookup) {
  return lookup ? lookup->data : NULL;
}

void gnio_lookup_deliver(GNIO_Lookup * lookup,
    const GNIO_ResolveAnswer * answer) {
  if (!lookup || !answer || !lookup->live
      || (answer->family != GCU_SOCKET_IPV6
          && answer->family != GCU_SOCKET_IPV4)) {
    return;
  }
  if (lookup->relay) {
    lookup->live = !answer->final;
    lookup->relay(lookup->relay_ctx, answer);
    return;
  }
  GNIO_Dial * d = lookup->dial;
  int f = answer->family == GCU_SOCKET_IPV6 ? V6 : V4;
  d->answered[f] = true;
  d->status[f] = answer->status;
  if (answer->status != GNIO_RESOLVE_OK && answer->os_error) {
    d->resolve_error = answer->os_error;
  }
  if (answer->status == GNIO_RESOLVE_OK) {
    for (size_t i = 0; i < answer->count && answer->addresses; i++) {
      // Only what the answer says it is of.
      if (answer->addresses[i].family == answer->family) {
        add_addresses(d, &answer->addresses[i], 1);
      }
    }
  }
  if (answer->final) {
    lookup->live = false;
    lock(d->dialer);
    gnio_counter_sub(&d->dialer->counts.lookups_in_flight, 1);
    unlock(d->dialer);
    for (int i = 0; i < 2; i++) {
      if (!d->answered[i]) {
        d->answered[i] = true;
        d->status[i] = GNIO_RESOLVE_NOT_FOUND;
      }
    }
  }
  advance(d);
}

void gnio_attempt_set_data(GNIO_Attempt * attempt, void * data) {
  if (attempt) {
    attempt->data = data;
  }
}

void * gnio_attempt_data(const GNIO_Attempt * attempt) {
  return attempt ? attempt->data : NULL;
}

void gnio_attempt_set_local(GNIO_Attempt * attempt,
    const GCU_Socket_Address * local) {
  if (attempt && local) {
    attempt->local = *local;
  }
}

void gnio_attempt_complete(GNIO_Attempt * a, GNIO_Result result, int os_error,
    GNIO_Transport transport) {
  if (!a || a->completed) {
    return;
  }
  a->completed = true;
  a->result = result;
  a->os_error = os_error;
  if (result == GNIO_OK) {
    a->transport = transport;
  }
  a->dial->in_progress--;
  advance(a->dial);
}

/* ---- Dialing ---------------------------------------------------------------- */

static GNIO_Result check_options(const GNIO_DialOptions * options) {
  if (!options || !options->on_dialed || !options->handler.on_data
      || ((options->session || options->offer_early_data) && !options->tls)) {
    return GNIO_ERR_INVALID;
  }
  return GNIO_OK;
}

static GNIO_Result check_pressure(GNIO_Dialer * dialer) {
  if (dialer->budget && gnio_budget_pressed(dialer->budget)) {
    COUNT(dialer, refused_pressure);
    return GNIO_ERR_REFUSED;
  }
  return GNIO_OK;
}

static GNIO_Dial * new_dial(GNIO_Dialer * dialer, GCU_Loop * loop,
    const GNIO_DialOptions * options) {
  GNIO_Dial * d = dalloc(dialer->alloc, sizeof *d);
  if (!d) {
    return NULL;
  }
  d->dialer = dialer;
  d->loop = loop;
  d->options = *options;
  d->options.tls_host = NULL; // copied by set_tls()
  d->options.tls_host_len = 0;
  d->resolver = dialer->resolver;
  if (options->address_rule) {
    d->options.address_rule = &d->judge.rule;
    d->judge.rule = *options->address_rule;
    d->judge.alloc = dialer->alloc;
    d->judge.inner = dialer->resolver;
    d->resolver.ctx = &d->judge;
    d->resolver.start = gnio_judge_start;
    d->resolver.cancel = gnio_judge_cancel;
  }
  d->lookup.dial = d;
  d->last_family = V4; // the first is chosen by the order, not by this
  d->started_ms = now_ms(dialer);
  d->deadline = after(d->started_ms,
      options->dial_ms ? options->dial_ms : dialer->timeouts.dial_ms);
  d->resolution_at = GNIO_NEVER;
  d->timer_at = GNIO_NEVER;
  d->input = true;
  gcu_loop_op_init(&d->timer, timer_done, d);
  return d;
}

/* The name TLS verifies: `host` without one trailing dot. */
bool gnio_dial_tls_name(const char * host, size_t len, char * out,
    size_t * out_len) {
  if (len && host[len - 1] == '.') {
    len--;
  }
  if (len < 1 || len > MAX_NAME || !labels_ok(host, len)) {
    return false; // one dot is dropped, and `tls` takes none
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char b = (unsigned char)host[i];
    if (b <= 0x20 || b >= 0x7f) {
      return false;
    }
  }
  memcpy(out, host, len);
  out[len] = 0;
  *out_len = len;
  return true;
}

/* Keep what TLS and the route will need: the endpoint and the route held, the
 * name copied. */
static void set_tls(GNIO_Dial * d, const char * host, size_t host_len) {
  gnio_route_retain(d->options.route);
  if (d->options.tls) {
    memcpy(d->tls_host, host, host_len + 1);
    d->tls_host_len = host_len;
    gnio_tls_endpoint_hold(d->options.tls);
    gnio_tls_session_retain(d->options.session);
  }
}

/* Where a dial with a route goes. */
typedef struct Dest {
  char host[MAX_NAME + 1];
  uint16_t port;
} Dest;

static void set_dest(GNIO_Dial * d, const Dest * dest) {
  if (dest) {
    memcpy(d->dest, dest->host, sizeof d->dest);
    d->dest_port = dest->port;
  }
}

static void link_dial(GNIO_Dialer * dialer, GNIO_Dial * d) {
  lock(dialer);
  if (!d->loop) {
    // One made from inside a tick is the next tick's: a redial that fails at
    // once would otherwise keep this one going.
    d->ticked = dialer->tick;
  }
  d->next = dialer->dials;
  if (d->next) {
    d->next->prev = d;
  }
  dialer->dials = d;
  dialer->dial_count++;
  unlock(dialer);
  COUNT(dialer, dials);
}

static void free_new_dial(GNIO_Dial * d) {
  const GNIO_Allocator * a = d->dialer->alloc;
  dfree(a, d->entries);
  dfree(a, d->untried);
  dfree(a, d->tried);
  dfree(a, d);
}

/* Why a dial that cannot be timed is refused by the call that would have
 * made it: nothing has been told yet, and nothing later will be. */
static GNIO_Result untimed(GCU_Loop_Result r) {
  return r == GCU_LOOP_ERR_OOM ? GNIO_ERR_OOM : GNIO_ERR_INVALID;
}

/* Drop a dial that set_tls() has seen, before it was listed. */
static void discard_dial(GNIO_Dial * d) {
  release_endpoint(d);
  free_new_dial(d);
}

/* A new dial over addresses already known. */
static GNIO_Result dial_known(GNIO_Dialer * dialer, GCU_Loop * loop,
    const GCU_Socket_Address * addresses, size_t count,
    const GNIO_DialOptions * options, const char * host, size_t host_len,
    const Dest * dest, GNIO_Dial ** out_dial) {
  GNIO_Dial * d = new_dial(dialer, loop, options);
  if (!d) {
    return GNIO_ERR_OOM;
  }
  d->by_address = true;
  for (size_t i = 0; d->options.address_rule && i < count; i++) {
    if (!gnio_address_allowed(d->options.address_rule, &addresses[i])) {
      d->not_allowed = true;
    }
  }
  add_addresses(d, addresses, count);
  if (d->lost) {
    free_new_dial(d);
    return GNIO_ERR_OOM;
  }
  set_tls(d, host, host_len);
  set_dest(d, dest);
  GCU_Loop_Result armed = arm(d);
  if (armed != GCU_LOOP_OK) {
    discard_dial(d);
    return untimed(armed);
  }
  link_dial(dialer, d);
  if (out_dial) {
    *out_dial = d;
  }
  return GNIO_OK;
}

GNIO_Result gnio_dial_name(GNIO_Dialer * dialer, GCU_Loop * loop,
    const char * name, size_t name_len, uint16_t port,
    const GNIO_DialOptions * options, GNIO_Dial ** out_dial) {
  if (out_dial) {
    *out_dial = NULL;
  }
  GNIO_Result r = dialer ? check_options(options) : GNIO_ERR_INVALID;
  if (r == GNIO_OK && dialer->system_connector && !loop) {
    r = GNIO_ERR_INVALID; // a socket is connected on a loop
  }
  if (r != GNIO_OK) {
    return r;
  }
  if (marked(dialer)) {
    return GNIO_ERR_INVALID;
  }
  Name n;
  r = parse_name(name, name_len, port, &n);
  if (r != GNIO_OK) {
    return r;
  }
  // TLS verifies the name given, or the dialed one.
  char tls_host[MAX_NAME + 1];
  size_t tls_host_len = 0;
  if (options->tls
      && (gnio_tls_endpoint_role(options->tls) != GTLS_ROLE_CLIENT
          || !gnio_dial_tls_name(
              options->tls_host ? options->tls_host : n.host,
              options->tls_host ? options->tls_host_len : n.host_len,
              tls_host, &tls_host_len))) {
    return GNIO_ERR_INVALID;
  }
  Dest dest;
  if (options->route) {
    // From here on the name is the first proxy's.
    memcpy(dest.host, n.host, n.host_len);
    dest.host[n.host_len] = 0;
    dest.port = port;
    const GNIO_RouteHop * first = &options->route->hops[0];
    port = first->port;
    r = parse_name(first->name, first->name_len, port, &n);
    if (r != GNIO_OK) {
      return r;
    }
  }
  r = check_pressure(dialer);
  if (r != GNIO_OK) {
    return r;
  }
  if (n.literal) {
    return dial_known(dialer, loop, &n.address, 1, options, tls_host, tls_host_len,
        options->route ? &dest : NULL, out_dial);
  }
  lock(dialer);
  if (gnio_counter_read(&dialer->counts.lookups_in_flight)
      >= dialer->limits.max_dial_lookups) {
    unlock(dialer);
    COUNT(dialer, refused_lookups);
    return GNIO_ERR_LIMIT;
  }
  COUNT(dialer, lookups_in_flight);
  unlock(dialer);
  GNIO_Dial * d = new_dial(dialer, loop, options);
  if (!d) {
    lock(dialer);
    gnio_counter_sub(&dialer->counts.lookups_in_flight, 1);
    unlock(dialer);
    return GNIO_ERR_OOM;
  }
  d->lookup.live = true;
  // Busy: what the resolver answers from within start is taken up later.
  d->busy = 1;
  Mark m;
  mark_enter(&m, dialer);
  r = d->resolver.start(d->resolver.ctx, &d->lookup, loop, n.host,
      n.host_len, port);
  mark_leave(&m);
  d->busy = 0;
  if (r != GNIO_OK) {
    if (r == GNIO_ERR_LIMIT) {
      COUNT(dialer, refused_lookups);
    }
    if (d->lookup.live) {
      lock(dialer);
      gnio_counter_sub(&dialer->counts.lookups_in_flight, 1);
      unlock(dialer);
    }
    free_new_dial(d);
    return r;
  }
  COUNT(dialer, lookups);
  set_tls(d, tls_host, tls_host_len);
  set_dest(d, options->route ? &dest : NULL);
  d->input = true;
  GCU_Loop_Result armed = arm(d);
  if (armed != GCU_LOOP_OK) {
    cancel_lookup(d);
    discard_dial(d);
    return untimed(armed);
  }
  link_dial(dialer, d);
  if (out_dial) {
    *out_dial = d;
  }
  return GNIO_OK;
}

GNIO_Result gnio_dial_address(GNIO_Dialer * dialer, GCU_Loop * loop,
    const GCU_Socket_Address * addresses, size_t count,
    const GNIO_DialOptions * options, GNIO_Dial ** out_dial) {
  if (out_dial) {
    *out_dial = NULL;
  }
  GNIO_Result r = dialer ? check_options(options) : GNIO_ERR_INVALID;
  if (r == GNIO_OK && dialer->system_connector && !loop) {
    r = GNIO_ERR_INVALID; // a socket is connected on a loop
  }
  if (r != GNIO_OK) {
    return r;
  }
  if (!addresses || !count || options->route) {
    return GNIO_ERR_INVALID;
  }
  for (size_t i = 0; i < count; i++) {
    if (addresses[i].family != GCU_SOCKET_IPV6
        && addresses[i].family != GCU_SOCKET_IPV4) {
      return GNIO_ERR_INVALID;
    }
  }
  char tls_host[MAX_NAME + 1];
  size_t tls_host_len = 0;
  // A dial by address has no name of its own: TLS needs one given.
  if (options->tls
      && (!options->tls_host
          || gnio_tls_endpoint_role(options->tls) != GTLS_ROLE_CLIENT
          || !gnio_dial_tls_name(options->tls_host, options->tls_host_len, tls_host,
              &tls_host_len))) {
    return GNIO_ERR_INVALID;
  }
  r = check_pressure(dialer);
  if (r != GNIO_OK) {
    return r;
  }
  return dial_known(dialer, loop, addresses, count, options, tls_host, tls_host_len,
        NULL, out_dial);
}

GNIO_Result gnio_dial_cancel(GNIO_Dial * d) {
  if (!d || d->done || d->canceled) {
    return GNIO_ERR_INVALID;
  }
  d->canceled = true;
  COUNT(d->dialer, canceled);
  d->busy++;
  cancel_lookup(d);
  cancel_attempts(d);
  drop_hop(d);
  take_completions(d, now_ms(d->dialer));
  d->busy--;
  schedule(d);
  release(d);
  return GNIO_OK;
}

/* ---- Dials without a loop ---------------------------------------------------- */

uint64_t gnio_dialer_next_wakeup(GNIO_Dialer * dialer) {
  if (!dialer) {
    return GNIO_NEVER;
  }
  uint64_t at = GNIO_NEVER;
  lock(dialer);
  for (const GNIO_Dial * d = dialer->dials; d; d = d->next) {
    if (!d->loop) {
      uint64_t w = wake_of(d);
      at = w < at ? w : at;
    }
  }
  unlock(dialer);
  return at;
}

GNIO_Result gnio_dialer_tick(GNIO_Dialer * dialer) {
  if (!dialer) {
    return GNIO_ERR_INVALID;
  }
  uint64_t gen = ++dialer->tick;
  for (;;) {
    uint64_t now = now_ms(dialer);
    GNIO_Dial * due = NULL;
    lock(dialer);
    // Each dial at most once a call, however much it has to do.
    for (GNIO_Dial * d = dialer->dials; d; d = d->next) {
      if (!d->loop && !d->busy && d->ticked != gen && wake_of(d) <= now) {
        due = d;
        break;
      }
    }
    unlock(dialer);
    if (!due) {
      return GNIO_OK;
    }
    due->ticked = gen;
    advance(due);
  }
}

/* ---- The pool key ------------------------------------------------------------ */

static void lower_copy(char * out, const char * in, size_t len) {
  for (size_t i = 0; i < len; i++) {
    char c = in[i];
    out[i] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
  }
  out[len] = 0;
}

GNIO_Result gnio_dial_pool_key(const char * scheme, const char * name,
    size_t name_len, uint16_t port, const GNIO_DialOptions * options,
    GNIO_PoolKey * out_key) {
  if (!out_key) {
    return GNIO_ERR_INVALID;
  }
  memset(out_key, 0, sizeof *out_key);
  if (!scheme || !options) {
    return GNIO_ERR_INVALID;
  }
  Name n;
  GNIO_Result r = parse_name(name, name_len, port, &n);
  if (r != GNIO_OK) {
    return r;
  }
  // The name TLS would be given, as a dial would give it.
  char tls_host[MAX_NAME + 1];
  size_t tls_len = 0;
  if (options->tls
      && !gnio_dial_tls_name(options->tls_host ? options->tls_host : n.host,
          options->tls_host ? options->tls_host_len : n.host_len, tls_host,
          &tls_len)) {
    return GNIO_ERR_INVALID;
  }
  out_key->scheme = scheme;
  out_key->port = port;
  out_key->tls = options->tls;
  out_key->route = options->route;
  lower_copy(out_key->host, name, n.len);
  if (options->tls) {
    lower_copy(out_key->tls_host, tls_host, tls_len);
  }
  return GNIO_OK;
}

bool gnio_pool_key_equal(const GNIO_PoolKey * a, const GNIO_PoolKey * b) {
  return a && b && a->scheme && b->scheme && !strcmp(a->scheme, b->scheme)
      && a->port == b->port && a->tls == b->tls
      && gnio_route_equal(a->route, b->route) && !strcmp(a->host, b->host)
      && !strcmp(a->tls_host, b->tls_host);
}
