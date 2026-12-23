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
 * TLS settings, the NIST SP 800-52 Rev. 2 preset, borrowed-object refs, and
 * the endpoint: reference-counted contexts, swapped while connections run,
 * with the server-owned stores passed into each and the ticket keyring
 * rotated with overlap (RFC 9325 section 3.4).
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/net/tls.h>
#include <ghoti.io/security/secret.h>

#include "tls_internal.h"

#include <string.h>

/* ---- Refs ----------------------------------------------------------------- */

struct GNIO_TlsRef {
  const GNIO_Allocator * alloc;
  void * object;
  GNIO_TlsReleaseFn release;
  void * user;
  // The caller's reference, while it is held, plus one for each context.
  GCU_Atomic_Size count;
  GCU_Atomic_Size owner_released;
};

GNIO_Result gnio_tls_ref_create(const GNIO_Allocator * allocator,
    void * object, GNIO_TlsReleaseFn release, void * user,
    GNIO_TlsRef ** out_ref) {
  if (!object || !out_ref) {
    return GNIO_ERR_INVALID;
  }
  if (!allocator) {
    allocator = gnio_allocator_default();
  }
  GNIO_TlsRef * r = allocator->malloc_fn(allocator->ctx, sizeof *r);
  if (!r) {
    return GNIO_ERR_OOM;
  }
  memset(r, 0, sizeof *r);
  r->alloc = allocator;
  r->object = object;
  r->release = release;
  r->user = user;
  gcu_atomic_size_store(&r->count, 1);
  gcu_atomic_size_store(&r->owner_released, 0);
  *out_ref = r;
  return GNIO_OK;
}

static void ref_take(GNIO_TlsRef * r) {
  if (r) {
    gcu_atomic_size_fetch_add(&r->count, 1);
  }
}

static void ref_drop(GNIO_TlsRef * r) {
  if (!r) {
    return;
  }
  if (gcu_atomic_size_fetch_sub(&r->count, 1) == 1) {
    if (r->release) {
      r->release(r->user, r->object);
    }
    const GNIO_Allocator * a = r->alloc;
    a->free_fn(a->ctx, r);
  }
}

GNIO_Result gnio_tls_ref_release(GNIO_TlsRef * r) {
  if (!r) {
    return GNIO_ERR_INVALID;
  }
  // The caller's one reference, given back once.
  size_t expected = 0;
  if (!gcu_atomic_size_compare_exchange(&r->owner_released, &expected, 1)) {
    return GNIO_ERR_INVALID;
  }
  ref_drop(r);
  return GNIO_OK;
}

/* ---- Settings ------------------------------------------------------------- */

void gnio_tls_settings_default(GNIO_TlsSettings * s) {
  if (!s) {
    return;
  }
  memset(s, 0, sizeof *s);
  s->strict_server_name = GNIO_SNI_STRICT_AUTO;
  s->serve_absent_name = true;
}

static const GTLS_Suite NIST_SUITES[] = {
    GTLS_SUITE_AES_128_GCM_SHA256,
    GTLS_SUITE_AES_256_GCM_SHA384,
};

static const GTLS_Tls12Suite NIST_TLS12_SUITES[] = {
    GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
};

static const GTLS_Group NIST_GROUPS[] = {
    GTLS_GROUP_SECP256R1,
    GTLS_GROUP_SECP384R1,
};

void gnio_tls_nist_preset(GTLS_ContextConfig * config) {
  if (!config) {
    return;
  }
  config->suites = NIST_SUITES;
  config->suite_count = sizeof NIST_SUITES / sizeof NIST_SUITES[0];
  // tls refuses a TLS 1.2 list on a context without TLS 1.2, rather than
  // ignore it: the list is set where it applies.
  if (config->versions & GTLS_VERSION_TLS12) {
    config->tls12_suites = NIST_TLS12_SUITES;
    config->tls12_suite_count =
        sizeof NIST_TLS12_SUITES / sizeof NIST_TLS12_SUITES[0];
  }
  config->groups = NIST_GROUPS;
  config->group_count = sizeof NIST_GROUPS / sizeof NIST_GROUPS[0];
}

#define NIST_TLS12_COUNT (sizeof NIST_TLS12_SUITES / sizeof NIST_TLS12_SUITES[0])

/* The preset is recognized by its own TLS 1.3 list, so that it holds
 * whichever order it and the versions were set in. */
static bool nist_requested(const GTLS_ContextConfig * c) {
  return c->suites == NIST_SUITES;
}

static bool nist_tls12_suite(GTLS_Tls12Suite suite) {
  for (size_t i = 0; i < NIST_TLS12_COUNT; i++) {
    if (NIST_TLS12_SUITES[i] == suite) {
      return true;
    }
  }
  return false;
}

static bool has_named_identity(const GTLS_ContextConfig * c) {
  for (size_t i = 0; i < c->identity_count && c->identities; i++) {
    if (c->identities[i].name_count > 0) {
      return true;
    }
  }
  return false;
}

/* This library's own rules, before tls's. */
static const char * net_problem(const GNIO_TlsSettings * s) {
  if (!s || !s->config) {
    return "no TLS configuration is given";
  }
  const GTLS_ContextConfig * c = s->config;
  if (c->alpn || c->alpn_count) {
    return "the TLS configuration sets ALPN; the protocols come from the "
           "settings' alpn";
  }
  if (c->strict_server_name || c->require_server_name) {
    return "the TLS configuration sets strict_server_name or "
           "require_server_name; the choice is the settings' "
           "strict_server_name and serve_absent_name";
  }
  if (c->status_store || c->revocation_store) {
    return "the TLS configuration names a store; the status and revocation "
           "stores are given to the endpoint, once";
  }
  if (c->trust) {
    return "the TLS configuration sets a trust store; give it as the "
           "settings' trust ref";
  }
  if (c->revocation_responders) {
    return "the TLS configuration sets local responders; give them as the "
           "settings' responders ref";
  }
  if (c->revocation_responder_count > 0 && !s->responders) {
    return "a local responder count is set with no responders ref";
  }
  if (s->alpn_count > 0 && !s->alpn) {
    return "an ALPN count is set with no list";
  }
  if (nist_requested(c) && (c->versions & GTLS_VERSION_TLS12)
      && c->tls12_suites) {
    for (size_t i = 0; i < c->tls12_suite_count; i++) {
      if (!nist_tls12_suite(c->tls12_suites[i])) {
        return "the NIST preset is applied and the TLS 1.2 suite list names "
               "a suite the preset excludes";
      }
    }
  }
  if (s->strict_server_name != GNIO_SNI_STRICT_AUTO
      && s->strict_server_name != GNIO_SNI_STRICT_ON
      && s->strict_server_name != GNIO_SNI_STRICT_OFF) {
    return "strict_server_name is not AUTO, ON or OFF";
  }
  if (s->strict_server_name == GNIO_SNI_STRICT_ON && !has_named_identity(c)) {
    return "strict_server_name is ON and no identity has a name; give the "
           "identities their names, or use AUTO or OFF";
  }
  if (c->revocation_fetch != GTLS_REVOCATION_FETCH_OFF
      && (!s->fetcher || !s->fetcher->start)) {
    return "revocation_fetch is on and no fetcher is given";
  }
  return NULL;
}

static bool strict_of(const GNIO_TlsSettings * s) {
  switch (s->strict_server_name) {
  case GNIO_SNI_STRICT_ON:
    return true;
  case GNIO_SNI_STRICT_OFF:
    return false;
  default:
    return has_named_identity(s->config);
  }
}

/* What a role refuses beyond net_problem(): a client serves no name and
 * holds no ticket keys of its own. */
static const char * role_problem(const GNIO_TlsSettings * s, GTLS_Role role) {
  if (role != GTLS_ROLE_SERVER && role != GTLS_ROLE_CLIENT) {
    return "the role is neither a server's nor a client's";
  }
  if (role == GTLS_ROLE_CLIENT) {
    if (s->strict_server_name != GNIO_SNI_STRICT_AUTO) {
      return "strict_server_name is a server's setting";
    }
    if (s->config->ticket_key_count || s->config->ticket_keys) {
      return "ticket keys are a server's";
    }
  }
  return NULL;
}

/* The configuration tls is given: the caller's, with the choices that are
 * the listener's and the objects that are the endpoint's put in. */
static void build_config(GTLS_ContextConfig * cfg, const GNIO_TlsSettings * s,
    GTLS_Role role, const GTLS_TicketKey * keys, size_t key_count,
    void * status_store, void * revocation_store) {
  *cfg = *s->config;
  cfg->role = role;
  // The NIST preset applied before TLS 1.2 was enabled set no TLS 1.2 list,
  // which would leave tls's default (ChaCha20 among it); applied before it
  // was disabled, a list tls would refuse.
  if (nist_requested(cfg)) {
    if ((cfg->versions & GTLS_VERSION_TLS12) && !cfg->tls12_suites) {
      cfg->tls12_suites = NIST_TLS12_SUITES;
      cfg->tls12_suite_count = NIST_TLS12_COUNT;
    } else if (!(cfg->versions & GTLS_VERSION_TLS12)
        && cfg->tls12_suites == NIST_TLS12_SUITES) {
      cfg->tls12_suites = NULL;
      cfg->tls12_suite_count = 0;
    }
  }
  cfg->alpn = s->alpn;
  cfg->alpn_count = s->alpn_count;
  bool server = role == GTLS_ROLE_SERVER;
  cfg->strict_server_name = server && strict_of(s) ? 1 : 0;
  cfg->require_server_name = server && !s->serve_absent_name ? 1 : 0;
  cfg->trust = s->trust ? s->trust->object : NULL;
  cfg->revocation_responders = s->responders ? s->responders->object : NULL;
  if (!s->responders) {
    cfg->revocation_responder_count = 0;
  }
  cfg->status_store = status_store;
  // The revocation store is evidence for checking the peer's chain: a
  // client always checks a server's. `tls` refuses any revocation setting on
  // a server that checks none, as protection it would not be giving, so the
  // store goes only into server contexts that ask for a client's
  // certificate.
  bool checks_peer = !server
      || cfg->client_auth != GTLS_CLIENT_AUTH_NONE || cfg->post_handshake_auth;
  cfg->revocation_store = checks_peer ? revocation_store : NULL;
  cfg->ticket_keys = key_count ? keys : NULL;
  cfg->ticket_key_count = key_count;
}

static GNIO_Result from_tls(GTLS_Result r) {
  switch (r) {
  case GTLS_OK:
    return GNIO_OK;
  case GTLS_ERR_OOM:
    return GNIO_ERR_OOM;
  case GTLS_ERR_LIMIT:
    return GNIO_ERR_LIMIT;
  default:
    return GNIO_ERR_INVALID;
  }
}

const char * gnio_tls_settings_problem(const GNIO_TlsSettings * s,
    GTLS_Role role) {
  const char * p = net_problem(s);
  if (!p) {
    p = role_problem(s, role);
  }
  if (p) {
    return p;
  }
  const GTLS_TicketKey * keys = s->config->ticket_keys;
  size_t count = s->config->ticket_key_count;
  GTLS_ContextConfig cfg;
  build_config(&cfg, s, role, keys, count, NULL, NULL);
  GTLS_Context * ctx = NULL;
  GTLS_Result r = gtls_context_new(NULL, &cfg, &ctx);
  gtls_context_free(ctx);
  return r == GTLS_OK ? NULL : gtls_result_string(r);
}

/* ---- The endpoint --------------------------------------------------------- */

enum { REF_TRUST, REF_RESPONDERS, REF_USER, REF_STATUS, REF_REVOCATION,
  REF_COUNT };

struct GNIO_TlsCtx {
  GNIO_TlsEndpoint * ep;
  GNIO_TlsCtx * prev;
  GNIO_TlsCtx * next;
  GTLS_Context * tls;
  size_t users;   // (lock) connections holding it
  bool current;   // (lock)
  GNIO_TlsRef * refs[REF_COUNT];
  GNIO_TlsFetcher fetcher;
  bool has_fetcher;
  bool strict;
  uint64_t number; // the settings' own, which no other context has
  const void * built_status;
  const void * built_revocation;
};

struct GNIO_TlsEndpoint {
  const GNIO_Allocator * alloc;
  GTLS_Role role;
  GCU_MUTEX_T lock;
  GNIO_TlsSettings settings;          // (lock) the current settings
  GNIO_TlsFetcher fetcher;            // (lock) settings.fetcher points here
  GNIO_TlsRef * status_store;
  GNIO_TlsRef * revocation_store;
  GTLS_TicketKey keys[GTLS_TICKET_KEYS_MAX]; // (lock)
  size_t key_count;                   // (lock)
  GNIO_TlsCtx * current;              // (lock)
  GNIO_TlsCtx * live;                 // (lock) every context not yet freed
  size_t holds;                       // (lock) listeners serving it
  // (lock) contexts unlinked by their last release and not yet through
  // ctx_free, which reads the endpoint and runs ref release callbacks
  size_t freeing;
};

/* Keep @p s as the endpoint's settings, with its own copy of the fetcher:
 * a rotation builds a context from them long after the caller's call has
 * returned. (lock, or before the endpoint is shared) */
static void settings_keep(GNIO_TlsEndpoint * ep, const GNIO_TlsSettings * s) {
  ep->settings = *s;
  if (s->fetcher) {
    ep->fetcher = *s->fetcher;
    ep->settings.fetcher = &ep->fetcher;
  }
}

static void ctx_free(GNIO_TlsCtx * t) {
  const GNIO_Allocator * a = t->ep->alloc;
  gtls_context_free(t->tls);
  for (int i = 0; i < REF_COUNT; i++) {
    ref_drop(t->refs[i]);
  }
  a->free_fn(a->ctx, t);
}

/* The last number given to a context: a session is known by it to belong to
 * the settings it was made under, without holding them. */
static uint64_t last_number;

/* Build a context; on failure nothing is held. */
static GNIO_Result ctx_build(GNIO_TlsEndpoint * ep, const GNIO_TlsSettings * s,
    const GTLS_TicketKey * keys, size_t key_count, GNIO_TlsCtx ** out) {
  if (net_problem(s)) {
    return GNIO_ERR_INVALID;
  }
  void * status = ep->status_store ? ep->status_store->object : NULL;
  void * revocation =
      ep->revocation_store ? ep->revocation_store->object : NULL;
  GTLS_ContextConfig cfg;
  build_config(&cfg, s, ep->role, keys, key_count, status, revocation);
  GNIO_TlsCtx * t = ep->alloc->malloc_fn(ep->alloc->ctx, sizeof *t);
  if (!t) {
    return GNIO_ERR_OOM;
  }
  memset(t, 0, sizeof *t);
  t->ep = ep;
  GTLS_Result r = gtls_context_new(ep->alloc, &cfg, &t->tls);
  if (r != GTLS_OK) {
    ep->alloc->free_fn(ep->alloc->ctx, t);
    return from_tls(r);
  }
  t->strict = cfg.strict_server_name != 0;
  t->number = gcu_atomic_fetch_add_u64(&last_number, 1) + 1;
  t->built_status = cfg.status_store;
  t->built_revocation = cfg.revocation_store;
  if (s->fetcher && s->config->revocation_fetch != GTLS_REVOCATION_FETCH_OFF) {
    t->fetcher = *s->fetcher;
    t->has_fetcher = true;
  }
  GNIO_TlsRef * held[REF_COUNT] = {s->trust, s->responders, s->user_data,
      ep->status_store, ep->revocation_store};
  for (int i = 0; i < REF_COUNT; i++) {
    t->refs[i] = held[i];
    ref_take(held[i]);
  }
  *out = t;
  return GNIO_OK;
}

static void lock(GNIO_TlsEndpoint * ep) {
  GCU_MUTEX_LOCK(ep->lock);
}

static void unlock(GNIO_TlsEndpoint * ep) {
  GCU_MUTEX_UNLOCK(ep->lock);
}

/* Make @p t current; returns the context it replaced if nothing holds it any
 * more, to be freed outside the lock. (lock) */
static GNIO_TlsCtx * make_current(GNIO_TlsEndpoint * ep, GNIO_TlsCtx * t) {
  t->current = true;
  t->next = ep->live;
  if (ep->live) {
    ep->live->prev = t;
  }
  ep->live = t;
  GNIO_TlsCtx * old = ep->current;
  ep->current = t;
  if (old) {
    old->current = false;
    if (old->users == 0) {
      if (old->prev) {
        old->prev->next = old->next;
      } else {
        ep->live = old->next;
      }
      if (old->next) {
        old->next->prev = old->prev;
      }
      return old;
    }
  }
  return NULL;
}

static void keys_set(GNIO_TlsEndpoint * ep, const GTLS_TicketKey * keys,
    size_t count) {
  (void)gsec_wipe(ep->keys, sizeof ep->keys);
  if (count) {
    memcpy(ep->keys, keys, count * sizeof keys[0]);
  }
  ep->key_count = count;
}

GNIO_Result gnio_tls_endpoint_create(const GNIO_TlsEndpointConfig * config,
    GNIO_TlsEndpoint ** out) {
  if (!config || !out || !config->settings) {
    return GNIO_ERR_INVALID;
  }
  if (config->role != GTLS_ROLE_SERVER && config->role != GTLS_ROLE_CLIENT) {
    return GNIO_ERR_UNSUPPORTED;
  }
  const GNIO_TlsSettings * s = config->settings;
  if (net_problem(s) || role_problem(s, config->role)
      || (config->role == GTLS_ROLE_CLIENT && config->status_store)) {
    return GNIO_ERR_INVALID;
  }
  if (s->config->ticket_key_count > GTLS_TICKET_KEYS_MAX) {
    return GNIO_ERR_LIMIT;
  }
  if (s->config->ticket_key_count && !s->config->ticket_keys) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a =
      config->allocator ? config->allocator : gnio_allocator_default();
  GNIO_TlsEndpoint * ep = a->malloc_fn(a->ctx, sizeof *ep);
  if (!ep) {
    return GNIO_ERR_OOM;
  }
  memset(ep, 0, sizeof *ep);
  ep->alloc = a;
  ep->role = config->role;
  settings_keep(ep, s);
  ep->status_store = config->status_store;
  ep->revocation_store = config->revocation_store;
  keys_set(ep, s->config->ticket_keys, s->config->ticket_key_count);
  GNIO_TlsCtx * t = NULL;
  GNIO_Result r = ctx_build(ep, s, ep->keys, ep->key_count, &t);
  if (r != GNIO_OK) {
    (void)gsec_wipe(ep->keys, sizeof ep->keys);
    a->free_fn(a->ctx, ep);
    return r;
  }
  GCU_MUTEX_CREATE(ep->lock);
  (void)make_current(ep, t);
  // The endpoint holds the stores itself too, for the contexts to come.
  ref_take(ep->status_store);
  ref_take(ep->revocation_store);
  *out = ep;
  return GNIO_OK;
}

GNIO_Result gnio_tls_endpoint_swap(GNIO_TlsEndpoint * ep,
    const GNIO_TlsSettings * s) {
  if (!ep || !s) {
    return GNIO_ERR_INVALID;
  }
  if (net_problem(s) || role_problem(s, ep->role)) {
    return GNIO_ERR_INVALID;
  }
  if (s->config->ticket_key_count > GTLS_TICKET_KEYS_MAX) {
    return GNIO_ERR_LIMIT;
  }
  if (s->config->ticket_key_count && !s->config->ticket_keys) {
    return GNIO_ERR_INVALID;
  }
  lock(ep);
  const GTLS_TicketKey * keys = ep->keys;
  size_t count = ep->key_count;
  if (s->config->ticket_key_count) {
    keys = s->config->ticket_keys;
    count = s->config->ticket_key_count;
  }
  GNIO_TlsCtx * t = NULL;
  GNIO_Result r = ctx_build(ep, s, keys, count, &t);
  GNIO_TlsCtx * old = NULL;
  if (r == GNIO_OK) {
    if (keys != ep->keys) {
      keys_set(ep, keys, count);
    }
    settings_keep(ep, s);
    old = make_current(ep, t);
  }
  unlock(ep);
  if (old) {
    ctx_free(old);
  }
  return r;
}

GNIO_Result gnio_tls_endpoint_rotate_ticket_key(GNIO_TlsEndpoint * ep,
    const GTLS_TicketKey * key, int64_t now_unix) {
  if (!ep || !key) {
    return GNIO_ERR_INVALID;
  }
  // The keyring being made is key material: it is taken from the
  // endpoint's allocator rather than the stack, so that the wipe before it
  // is given back is something a caller's allocator can see.
  const size_t next_size = GTLS_TICKET_KEYS_MAX * sizeof(GTLS_TicketKey);
  GTLS_TicketKey * next = ep->alloc->malloc_fn(ep->alloc->ctx, next_size);
  if (!next) {
    return GNIO_ERR_OOM;
  }
  lock(ep);
  uint32_t lifetime = ep->settings.config->ticket_lifetime
      ? ep->settings.config->ticket_lifetime
      : GTLS_TICKET_LIFETIME_DEFAULT;
  // The second the new key starts sealing: tls seals with the newest key
  // valid at the time.
  int64_t s = key->not_before > now_unix ? key->not_before : now_unix;
  int64_t cut = s > INT64_MAX - (int64_t)lifetime ? INT64_MAX
                                                  : s + (int64_t)lifetime;
  memset(next, 0, next_size);
  next[0] = *key;
  size_t n = 1;
  GNIO_Result r = GNIO_OK;
  for (size_t i = 0; i < ep->key_count; i++) {
    const GTLS_TicketKey * old = &ep->keys[i];
    if (memcmp(old->name, key->name, sizeof key->name) == 0) {
      r = GNIO_ERR_INVALID;
      break;
    }
    if (old->not_after <= now_unix) {
      continue; // expired: dropped, and wiped below
    }
    if (n == GTLS_TICKET_KEYS_MAX) {
      r = GNIO_ERR_LIMIT;
      break;
    }
    next[n] = *old;
    if (next[n].not_after > cut) {
      next[n].not_after = cut;
    }
    n++;
  }
  GNIO_TlsCtx * t = NULL;
  if (r == GNIO_OK) {
    r = ctx_build(ep, &ep->settings, next, n, &t);
  }
  GNIO_TlsCtx * old = NULL;
  if (r == GNIO_OK) {
    keys_set(ep, next, n);
    old = make_current(ep, t);
  }
  (void)gsec_wipe(next, next_size);
  unlock(ep);
  ep->alloc->free_fn(ep->alloc->ctx, next);
  if (old) {
    ctx_free(old);
  }
  return r;
}

bool gnio_tls_strict_in_effect(const GNIO_TlsEndpoint * endpoint) {
  if (!endpoint) {
    return false;
  }
  GNIO_TlsEndpoint * ep = (GNIO_TlsEndpoint *)endpoint;
  lock(ep);
  bool strict = ep->current->strict;
  unlock(ep);
  return strict;
}

static size_t outstanding(const GNIO_TlsEndpoint * ep) {
  size_t n = ep->holds + ep->freeing;
  for (const GNIO_TlsCtx * t = ep->live; t; t = t->next) {
    n += t->users;
  }
  return n;
}

GNIO_Result gnio_tls_endpoint_destroy(GNIO_TlsEndpoint * ep,
    size_t * out_outstanding) {
  if (out_outstanding) {
    *out_outstanding = 0;
  }
  if (!ep) {
    return GNIO_OK;
  }
  lock(ep);
  size_t n = outstanding(ep);
  unlock(ep);
  if (n > 0) {
    if (out_outstanding) {
      *out_outstanding = n;
    }
    return GNIO_ERR_REFUSED;
  }
  // Nothing holds a context: only the current one is live.
  ctx_free(ep->current);
  ref_drop(ep->status_store);
  ref_drop(ep->revocation_store);
  (void)gsec_wipe(ep->keys, sizeof ep->keys);
  GCU_MUTEX_DESTROY(ep->lock);
  const GNIO_Allocator * a = ep->alloc;
  a->free_fn(a->ctx, ep);
  return GNIO_OK;
}

/* ---- Sessions ------------------------------------------------------------- */

struct GNIO_TlsSession {
  const GNIO_Allocator * alloc;
  GTLS_Session * tls;
  uint64_t number;         // of the context it was made under
  bool once;               // a TLS 1.3 ticket: offered by one connection
  GCU_Atomic_Size offered; // 1 once one has
  GCU_Atomic_Size count;
};

GNIO_TlsSession * gnio_tls_session_make(const GNIO_TlsCtx * t,
    const GTLS_Conn * conn, size_t index) {
  const GNIO_Allocator * a = t->ep->alloc;
  GNIO_TlsSession * s = a->malloc_fn(a->ctx, sizeof *s);
  if (!s) {
    return NULL;
  }
  memset(s, 0, sizeof *s);
  GTLS_SessionInfo info;
  if (gtls_conn_session(conn, index, &s->tls) != GTLS_OK
      || gtls_session_info(s->tls, &info) != GTLS_OK) {
    gtls_session_free(s->tls);
    a->free_fn(a->ctx, s);
    return NULL;
  }
  s->alloc = a;
  s->number = t->number;
  s->once = info.version == 0x0304;
  gcu_atomic_size_store(&s->offered, 0);
  gcu_atomic_size_store(&s->count, 1);
  return s;
}

GTLS_Result gnio_tls_session_offer(GNIO_TlsSession * s, const GNIO_TlsCtx * t,
    GTLS_Conn * conn, int64_t unix_s) {
  // tls binds a session to its host and not to what the server's certificate
  // was checked against, so a session of other settings is stopped here.
  if (s->number != t->number) {
    return GTLS_OK;
  }
  size_t unused = 0;
  if (s->once
      && !gcu_atomic_size_compare_exchange(&s->offered, &unused, 1)) {
    return GTLS_OK;
  }
  GTLS_Result r = gtls_conn_set_session(conn, s->tls, unix_s);
  // Another host's, or out of time: the connection is as it was.
  return r == GTLS_ERR_INVALID ? GTLS_OK : r;
}

GNIO_Result gnio_tls_session_info(const GNIO_TlsSession * s,
    GTLS_SessionInfo * out) {
  if (!s || !out) {
    return GNIO_ERR_INVALID;
  }
  return gtls_session_info(s->tls, out) == GTLS_OK ? GNIO_OK
                                                   : GNIO_ERR_INVALID;
}

void gnio_tls_session_retain(GNIO_TlsSession * s) {
  if (s) {
    gcu_atomic_size_fetch_add(&s->count, 1);
  }
}

void gnio_tls_session_release(GNIO_TlsSession * s) {
  if (!s || gcu_atomic_size_fetch_sub(&s->count, 1) != 1) {
    return;
  }
  gtls_session_free(s->tls);
  const GNIO_Allocator * a = s->alloc;
  a->free_fn(a->ctx, s);
}

/* ---- What connections, listeners and tests use ---------------------------- */

GNIO_TlsCtx * gnio_tls_endpoint_acquire(GNIO_TlsEndpoint * ep) {
  lock(ep);
  GNIO_TlsCtx * t = ep->current;
  t->users++;
  unlock(ep);
  return t;
}

void gnio_tls_ctx_release(GNIO_TlsCtx * t) {
  GNIO_TlsEndpoint * ep = t->ep;
  lock(ep);
  bool free_it = --t->users == 0 && !t->current;
  if (free_it) {
    if (t->prev) {
      t->prev->next = t->next;
    } else {
      ep->live = t->next;
    }
    if (t->next) {
      t->next->prev = t->prev;
    }
    ep->freeing++;
  }
  unlock(ep);
  if (free_it) {
    // Still counted as outstanding, so the endpoint cannot be destroyed
    // while ctx_free reads it or a release callback runs.
    ctx_free(t);
    lock(ep);
    ep->freeing--;
    unlock(ep); // the endpoint is not touched after this
  }
}

const GTLS_Context * gnio_tls_ctx_context(const GNIO_TlsCtx * t) {
  return t->tls;
}

const GNIO_TlsFetcher * gnio_tls_ctx_fetcher(const GNIO_TlsCtx * t) {
  return t->has_fetcher ? &t->fetcher : NULL;
}

GTLS_Role gnio_tls_endpoint_role(const GNIO_TlsEndpoint * ep) {
  return ep->role; // set at creation, never changed
}

void gnio_tls_endpoint_hold(GNIO_TlsEndpoint * ep) {
  lock(ep);
  ep->holds++;
  unlock(ep);
}

void gnio_tls_endpoint_unhold(GNIO_TlsEndpoint * ep) {
  lock(ep);
  if (ep->holds > 0) {
    ep->holds--;
  }
  unlock(ep);
}

size_t gnio_tls_endpoint_holds(GNIO_TlsEndpoint * ep) {
  lock(ep);
  size_t n = ep->holds;
  unlock(ep);
  return n;
}

size_t gnio_tls_endpoint_live_contexts(GNIO_TlsEndpoint * ep) {
  lock(ep);
  size_t n = 0;
  for (const GNIO_TlsCtx * t = ep->live; t; t = t->next) {
    n++;
  }
  unlock(ep);
  return n;
}

const GTLS_TicketKey * gnio_tls_endpoint_keyring(GNIO_TlsEndpoint * ep,
    size_t * count) {
  lock(ep);
  *count = ep->key_count;
  unlock(ep);
  return ep->keys;
}

void gnio_tls_endpoint_built_stores(GNIO_TlsEndpoint * ep,
    const void ** status_store, const void ** revocation_store) {
  lock(ep);
  *status_store = ep->current->built_status;
  *revocation_store = ep->current->built_revocation;
  unlock(ep);
}
