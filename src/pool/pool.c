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
 * The pool (pool.h). A call from outside changes the books and asks for a turn;
 * turn() alone makes callbacks. So a callback may call anything, and no list is
 * walked past a callback without starting again.
 *
 * What several pools share is under the total's lock: the counts, who is hungry
 * (has a wait that only the total keeps from a connection), and the wake record of
 * each pool. balance() is run after every change of these and wakes whoever can now
 * do something about it: the first hungry pool when there is room, else the pool with
 * the oldest idle place, which it asks to close it. No callback is made and nothing
 * else is locked under the lock but the loop's own queue of posts.
 */

#include <ghoti.io/net/pool.h>

#include <ghoti.io/cutil/mutex.h>
#include <string.h>

#include "../observe/counter_internal.h"

#define BUCKETS 256u
/** A hungry pool looks again this often even if nobody wakes it: a wake can fail. */
#define HUNGRY_RECHECK_MS 1000
/** A pool with a loop and anything in it has a timer in flight, if only this one: that
 *  it is canceled is how the pool learns that its loop is being destroyed. */
#define WATCH_MS (60u * 60u * 1000u)

typedef struct Key Key;

typedef enum State {
  CONNECTING,
  OPEN,
  CLOSING, // the runtime was asked to close it
  DEAD     // removed; only its last callbacks are left
} State;

struct GNIO_PoolPlace {
  GNIO_Pool * pool;
  Key * key;              // NULL once dead
  GNIO_PoolPlace * prev;  // the key's, in the order they were begun
  GNIO_PoolPlace * next;  // (or the pool's dead)
  GNIO_PoolPlace * idle_prev; // the pool's idle, the longest first
  GNIO_PoolPlace * idle_next;
  bool in_idle;
  State state;
  GNIO_PoolWait * wait;   // whom it is being opened for
  bool inherited;         // it was begun for another, who gave up
  size_t used;
  size_t room;
  uint64_t uses;
  uint64_t opened_ms;
  uint64_t idle_since;
  uint64_t idle_limit;
  uint64_t idle_turn; // counts up, where several became idle in one millisecond
  GNIO_Result result;     // once dead
  void * data;
};

struct GNIO_PoolWait {
  Key * key;
  GNIO_PoolWait * prev;  // the key's, first come first
  GNIO_PoolWait * next;
  GNIO_PoolWait * loose_prev; // the pool's without a place being opened for them
  GNIO_PoolWait * loose_next;
  GNIO_PoolPlace * place; // the one being opened for it; NULL while it is loose
  uint64_t wait_ms;
  uint64_t deadline;
  GNIO_PoolUse use;
  bool telling;
  GNIO_PoolReadyFn fn;
  void * user;
};

struct Key {
  GNIO_Pool * pool;
  Key * next;       // in its bucket
  Key * next_dirty;
  bool dirty;
  bool single;      // its places take one use at a time
  uint64_t held_until; // others hold back while the first is being opened
  size_t count;     // of places, whatever their state
  size_t connecting;
  GNIO_PoolPlace * places;
  GNIO_PoolPlace * last_place;
  GNIO_PoolWait * waits;
  GNIO_PoolWait * last_wait;
  uint32_t hash;
  GNIO_PoolTarget target;
  unsigned char partition[];
};

typedef struct Counts {
  GNIO_Counter connecting;
  GNIO_Counter open;
  GNIO_Counter idle;
  GNIO_Counter waiting;
  GNIO_Counter opened;
  GNIO_Counter failed;
  GNIO_Counter given;
  GNIO_Counter reused;
  GNIO_Counter timed_out;
  GNIO_Counter canceled;
  GNIO_Counter refused;
  GNIO_Counter closed[GNIO_POOL_CLOSE_COUNT];
} Counts;

struct GNIO_PoolTotal {
  const GNIO_Allocator * alloc;
  size_t max;
  size_t max_waiting;
  GCU_MUTEX_T lock;
  size_t in_use;  // (lock) places, those closing included
  size_t closing; // (lock) of those, the ones asked to close
  size_t waiting; // (lock)
  GNIO_Pool * pools;  // (lock)
  GNIO_Pool * hungry; // (lock) first come first
  GNIO_Pool * asked;  // (lock) whom it was that was asked to close an idle place
};

struct GNIO_Pool {
  const GNIO_Allocator * alloc;
  GNIO_PoolConfig config;
  const GNIO_Clock * clock;
  GNIO_PoolTotal * total;

  // Under the total's lock.
  GNIO_Pool * next;
  GNIO_Pool * next_hungry;
  bool is_hungry;
  bool woken;            // `wake` is in flight, or would be with a loop
  bool loop_over;        // the loop is being destroyed, or was
  size_t idle_count;     // what the others may know of the idle list
  uint64_t oldest_idle;

  // The loop's thread's.
  GCU_Loop_Op wake;
  GCU_Loop_Op timer;
  uint64_t timer_at;
  bool resetting; // the timer was canceled to be set to an earlier time
  bool running;
  bool again;
  bool draining;
  bool told_empty; // nothing was asked for since on_empty
  bool close_idle; // asked for by gnio_pool_close_idle()
  bool destroyed;  // freed when neither record is in flight
  size_t place_count;
  GNIO_PoolPlace * idle;
  GNIO_PoolPlace * last_idle;
  GNIO_PoolPlace * dead;
  GNIO_PoolPlace * last_dead;
  GNIO_PoolWait * loose;
  GNIO_PoolWait * last_loose;
  Key * dirty;
  Key * last_dirty;
  Key * buckets[BUCKETS];
  uint64_t idle_turns;
  Counts counts;
};

#define COUNT(pool, name) gnio_counter_add(&(pool)->counts.name, 1)
#define UNCOUNT(pool, name) gnio_counter_sub(&(pool)->counts.name, 1)

static uint64_t later(uint64_t now, uint64_t by) {
  return by >= GNIO_NEVER - now ? GNIO_NEVER : now + by;
}

static uint64_t now_of(const GNIO_Pool * p) {
  return gnio_clock_monotonic_ms(p->clock);
}

// ---- What pools share --------------------------------------------------------

/* Have a pool take a turn. (lock) */
static bool wake(GNIO_Pool * p) {
  if (p->loop_over) {
    return false; // the loop may be no more
  }
  if (!p->woken) {
    p->woken = !p->config.loop
        || gcu_loop_post(p->config.loop, &p->wake) == GCU_LOOP_OK;
  }
  return p->woken;
}

/* Wake whoever can use what has changed. (lock) */
static void balance(GNIO_PoolTotal * t) {
  if (!t->hungry) {
    return;
  }
  if (t->in_use < t->max) {
    (void)wake(t->hungry);
    return;
  }
  if (t->in_use - t->closing < t->max || t->asked) {
    return; // a place is on its way out already
  }
  GNIO_Pool * oldest = NULL;
  for (GNIO_Pool * p = t->pools; p; p = p->next) {
    if (p->idle_count && (!oldest || p->oldest_idle < oldest->oldest_idle)) {
      oldest = p;
    }
  }
  if (oldest && wake(oldest)) {
    t->asked = oldest;
  }
}

/* Stop being hungry. (lock) */
static void sate(GNIO_PoolTotal * t, GNIO_Pool * p) {
  if (!p->is_hungry) {
    return;
  }
  GNIO_Pool ** at = &t->hungry;
  while (*at != p) {
    at = &(*at)->next_hungry;
  }
  *at = p->next_hungry;
  p->next_hungry = NULL;
  p->is_hungry = false;
}

/* Take room for one more place, in turn with the other pools; without any, be
 * hungry. */
static bool take(GNIO_Pool * p) {
  GNIO_PoolTotal * t = p->total;
  GCU_MUTEX_LOCK(t->lock);
  const bool ok = t->in_use < t->max && (!t->hungry || t->hungry == p);
  if (ok) {
    t->in_use++;
    sate(t, p);
  } else if (!p->is_hungry) {
    GNIO_Pool ** at = &t->hungry;
    while (*at) {
      at = &(*at)->next_hungry;
    }
    *at = p;
    p->is_hungry = true;
  }
  balance(t);
  GCU_MUTEX_UNLOCK(t->lock);
  return ok;
}

/* A place is no more. */
static void give_back(GNIO_Pool * p, bool closing) {
  GNIO_PoolTotal * t = p->total;
  GCU_MUTEX_LOCK(t->lock);
  t->in_use--;
  t->closing -= closing;
  balance(t);
  GCU_MUTEX_UNLOCK(t->lock);
}

/* Nothing here waits for the total. */
static void not_hungry(GNIO_Pool * p) {
  GCU_MUTEX_LOCK(p->total->lock);
  if (p->is_hungry) {
    sate(p->total, p);
    balance(p->total);
  }
  GCU_MUTEX_UNLOCK(p->total->lock);
}

/* Tell the others what is idle here. */
static void show_idle(GNIO_Pool * p) {
  GCU_MUTEX_LOCK(p->total->lock);
  p->idle_count = (size_t)gnio_counter_read(&p->counts.idle);
  p->oldest_idle = p->idle ? p->idle->idle_since : 0;
  balance(p->total);
  GCU_MUTEX_UNLOCK(p->total->lock);
}

/* Whether this pool is to close an idle place for another's sake. */
static bool was_asked(GNIO_Pool * p) {
  GNIO_PoolTotal * t = p->total;
  GCU_MUTEX_LOCK(t->lock);
  const bool asked = t->asked == p;
  if (asked) {
    t->asked = NULL;
    if (!p->idle_count) {
      balance(t); // someone else's, then
    }
  }
  // It may have been answered meanwhile.
  const bool needed = asked && t->hungry && t->in_use - t->closing >= t->max;
  GCU_MUTEX_UNLOCK(t->lock);
  return needed;
}

GNIO_Result gnio_pool_total_create(const GNIO_Allocator * allocator,
    size_t max_connections, size_t max_waiting, GNIO_PoolTotal ** out_total) {
  if (!out_total) {
    return GNIO_ERR_INVALID;
  }
  *out_total = NULL;
  if (!max_connections || !max_waiting) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a = allocator ? allocator : gnio_allocator_default();
  GNIO_PoolTotal * t = a->malloc_fn(a->ctx, sizeof *t);
  if (!t) {
    return GNIO_ERR_OOM;
  }
  memset(t, 0, sizeof *t);
  t->alloc = a;
  t->max = max_connections;
  t->max_waiting = max_waiting;
  GCU_MUTEX_CREATE(t->lock);
  *out_total = t;
  return GNIO_OK;
}

GNIO_Result gnio_pool_total_destroy(GNIO_PoolTotal * t) {
  if (!t) {
    return GNIO_OK;
  }
  GCU_MUTEX_LOCK(t->lock);
  const bool used = t->pools != NULL;
  GCU_MUTEX_UNLOCK(t->lock);
  if (used) {
    return GNIO_ERR_REFUSED;
  }
  GCU_MUTEX_DESTROY(t->lock);
  t->alloc->free_fn(t->alloc->ctx, t);
  return GNIO_OK;
}

size_t gnio_pool_total_connections(GNIO_PoolTotal * t) {
  if (!t) {
    return 0;
  }
  GCU_MUTEX_LOCK(t->lock);
  const size_t n = t->in_use;
  GCU_MUTEX_UNLOCK(t->lock);
  return n;
}

// ---- The books ------------------------------------------------------------------

static void turn(GNIO_Pool * p);

/* Ask for a turn, or for one more round of this one. Without a loop any more the turn
 * is taken here, and what has ended with it, the pool too, is freed: a caller touches
 * nothing after this. */
static bool kick(GNIO_Pool * p) {
  if (p->running) {
    p->again = true;
    return true;
  }
  if (p->loop_over) {
    turn(p);
    return true;
  }
  GCU_MUTEX_LOCK(p->total->lock);
  const bool ok = wake(p);
  GCU_MUTEX_UNLOCK(p->total->lock);
  return ok;
}

static void soil(Key * k) {
  GNIO_Pool * p = k->pool;
  if (k->dirty) {
    return;
  }
  k->dirty = true;
  k->next_dirty = NULL;
  if (p->last_dirty) {
    p->last_dirty->next_dirty = k;
  } else {
    p->dirty = k;
  }
  p->last_dirty = k;
}

static void idle_leave(GNIO_PoolPlace * c) {
  GNIO_Pool * p = c->pool;
  if (!c->in_idle) {
    return;
  }
  c->in_idle = false;
  if (c->idle_prev) {
    c->idle_prev->idle_next = c->idle_next;
  } else {
    p->idle = c->idle_next;
  }
  if (c->idle_next) {
    c->idle_next->idle_prev = c->idle_prev;
  } else {
    p->last_idle = c->idle_prev;
  }
  c->idle_prev = c->idle_next = NULL;
  UNCOUNT(p, idle);
  show_idle(p);
}

static void idle_join(GNIO_PoolPlace * c) {
  GNIO_Pool * p = c->pool;
  c->in_idle = true;
  c->idle_since = now_of(p);
  c->idle_turn = ++p->idle_turns;
  c->idle_next = NULL;
  c->idle_prev = p->last_idle;
  if (p->last_idle) {
    p->last_idle->idle_next = c;
  } else {
    p->idle = c;
  }
  p->last_idle = c;
  COUNT(p, idle);
  // The others learn of it at the end of the turn, when the waits here have had
  // their choice.
}

static void loose_leave(GNIO_Pool * p, GNIO_PoolWait * w) {
  if (w->loose_prev) {
    w->loose_prev->loose_next = w->loose_next;
  } else {
    p->loose = w->loose_next;
  }
  if (w->loose_next) {
    w->loose_next->loose_prev = w->loose_prev;
  } else {
    p->last_loose = w->loose_prev;
  }
  w->loose_prev = w->loose_next = NULL;
}

static void assign(GNIO_PoolPlace * c, GNIO_PoolWait * w) {
  idle_leave(c);
  loose_leave(c->pool, w);
  w->place = c;
  c->wait = w;
}

/* The wait that this place was being opened for waits as before, ahead of the others. */
static void loosen(GNIO_PoolPlace * c) {
  GNIO_Pool * p = c->pool;
  GNIO_PoolWait * w = c->wait;
  c->wait = NULL;
  w->place = NULL;
  w->loose_next = p->loose;
  if (p->loose) {
    p->loose->loose_prev = w;
  } else {
    p->last_loose = w;
  }
  p->loose = w;
  w->deadline = later(now_of(p), w->wait_ms);
}

/* Take a wait off every list. What was being opened for it goes to the next. */
static void wait_unlink(GNIO_PoolWait * w) {
  Key * k = w->key;
  GNIO_Pool * p = k->pool;
  if (w->place) {
    w->place->wait = NULL;
    w->place = NULL;
  } else {
    loose_leave(p, w);
  }
  if (w->prev) {
    w->prev->next = w->next;
  } else {
    k->waits = w->next;
  }
  if (w->next) {
    w->next->prev = w->prev;
  } else {
    k->last_wait = w->prev;
  }
  UNCOUNT(p, waiting);
  GCU_MUTEX_LOCK(p->total->lock);
  p->total->waiting--;
  GCU_MUTEX_UNLOCK(p->total->lock);
  soil(k);
}

static uint32_t mix(uint32_t h, const void * data, size_t len) {
  const unsigned char * d = data;
  for (size_t i = 0; i < len; i++) {
    h = (h ^ d[i]) * 16777619u;
  }
  return h;
}

/* Of the names and the port: the rest rarely differs, and is compared. */
static uint32_t hash_of(const GNIO_PoolTarget * t) {
  uint32_t h = mix(2166136261u, t->dial.host, strlen(t->dial.host));
  return mix(h, &t->dial.port, sizeof t->dial.port);
}

/* How many places a target may have. */
static size_t cap(const Key * k) {
  return k->target.max_places ? k->target.max_places : k->pool->config.max_per_key;
}

static bool same_target(const GNIO_PoolTarget * a, const GNIO_PoolTarget * b) {
  return gnio_pool_key_equal(&a->dial, &b->dial)
      && a->partition_len == b->partition_len
      && (!a->partition_len
          || !memcmp(a->partition, b->partition, a->partition_len));
}

static Key * key_for(GNIO_Pool * p, const GNIO_PoolTarget * t) {
  const uint32_t h = hash_of(t);
  for (Key * k = p->buckets[h % BUCKETS]; k; k = k->next) {
    if (k->hash == h && same_target(&k->target, t)) {
      return k;
    }
  }
  if (t->partition_len > SIZE_MAX - sizeof(Key)) {
    return NULL;
  }
  Key * k = p->alloc->malloc_fn(p->alloc->ctx, sizeof *k + t->partition_len);
  if (!k) {
    return NULL;
  }
  memset(k, 0, sizeof *k);
  k->pool = p;
  k->hash = h;
  k->target = *t;
  k->target.partition = NULL;
  if (t->partition_len) {
    memcpy(k->partition, t->partition, t->partition_len);
    k->target.partition = k->partition;
  }
  gnio_route_retain(k->target.dial.route);
  k->next = p->buckets[h % BUCKETS];
  p->buckets[h % BUCKETS] = k;
  return k;
}

static void key_free(Key * k) {
  GNIO_Pool * p = k->pool;
  Key ** at = &p->buckets[k->hash % BUCKETS];
  while (*at != k) {
    at = &(*at)->next;
  }
  *at = k->next;
  gnio_route_release(k->target.dial.route);
  p->alloc->free_fn(p->alloc->ctx, k);
}

// ---- A turn -----------------------------------------------------------------------

static bool aged(const GNIO_PoolPlace * c, uint64_t now) {
  return now >= later(c->opened_ms, c->pool->config.life_ms);
}

static void tell(GNIO_Pool * p, GNIO_PoolWait * w, GNIO_PoolOutcome outcome,
    GNIO_PoolPlace * c, GNIO_Result result) {
  wait_unlink(w);
  w->telling = true;
  w->fn(w->user, w, outcome, c, result);
  p->alloc->free_fn(p->alloc->ctx, w);
}

/* The last callbacks of the places that were removed. */
static void bury(GNIO_Pool * p) {
  while (p->dead) {
    GNIO_PoolPlace * c = p->dead;
    p->dead = c->next;
    if (!p->dead) {
      p->last_dead = NULL;
    }
    if (c->wait && c->inherited) {
      loosen(c); // its time was another's: this one has not had its attempt
    } else if (c->wait) {
      tell(p, c->wait, GNIO_POOL_FAILED, c, c->result);
    }
    if (p->config.gone) {
      p->config.gone(p->config.user, c);
    }
    p->alloc->free_fn(p->alloc->ctx, c);
  }
}

static void ask_to_close(GNIO_PoolPlace * c, GNIO_PoolClose why) {
  GNIO_Pool * p = c->pool;
  if (c->state == CONNECTING) {
    UNCOUNT(p, connecting);
    c->key->connecting--;
  } else {
    UNCOUNT(p, open);
  }
  c->state = CLOSING;
  GCU_MUTEX_LOCK(p->total->lock);
  p->total->closing++;
  GCU_MUTEX_UNLOCK(p->total->lock);
  idle_leave(c);
  gnio_counter_add(&p->counts.closed[why], 1);
  p->config.close(p->config.user, c, why);
}

/* The place the next wait gets: in use with room, the oldest; else the idle one used
 * last. */
static GNIO_PoolPlace * best(const Key * k, GNIO_PoolUse use, uint64_t now) {
  GNIO_PoolPlace * found = NULL;
  for (GNIO_PoolPlace * c = k->places; c; c = c->next) {
    if (c->state != OPEN || !c->room || aged(c, now)) {
      continue;
    }
    if (use == GNIO_POOL_NEW && c->uses) {
      continue;
    }
    if (c->used) {
      return c;
    }
    if (!found || c->idle_turn > found->idle_turn) {
      found = c;
    }
  }
  return found;
}

/* Serve a key's waits from its places. */
static void match(GNIO_Pool * p, Key * k, uint64_t now) {
  GNIO_PoolPlace * c;
  GNIO_PoolWait * w = k->waits;
  bool none = false; // for one that takes any, so nor for another
  while (w) {
    c = none ? NULL : best(k, w->use, now);
    if (!c && w->use == GNIO_POOL_OPEN) {
      tell(p, w, GNIO_POOL_NONE, NULL, GNIO_OK);
      w = k->waits;
      none = false;
      continue;
    }
    if (!c) {
      none = none || w->use == GNIO_POOL_ANY;
      w = w->next;
      continue;
    }
    idle_leave(c);
    c->room--;
    c->used++;
    COUNT(p, given);
    if (c->uses++) {
      COUNT(p, reused);
    }
    tell(p, w, GNIO_POOL_READY, c, GNIO_OK);
    w = k->waits;
  }
  // What is being opened for nobody is for the first that has none.
  w = k->waits;
  for (c = k->places; c; c = c->next) {
    if (c->state != CONNECTING || c->wait) {
      continue;
    }
    while (w && w->place) {
      w = w->next;
    }
    if (w) {
      c->inherited = true;
      assign(c, w);
    } else if (!c->in_idle) {
      idle_join(c);
    }
  }
}

static void serve(GNIO_Pool * p, uint64_t now) {
  while (p->dirty) {
    Key * k = p->dirty;
    p->dirty = k->next_dirty;
    if (!p->dirty) {
      p->last_dirty = NULL;
    }
    k->dirty = false;
    if (!p->draining) {
      match(p, k, now);
    }
    if (!k->count && !k->waits && !k->dirty) {
      key_free(k);
    }
  }
}

static void expire(GNIO_Pool * p, uint64_t now) {
  GNIO_PoolWait * w = p->loose;
  while (w) {
    if (w->deadline <= now) {
      COUNT(p, timed_out);
      tell(p, w, GNIO_POOL_TIMED_OUT, NULL, GNIO_OK);
      w = p->loose;
    } else {
      w = w->loose_next;
    }
  }
}

static uint64_t idle_until(const GNIO_PoolPlace * c) {
  const uint64_t idle = later(c->idle_since, c->idle_limit);
  const uint64_t old = later(c->opened_ms, c->pool->config.life_ms);
  return idle < old ? idle : old;
}

/* Close what has been idle for too long, or is to go for another reason. */
static void weed(GNIO_Pool * p, uint64_t now) {
  const bool all = p->close_idle || p->draining;
  p->close_idle = false;
  GNIO_PoolPlace * c = p->idle;
  while (c) {
    if (all || now >= idle_until(c)) {
      ask_to_close(c, all ? GNIO_POOL_CLOSE_DRAINED
          : aged(c, now) ? GNIO_POOL_CLOSE_AGED : GNIO_POOL_CLOSE_IDLE);
      c = p->idle;
    } else {
      c = c->idle_next;
    }
  }
}

/* The place of @p k that has been idle the longest, unless one is on its way out. */
static GNIO_PoolPlace * spare(const Key * k) {
  GNIO_PoolPlace * found = NULL;
  for (GNIO_PoolPlace * c = k->places; c; c = c->next) {
    if (c->state == CLOSING) {
      return NULL;
    }
    if (c->in_idle && (!found || c->idle_turn < found->idle_turn)) {
      found = c;
    }
  }
  return found;
}

/* Open connections for the waits that have none coming, in their order. Once the total
 * is used up none is opened for the rest, but what a wait for a new one needs closed at
 * its own target's cap is closed still: that takes no room from anybody. */
static void open_more(GNIO_Pool * p, uint64_t now) {
  bool hungry = false;
  GNIO_PoolWait * w = p->loose;
  while (w) {
    Key * k = w->key;
    GNIO_PoolPlace * old = NULL;
    if (w->use == GNIO_POOL_NEW && k->count >= cap(k)
        && (old = spare(k)) != NULL) {
      ask_to_close(old, GNIO_POOL_CLOSE_ROOM);
      w = p->loose;
      continue;
    }
    // One for GNIO_POOL_OPEN came during this turn, and is told in the next round.
    if (hungry || w->use == GNIO_POOL_OPEN || k->count >= cap(k)
        || (k->connecting && !k->single && now < k->held_until)) {
      w = w->loose_next;
      continue;
    }
    if (!take(p)) {
      hungry = true;
      w = w->loose_next;
      continue;
    }
    GNIO_PoolPlace * c = p->alloc->malloc_fn(p->alloc->ctx, sizeof *c);
    if (!c) {
      give_back(p, false);
      tell(p, w, GNIO_POOL_FAILED, NULL, GNIO_ERR_OOM);
      w = p->loose;
      continue;
    }
    memset(c, 0, sizeof *c);
    c->pool = p;
    c->key = k;
    c->idle_limit = p->config.idle_ms;
    c->opened_ms = now;
    c->prev = k->last_place;
    if (k->last_place) {
      k->last_place->next = c;
    } else {
      k->places = c;
    }
    k->last_place = c;
    k->count++;
    p->place_count++;
    if (!k->connecting++) {
      k->held_until = later(now, k->target.hold_back_ms);
    }
    COUNT(p, connecting);
    void * user = w->user;
    assign(c, w);
    const GNIO_Result r =
        p->config.connect(p->config.user, c, &k->target, user);
    if (r != GNIO_OK && c->state != DEAD) {
      (void)gnio_pool_remove(c, r);
    }
    w = p->loose;
  }
  if (!hungry) {
    not_hungry(p);
  }
}

static void drain(GNIO_Pool * p) {
  for (size_t i = 0; i < BUCKETS; i++) {
    Key * k = p->buckets[i];
    while (k) {
      if (k->waits) {
        tell(p, k->waits, GNIO_POOL_DRAINING, NULL, GNIO_OK);
        k = p->buckets[i];
        continue;
      }
      GNIO_PoolPlace * c = k->places;
      while (c && c->state != CONNECTING) {
        c = c->next;
      }
      if (c) {
        ask_to_close(c, GNIO_POOL_CLOSE_DRAINED);
        k = p->buckets[i];
        continue;
      }
      k = k->next;
    }
  }
}

/* When there is something to do without being told. */
static uint64_t wakeup(const GNIO_Pool * p, uint64_t now) {
  uint64_t at = GNIO_NEVER;
  for (const GNIO_PoolWait * w = p->loose; w; w = w->loose_next) {
    at = w->deadline < at ? w->deadline : at;
    if (w->key->connecting && !w->key->single && w->key->held_until > now
        && w->key->count < cap(w->key) && w->key->held_until < at) {
      at = w->key->held_until;
    }
  }
  for (const GNIO_PoolPlace * c = p->idle; c; c = c->idle_next) {
    const uint64_t until = idle_until(c);
    at = until < at ? until : at;
  }
  GCU_MUTEX_LOCK(p->total->lock);
  const bool hungry = p->is_hungry;
  GCU_MUTEX_UNLOCK(p->total->lock);
  if (hungry && later(now, HUNGRY_RECHECK_MS) < at) {
    at = later(now, HUNGRY_RECHECK_MS);
  }
  return at;
}

/* A timer that will not start is set again by the next turn. */
static void set_timer(GNIO_Pool * p) {
  if (!p->config.loop || p->loop_over) {
    return;
  }
  const uint64_t now = now_of(p);
  uint64_t at = wakeup(p, now);
  if ((p->place_count || gnio_counter_read(&p->counts.waiting))
      && later(now, WATCH_MS) < at) {
    at = later(now, WATCH_MS);
  }
  if (gcu_loop_op_is_pending(&p->timer)) {
    if (at < p->timer_at) {
      p->timer_at = at;
      p->resetting = true;
      (void)gcu_loop_timer_cancel(p->config.loop, &p->timer);
    }
    return;
  }
  if (at != GNIO_NEVER) {
    p->timer_at = at;
    (void)gcu_loop_timer_start(
        p->config.loop, &p->timer, at > now ? at - now : 0);
  }
}

static void turn(GNIO_Pool * p) {
  p->running = true;
  do {
    p->again = false;
    const uint64_t now = now_of(p);
    bury(p);
    if (p->draining) {
      drain(p);
    }
    serve(p, now);
    expire(p, now);
    weed(p, now);
    show_idle(p);
    if (was_asked(p) && p->idle) {
      ask_to_close(p->idle, GNIO_POOL_CLOSE_ROOM);
    }
    open_more(p, now);
  } while (p->again || p->dirty || p->dead);
  p->running = false;
  set_timer(p);
  if (!p->told_empty && !p->place_count
      && !gnio_counter_read(&p->counts.waiting)) {
    p->told_empty = true;
    if (p->config.on_empty) {
      p->config.on_empty(p->config.user); // The pool may be no more.
    }
  }
}

static void free_if_done(GNIO_Pool * p) {
  if (!gcu_loop_op_is_pending(&p->wake)
      && !gcu_loop_op_is_pending(&p->timer)) {
    p->alloc->free_fn(p->alloc->ctx, p);
  }
}

/* The loop is being destroyed, and this was the last it did for the pool. */
static void loop_is_over(GNIO_Pool * p) {
  GCU_MUTEX_LOCK(p->total->lock);
  p->loop_over = true;
  GCU_MUTEX_UNLOCK(p->total->lock);
  p->draining = true;
  turn(p);
}

static void on_wake(GCU_Loop_Op * op, void * user) {
  GNIO_Pool * p = user;
  if (p->destroyed) {
    free_if_done(p);
    return;
  }
  GCU_MUTEX_LOCK(p->total->lock);
  p->woken = false;
  GCU_MUTEX_UNLOCK(p->total->lock);
  if (op->result.status == GCU_LOOP_OK) {
    turn(p);
  } else {
    loop_is_over(p);
  }
}

static void on_timer(GCU_Loop_Op * op, void * user) {
  GNIO_Pool * p = user;
  if (p->destroyed) {
    free_if_done(p);
    return;
  }
  // Canceled by set_timer() it takes a turn, which sets it again.
  if (op->result.status == GCU_LOOP_OK || p->resetting) {
    p->resetting = false;
    turn(p);
  } else {
    loop_is_over(p);
  }
}

// ---- A pool -------------------------------------------------------------------------

void gnio_pool_config_default(GNIO_PoolConfig * config) {
  if (!config) {
    return;
  }
  memset(config, 0, sizeof *config);
  config->max_per_key = 6;
  config->idle_ms = 60000;
  config->life_ms = 30u * 60 * 1000;
}

GNIO_Result gnio_pool_create(const GNIO_PoolConfig * config,
    GNIO_Pool ** out_pool) {
  if (!out_pool) {
    return GNIO_ERR_INVALID;
  }
  *out_pool = NULL;
  if (!config || !config->total || !config->connect || !config->close
      || !config->max_per_key || !config->idle_ms || !config->life_ms) {
    return GNIO_ERR_INVALID;
  }
  const GNIO_Allocator * a =
      config->allocator ? config->allocator : gnio_allocator_default();
  GNIO_Pool * p = a->malloc_fn(a->ctx, sizeof *p);
  if (!p) {
    return GNIO_ERR_OOM;
  }
  memset(p, 0, sizeof *p);
  p->alloc = a;
  p->config = *config;
  p->told_empty = true;
  p->clock = config->clock ? config->clock : gnio_clock_system();
  p->total = config->total;
  gcu_loop_op_init(&p->wake, on_wake, p);
  gcu_loop_op_init(&p->timer, on_timer, p);
  GCU_MUTEX_LOCK(p->total->lock);
  p->next = p->total->pools;
  p->total->pools = p;
  GCU_MUTEX_UNLOCK(p->total->lock);
  *out_pool = p;
  return GNIO_OK;
}

GNIO_Result gnio_pool_destroy(GNIO_Pool * p) {
  if (!p) {
    return GNIO_OK;
  }
  if (p->running || p->place_count || p->dead
      || gnio_counter_read(&p->counts.waiting)) {
    return GNIO_ERR_REFUSED;
  }
  for (size_t i = 0; i < BUCKETS; i++) {
    while (p->buckets[i]) {
      key_free(p->buckets[i]);
    }
  }
  GNIO_PoolTotal * t = p->total;
  GCU_MUTEX_LOCK(t->lock);
  GNIO_Pool ** at = &t->pools;
  while (*at != p) {
    at = &(*at)->next;
  }
  *at = p->next;
  sate(t, p);
  if (t->asked == p) {
    t->asked = NULL;
  }
  balance(t);
  GCU_MUTEX_UNLOCK(t->lock);
  p->destroyed = true;
  if (gcu_loop_op_is_pending(&p->timer)) {
    (void)gcu_loop_timer_cancel(p->config.loop, &p->timer);
  }
  free_if_done(p);
  return GNIO_OK;
}

GNIO_Result gnio_pool_stats(const GNIO_Pool * p, GNIO_PoolStats * out) {
  if (!p || !out) {
    return GNIO_ERR_INVALID;
  }
  out->connecting = gnio_counter_read(&p->counts.connecting);
  out->open = gnio_counter_read(&p->counts.open);
  out->idle = gnio_counter_read(&p->counts.idle);
  out->waiting = gnio_counter_read(&p->counts.waiting);
  out->opened = gnio_counter_read(&p->counts.opened);
  out->failed = gnio_counter_read(&p->counts.failed);
  out->given = gnio_counter_read(&p->counts.given);
  out->reused = gnio_counter_read(&p->counts.reused);
  out->timed_out = gnio_counter_read(&p->counts.timed_out);
  out->canceled = gnio_counter_read(&p->counts.canceled);
  out->refused = gnio_counter_read(&p->counts.refused);
  for (size_t i = 0; i < GNIO_POOL_CLOSE_COUNT; i++) {
    out->closed[i] = gnio_counter_read(&p->counts.closed[i]);
  }
  return GNIO_OK;
}

GNIO_Result gnio_pool_close_idle(GNIO_Pool * p) {
  if (!p) {
    return GNIO_ERR_INVALID;
  }
  p->close_idle = true;
  return kick(p) ? GNIO_OK : GNIO_ERR_IO;
}

GNIO_Result gnio_pool_drain(GNIO_Pool * p) {
  if (!p) {
    return GNIO_ERR_INVALID;
  }
  p->draining = true;
  p->told_empty = false;
  return kick(p) ? GNIO_OK : GNIO_ERR_IO;
}

uint64_t gnio_pool_next_wakeup(GNIO_Pool * p) {
  if (!p || p->config.loop) {
    return GNIO_NEVER;
  }
  const uint64_t now = now_of(p);
  GCU_MUTEX_LOCK(p->total->lock);
  const bool woken = p->woken;
  GCU_MUTEX_UNLOCK(p->total->lock);
  return woken ? now : wakeup(p, now);
}

GNIO_Result gnio_pool_tick(GNIO_Pool * p) {
  if (!p || p->config.loop || p->running) {
    return GNIO_ERR_INVALID;
  }
  GCU_MUTEX_LOCK(p->total->lock);
  p->woken = false;
  GCU_MUTEX_UNLOCK(p->total->lock);
  turn(p);
  return GNIO_OK;
}

GNIO_Result gnio_pool_serve(GNIO_Pool * p) {
  if (!p) {
    return GNIO_ERR_INVALID;
  }
  if (p->running) {
    p->again = true;
  } else {
    turn(p); // the wake that is already posted finds nothing left
  }
  return GNIO_OK;
}

// ---- Waiting for a place -----------------------------------------------------------

GNIO_Result gnio_pool_acquire(GNIO_Pool * p, const GNIO_PoolTarget * target,
    uint64_t wait_ms, GNIO_PoolUse use, GNIO_PoolReadyFn fn, void * user,
    GNIO_PoolWait ** out_wait) {
  if (out_wait) {
    *out_wait = NULL;
  }
  if (!p || !target || !target->dial.scheme || !fn
      || (unsigned)use > GNIO_POOL_OPEN
      || (target->partition_len && !target->partition)) {
    return GNIO_ERR_INVALID;
  }
  if (p->draining) {
    return GNIO_ERR_REFUSED;
  }
  GCU_MUTEX_LOCK(p->total->lock);
  const bool full = p->total->waiting >= p->total->max_waiting;
  p->total->waiting += !full;
  GCU_MUTEX_UNLOCK(p->total->lock);
  if (full) {
    COUNT(p, refused);
    return GNIO_ERR_LIMIT;
  }
  GNIO_PoolWait * w = p->alloc->malloc_fn(p->alloc->ctx, sizeof *w);
  Key * k = w ? key_for(p, target) : NULL;
  if (!k) {
    if (w) {
      p->alloc->free_fn(p->alloc->ctx, w);
    }
    GCU_MUTEX_LOCK(p->total->lock);
    p->total->waiting--;
    GCU_MUTEX_UNLOCK(p->total->lock);
    return GNIO_ERR_OOM;
  }
  memset(w, 0, sizeof *w);
  w->key = k;
  w->fn = fn;
  w->user = user;
  w->wait_ms = wait_ms;
  w->use = use;
  w->deadline = later(now_of(p), wait_ms);
  w->prev = k->last_wait;
  if (k->last_wait) {
    k->last_wait->next = w;
  } else {
    k->waits = w;
  }
  k->last_wait = w;
  w->loose_prev = p->last_loose;
  if (p->last_loose) {
    p->last_loose->loose_next = w;
  } else {
    p->loose = w;
  }
  p->last_loose = w;
  COUNT(p, waiting);
  p->told_empty = false;
  soil(k);
  if (!kick(p)) {
    wait_unlink(w);
    p->alloc->free_fn(p->alloc->ctx, w);
    return GNIO_ERR_IO;
  }
  if (out_wait) {
    *out_wait = w;
  }
  return GNIO_OK;
}

GNIO_Result gnio_pool_cancel(GNIO_PoolWait * w) {
  if (!w || w->telling) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Pool * p = w->key->pool;
  COUNT(p, canceled);
  wait_unlink(w);
  p->alloc->free_fn(p->alloc->ctx, w);
  (void)kick(p);
  return GNIO_OK;
}

GNIO_PoolPlace * gnio_pool_wait_place(const GNIO_PoolWait * w) {
  return w && !w->telling ? w->place : NULL;
}

// ---- What the runtime says of a place ----------------------------------------------

GNIO_Result gnio_pool_opened(GNIO_PoolPlace * c, size_t room) {
  if (!c || c->state != CONNECTING) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Pool * p = c->pool;
  Key * k = c->key;
  c->state = OPEN;
  c->opened_ms = now_of(p);
  c->room = room;
  k->connecting--;
  if (room == 1) {
    k->single = true;
  } else if (room > 1) {
    k->single = false;
  }
  UNCOUNT(p, connecting);
  COUNT(p, open);
  COUNT(p, opened);
  if (c->wait) {
    loosen(c); // and it is the next in turn, unless an older one is loose
  }
  idle_leave(c);
  idle_join(c);
  soil(k);
  (void)kick(p);
  return GNIO_OK;
}

GNIO_Result gnio_pool_set_room(GNIO_PoolPlace * c, size_t room) {
  if (!c || (c->state != OPEN && c->state != CLOSING)) {
    return GNIO_ERR_INVALID;
  }
  c->room = room;
  if (room) {
    soil(c->key);
    (void)kick(c->pool);
  }
  return GNIO_OK;
}

GNIO_Result gnio_pool_release(GNIO_PoolPlace * c) {
  if (!c || c->state != OPEN || !c->used) {
    return GNIO_ERR_INVALID;
  }
  if (!--c->used) {
    idle_join(c);
    (void)kick(c->pool);
  }
  return GNIO_OK;
}

GNIO_Result gnio_pool_limit_idle(GNIO_PoolPlace * c, uint64_t idle_ms) {
  if (!c || c->state == DEAD) {
    return GNIO_ERR_INVALID;
  }
  if (idle_ms < c->pool->config.idle_ms) {
    c->idle_limit = idle_ms;
  } else {
    c->idle_limit = c->pool->config.idle_ms;
  }
  if (c->in_idle) {
    (void)kick(c->pool);
  }
  return GNIO_OK;
}

GNIO_Result gnio_pool_remove(GNIO_PoolPlace * c, GNIO_Result result) {
  if (!c || c->state == DEAD || result == GNIO_OK) {
    return GNIO_ERR_INVALID;
  }
  GNIO_Pool * p = c->pool;
  Key * k = c->key;
  const bool closing = c->state == CLOSING;
  if (c->state == CONNECTING) {
    UNCOUNT(p, connecting);
    COUNT(p, failed);
    k->connecting--;
  } else if (c->state == OPEN) {
    UNCOUNT(p, open);
  }
  idle_leave(c);
  c->state = DEAD;
  c->result = result;
  c->used = 0;
  c->room = 0;
  if (c->prev) {
    c->prev->next = c->next;
  } else {
    k->places = c->next;
  }
  if (c->next) {
    c->next->prev = c->prev;
  } else {
    k->last_place = c->prev;
  }
  k->count--;
  p->place_count--;
  c->key = NULL;
  c->prev = c->next = NULL;
  if (p->last_dead) {
    p->last_dead->next = c;
  } else {
    p->dead = c;
  }
  p->last_dead = c;
  soil(k);
  give_back(p, closing);
  (void)kick(p);
  return GNIO_OK;
}

GNIO_Result gnio_pool_place_set_data(GNIO_PoolPlace * c, void * data) {
  if (!c) {
    return GNIO_ERR_INVALID;
  }
  c->data = data;
  return GNIO_OK;
}

void * gnio_pool_place_data(const GNIO_PoolPlace * c) {
  return c ? c->data : NULL;
}

uint64_t gnio_pool_place_uses(const GNIO_PoolPlace * c) {
  return c ? c->uses : 0;
}

uint64_t gnio_pool_place_idle_ms(const GNIO_PoolPlace * c) {
  return c && c->in_idle ? now_of(c->pool) - c->idle_since : 0;
}
