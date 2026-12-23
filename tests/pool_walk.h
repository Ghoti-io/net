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
 * A walk over two pools that share a total, driven by octets, against a model of what
 * the pools may do (poolwalk::walk()). The unit tests give it random octets, and
 * fuzz_net_pool gives it a fuzzer's. A promise that is not kept is told to `broken`:
 *
 *   total passed          more places than the total allows
 *   total miscounted      the total counts another number than there are
 *   key cap passed        more places for one target than a pool may have
 *   given without room    a place given that can take no more uses
 *   given too old         a place given past its life
 *   given to another      a place of another target given
 *   given while closing   a place given that is closing or gone
 *   out of turn           a wait served before an older one for the same target
 *   told twice            a wait or a place told of after its last callback
 *   not new               a used place given to a wait for a new one
 *   new kept waiting      a wait for a new place beside an idle one for its target
 *   closed in use         a place asked to close that someone uses
 *   left waiting          a wait with room for its connection and none begun
 *   idle kept             a wait that only the total holds up, beside an idle place
 *   not empty             a pool that says it is empty and has something
 *   not drained           a drained pool that does not say so, or cannot be destroyed
 *   memory kept           something allocated and not freed
 */

#ifndef GHOTI_IO_GNIO_TESTS_POOL_WALK_H
#define GHOTI_IO_GNIO_TESTS_POOL_WALK_H

#include <ghoti.io/net/net.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <list>
#include <vector>

namespace poolwalk {

using Broken = void (*)(const char * invariant);

constexpr size_t kTotal = 4;
constexpr size_t kPerKey = 2;
constexpr size_t kTargets = 5;
constexpr uint64_t kLife = 5000;
constexpr uint64_t kIdle = 700;

inline GNIO_PoolTarget target(size_t i) {
  GNIO_PoolTarget t;
  std::memset(&t, 0, sizeof t);
  t.dial.scheme = "http";
  t.dial.port = i == 1 ? 81 : 80;
  std::strcpy(t.dial.host, i == 2 ? "b.test" : "a.test");
  if (i >= 3) {
    t.partition = i == 3 ? "x" : "y";
    t.partition_len = 1;
  }
  return t;
}

struct Counting {
  GNIO_Allocator a;
  size_t live = 0;
  Counting() {
    a = *gnio_allocator_default();
    a.ctx = this;
    a.malloc_fn = [](void * c, size_t n) -> void * {
      void * p = std::malloc(n ? n : 1);
      static_cast<Counting *>(c)->live += p != nullptr;
      return p;
    };
    a.free_fn = [](void * c, void * p) {
      static_cast<Counting *>(c)->live -= p != nullptr;
      std::free(p);
    };
  }
};

struct Walk;
struct Side;

struct Place {
  Side * side;
  GNIO_PoolPlace * place;
  size_t target;
  enum { Connecting, Open, Closing, Gone } state = Connecting;
  size_t used = 0;
  size_t room = 0;
  size_t uses = 0;
  uint64_t opened = 0;
};

struct Wait {
  Side * side;
  GNIO_PoolWait * wait = nullptr;
  size_t target;
  bool fresh = false;
  bool over = false;
};

struct Side {
  Walk * walk;
  GNIO_Pool * pool = nullptr;
  std::list<Place> places; // those whose `gone` has not come
  std::list<Wait> waits;   // those not over, the oldest first
  std::list<Wait> old;
  bool draining = false;
  bool drained = false;
};

struct Walk {
  Broken broken;
  Counting memory;
  GNIO_VirtualClock * clock = nullptr;
  GNIO_PoolTotal * total = nullptr;
  Side sides[2];
  uint64_t held_back;
  unsigned refuse = 0; // the next connects that begin nothing
  unsigned at_once = 0; // the next closes that end inside the callback

  uint64_t now() const {
    return gnio_clock_monotonic_ms(gnio_virtual_clock_clock(clock));
  }

  size_t alive() const {
    size_t n = 0;
    for (const Side & s : sides) {
      for (const Place & p : s.places) {
        n += p.state != Place::Gone;
      }
    }
    return n;
  }

  static size_t count(const Side & s, size_t target) {
    size_t n = 0;
    for (const Place & p : s.places) {
      n += p.state != Place::Gone && p.target == target;
    }
    return n;
  }

  static GNIO_Result connect(void * user, GNIO_PoolPlace * place,
      const GNIO_PoolTarget * t, void *) {
    Side * s = static_cast<Side *>(user);
    Walk * w = s->walk;
    size_t i = 0;
    for (; i < kTargets; i++) {
      const GNIO_PoolTarget other = target(i);
      if (gnio_pool_key_equal(&other.dial, &t->dial)
          && other.partition_len == t->partition_len
          && (!t->partition_len
              || !std::memcmp(other.partition, t->partition, t->partition_len))) {
        break;
      }
    }
    if (i == kTargets) {
      w->broken("given to another");
      return GNIO_ERR_INTERNAL;
    }
    s->places.push_back(Place{s, place, i});
    (void)gnio_pool_place_set_data(place, &s->places.back());
    if (w->alive() > kTotal) {
      w->broken("total passed");
    }
    if (count(*s, i) > kPerKey) {
      w->broken("key cap passed");
    }
    if (w->refuse) {
      w->refuse--;
      s->places.back().state = Place::Gone;
      return GNIO_ERR_LIMIT;
    }
    return GNIO_OK;
  }

  static void close(void * user, GNIO_PoolPlace * place, GNIO_PoolClose) {
    Side * s = static_cast<Side *>(user);
    Place * p = static_cast<Place *>(gnio_pool_place_data(place));
    if (p->used) {
      s->walk->broken("closed in use");
    }
    if (p->state == Place::Closing || p->state == Place::Gone) {
      s->walk->broken("told twice");
    }
    p->state = Place::Closing;
    if (s->walk->at_once) {
      s->walk->at_once--;
      s->walk->remove(*p);
    }
  }

  static void gone(void * user, GNIO_PoolPlace * place) {
    Side * s = static_cast<Side *>(user);
    Place * p = static_cast<Place *>(gnio_pool_place_data(place));
    if (p->state != Place::Gone) {
      s->walk->broken("told twice");
    }
    s->places.remove_if([p](const Place & x) { return &x == p; });
  }

  static void on_empty(void * user) {
    Side * s = static_cast<Side *>(user);
    if (!s->places.empty() || !s->waits.empty()) {
      s->walk->broken("not empty");
    }
    s->drained = s->draining;
  }

  static void ready(void * user, GNIO_PoolWait *, GNIO_PoolOutcome outcome,
      GNIO_PoolPlace * place, GNIO_Result) {
    Wait * w = static_cast<Wait *>(user);
    Side * s = w->side;
    Walk * walk = s->walk;
    if (w->over) {
      walk->broken("told twice");
      return;
    }
    if (outcome == GNIO_POOL_READY) {
      Place * p = static_cast<Place *>(gnio_pool_place_data(place));
      if (p->state != Place::Open) {
        walk->broken("given while closing");
      }
      if (p->target != w->target) {
        walk->broken("given to another");
      }
      if (!p->room) {
        walk->broken("given without room");
      }
      if (walk->now() - p->opened >= kLife) {
        walk->broken("given too old");
      }
      for (const Wait & x : s->waits) {
        if (x.target == w->target && (!x.fresh || &x == w || !p->uses)) {
          if (&x != w) {
            walk->broken("out of turn");
          }
          break;
        }
      }
      if (w->fresh && p->uses) {
        walk->broken("not new");
      }
      p->room--;
      p->used++;
      p->uses++;
    }
    end(*w);
  }

  // Keep it where a second outcome would find it.
  static void end(Wait & w) {
    Side * s = w.side;
    w.over = true;
    for (auto i = s->waits.begin(); i != s->waits.end(); ++i) {
      if (&*i == &w) {
        s->old.splice(s->old.end(), s->waits, i);
        return;
      }
    }
  }

  void remove(Place & p) {
    p.state = Place::Gone;
    p.used = 0;
    if (gnio_pool_remove(p.place, GNIO_ERR_IO) != GNIO_OK) {
      broken("told twice");
    }
  }

  explicit Walk(Broken b, uint64_t hold) : broken(b), held_back(hold) {
    (void)gnio_virtual_clock_create(nullptr, 1000, 0, &clock);
    (void)gnio_pool_total_create(&memory.a, kTotal, 12, &total);
    for (Side & s : sides) {
      s.walk = this;
      GNIO_PoolConfig c;
      gnio_pool_config_default(&c);
      c.allocator = &memory.a;
      c.clock = gnio_virtual_clock_clock(clock);
      c.total = total;
      c.max_per_key = kPerKey;
      c.idle_ms = kIdle;
      c.life_ms = kLife;
      c.connect = connect;
      c.close = close;
      c.gone = gone;
      c.on_empty = on_empty;
      c.user = &s;
      if (gnio_pool_create(&c, &s.pool) != GNIO_OK) {
        broken("not drained");
      }
    }
  }

  // Do everything that is due.
  void settle() {
    for (int round = 0; round < 1000; round++) {
      bool moved = false;
      for (Side & s : sides) {
        if (s.pool && gnio_pool_next_wakeup(s.pool) <= now()) {
          (void)gnio_pool_tick(s.pool);
          moved = true;
        }
      }
      if (!moved) {
        return;
      }
    }
    broken("left waiting"); // it never comes to rest
  }

  void check() {
    if (gnio_pool_total_connections(total) != alive()) {
      broken("total miscounted");
    }
    size_t leaving = 0;
    bool idle = false;
    for (const Side & s : sides) {
      for (const Place & p : s.places) {
        leaving += p.state == Place::Closing;
        bool wanted = false;
        for (const Wait & w : s.waits) {
          wanted = wanted || gnio_pool_wait_place(w.wait) == p.place;
        }
        idle = idle || (p.state == Place::Open && !p.used)
            || (p.state == Place::Connecting && !wanted);
      }
    }
    for (Side & s : sides) {
      bool connecting[kTargets] = {};
      for (const Place & p : s.places) {
        connecting[p.target] =
            connecting[p.target] || p.state == Place::Connecting;
      }
      for (const Wait & w : s.waits) {
        bool spare = false;
        bool going = false;
        for (const Place & p : s.places) {
          spare = spare
              || (p.target == w.target && p.state == Place::Open && !p.used);
          going = going || (p.target == w.target && p.state == Place::Closing);
        }
        if (w.fresh && !gnio_pool_wait_place(w.wait)
            && count(s, w.target) >= kPerKey && spare && !going) {
          broken("new kept waiting");
        }
        if (gnio_pool_wait_place(w.wait) || count(s, w.target) >= kPerKey
            || (held_back && connecting[w.target])) {
          continue;
        }
        if (alive() < kTotal) {
          broken("left waiting");
        }
        if (idle && !leaving) {
          broken("idle kept");
        }
      }
    }
  }

  template <class List, class Want>
  static auto * pick(List & list, uint8_t which, Want want) {
    size_t n = 0;
    for (auto & x : list) {
      n += want(x);
    }
    size_t i = n ? which % n : 0;
    for (auto & x : list) {
      if (want(x) && i-- == 0) {
        return &x;
      }
    }
    return static_cast<typename List::value_type *>(nullptr);
  }

  void step(uint8_t op, uint8_t arg) {
    Side & s = sides[op & 1];
    if (!s.pool) {
      return;
    }
    switch ((op >> 1) % 12) {
      case 0:
      case 1:
      case 2: {
        GNIO_PoolTarget t = target(arg % kTargets);
        t.hold_back_ms = held_back;
        s.waits.push_back(Wait{&s, nullptr, arg % kTargets});
        Wait & w = s.waits.back();
        w.fresh = (op >> 1) % 12 == 2;
        const GNIO_Result r = gnio_pool_acquire(s.pool, &t,
            arg & 0x80 ? GNIO_NEVER : 50u * (arg >> 4),
            w.fresh ? GNIO_POOL_NEW : GNIO_POOL_ANY, ready, &w, &w.wait);
        if (r != GNIO_OK) {
          s.waits.pop_back();
        }
        break;
      }
      case 3:
      case 4: {
        Place * p = pick(s.places, arg,
            [](const Place & x) { return x.state == Place::Connecting; });
        if (p) {
          p->state = Place::Open;
          p->room = arg & 0x40 ? 3 : arg & 0x20 ? 0 : 1;
          p->opened = now();
          (void)gnio_pool_opened(p->place, p->room);
        }
        break;
      }
      case 5: {
        Place * p = pick(s.places, arg,
            [](const Place & x) { return x.state != Place::Gone; });
        if (p) {
          remove(*p);
        }
        break;
      }
      case 6:
      case 7: {
        Place * p =
            pick(s.places, arg, [](const Place & x) { return x.used > 0; });
        if (p) {
          p->used--;
          if (arg & 0x80 || !p->room) {
            p->room++;
            (void)gnio_pool_set_room(p->place, p->room);
          }
          (void)gnio_pool_release(p->place);
        }
        break;
      }
      case 8: {
        Wait * w = pick(s.waits, arg, [](const Wait &) { return true; });
        if (w) {
          GNIO_PoolWait * h = w->wait;
          end(*w);
          (void)gnio_pool_cancel(h);
        }
        break;
      }
      case 9:
        (void)gnio_virtual_clock_advance(clock, arg * 5u);
        break;
      case 10:
        refuse = arg & 1;
        at_once = arg >> 6;
        break;
      default:
        if (arg < 8) {
          s.draining = true;
          (void)gnio_pool_drain(s.pool);
        } else if (arg < 64) {
          (void)gnio_pool_close_idle(s.pool);
        } else {
          Place * p = pick(s.places, arg,
              [](const Place & x) { return x.state == Place::Open; });
          if (p) {
            (void)gnio_pool_limit_idle(p->place, arg);
          }
        }
        break;
    }
  }

  void finish() {
    refuse = 0;
    for (Side & s : sides) {
      s.draining = true;
      (void)gnio_pool_drain(s.pool);
    }
    settle();
    for (Side & s : sides) {
      std::vector<Place *> left;
      for (Place & p : s.places) {
        left.push_back(&p);
      }
      for (Place * p : left) {
        remove(*p);
      }
    }
    settle();
    for (Side & s : sides) {
      if (!s.drained || gnio_pool_destroy(s.pool) != GNIO_OK) {
        broken("not drained");
      }
      s.pool = nullptr;
    }
    if (gnio_pool_total_destroy(total) != GNIO_OK) {
      broken("not drained");
    }
    gnio_virtual_clock_destroy(clock);
    if (memory.live) {
      broken("memory kept");
    }
  }
};

inline void walk(const uint8_t * data, size_t size, Broken broken) {
  Walk w(broken, size && data[0] & 1 ? 300 : 0);
  for (size_t i = 1; i + 1 < size; i += 2) {
    w.step(data[i], data[i + 1]);
    // Several things may happen in one turn of a loop.
    if (!(data[i] & 0x80)) {
      w.settle();
      w.check();
    }
  }
  w.settle();
  w.check();
  w.finish();
}

} // namespace poolwalk

#endif // GHOTI_IO_GNIO_TESTS_POOL_WALK_H
