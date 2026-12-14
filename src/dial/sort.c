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
 * Destination address selection, RFC 6724 section 6. The default policy
 * table of section 2.1, and each rule in its order. A rule that needs the
 * source address decides nothing when the source is not known.
 */

#include <ghoti.io/net/macros.h>

#include "sort_internal.h"

#include <string.h>

/* The address as sixteen bytes, IPv4 as ::ffff:a.b.c.d (section 3.2). */
static void as_v6(const GCU_Socket_Address * a, uint8_t out[16]) {
  if (a->family == GCU_SOCKET_IPV4) {
    memset(out, 0, 10);
    out[10] = 0xff;
    out[11] = 0xff;
    memcpy(out + 12, a->bytes, 4);
  } else {
    memcpy(out, a->bytes, 16);
  }
}

/* The number of leading bits two sixteen-byte addresses share. */
static unsigned common_bits(const uint8_t * a, const uint8_t * b) {
  unsigned n = 0;
  for (size_t i = 0; i < 16; i++) {
    uint8_t x = (uint8_t)(a[i] ^ b[i]);
    if (!x) {
      n += 8;
      continue;
    }
    while (!(x & 0x80)) {
      n++;
      x = (uint8_t)(x << 1);
    }
    break;
  }
  return n;
}

/* RFC 6724, section 2.1: the default policy table. */
static const struct {
  uint8_t prefix[16];
  uint8_t bits;
  uint8_t precedence;
  uint8_t label;
} POLICY[] = {
  {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 128, 50, 0},
  {{0}, 0, 40, 1},
  {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}, 96, 35, 4},
  {{0x20, 0x02}, 16, 30, 2},
  {{0x20, 0x01, 0, 0}, 32, 5, 5},
  {{0xfc}, 7, 3, 13},
  {{0}, 96, 1, 3},
  {{0xfe, 0xc0}, 10, 1, 11},
  {{0x3f, 0xfe}, 16, 1, 12},
};

void gnio_dial_policy(const GCU_Socket_Address * a, unsigned * precedence,
    unsigned * label) {
  uint8_t v[16];
  as_v6(a, v);
  size_t best = 0;
  int best_bits = -1;
  for (size_t i = 0; i < sizeof POLICY / sizeof POLICY[0]; i++) {
    if (common_bits(v, POLICY[i].prefix) >= POLICY[i].bits
        && (int)POLICY[i].bits > best_bits) {
      best = i;
      best_bits = POLICY[i].bits;
    }
  }
  *precedence = POLICY[best].precedence;
  *label = POLICY[best].label;
}

unsigned gnio_dial_scope(const GCU_Socket_Address * a) {
  const uint8_t * b = a->bytes;
  if (a->family == GCU_SOCKET_IPV4) {
    // Section 3.2: loopback and 169.254/16 are link-local, the rest global.
    if (b[0] == 127 || (b[0] == 169 && b[1] == 254)) {
      return 0x2;
    }
    return 0xe;
  }
  if (b[0] == 0xff) {
    return b[1] & 0x0f;
  }
  static const uint8_t loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 1};
  // Section 3.4: the loopback address is link-local.
  if ((b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || !memcmp(b, loopback, 16)) {
    return 0x2;
  }
  if (b[0] == 0xfe && (b[1] & 0xc0) == 0xc0) {
    return 0x5;
  }
  return 0xe;
}

/* The source can be asked about. */
static bool has_source(const GNIO_SortEntry * e) {
  return e->source.known && e->source.available;
}

/* -1 when only `a` has the property, 1 when only `b`, else 0. */
static int prefer(bool a, bool b) {
  return a == b ? 0 : a ? -1 : 1;
}

/* Rule 9's length: the shared prefix, up to the source's subnet prefix
 * (section 2.2). An IPv6 subnet whose length is not told is a /64 (RFC 4291,
 * section 2.5.1); an IPv4 one has no such default, and then says nothing. */
static int matching_prefix(const GNIO_SortEntry * e) {
  uint8_t d[16];
  uint8_t s[16];
  as_v6(&e->destination, d);
  as_v6(&e->source.address, s);
  unsigned n = common_bits(d, s);
  unsigned limit = e->source.prefix_length;
  if (e->destination.family == GCU_SOCKET_IPV4) {
    if (!limit) {
      return -1;
    }
    n -= n > 96 ? 96 : n;
  } else if (!limit) {
    limit = 64;
  }
  return (int)(n < limit ? n : limit);
}

int gnio_dial_compare(const GNIO_SortEntry * a, const GNIO_SortEntry * b) {
  int r;
  // Rule 1: avoid unusable destinations.
  r = prefer(!(a->source.known && !a->source.available),
      !(b->source.known && !b->source.available));
  if (r) {
    return r;
  }
  bool sources = has_source(a) && has_source(b);
  unsigned prec_a;
  unsigned label_a;
  unsigned prec_b;
  unsigned label_b;
  gnio_dial_policy(&a->destination, &prec_a, &label_a);
  gnio_dial_policy(&b->destination, &prec_b, &label_b);
  if (sources) {
    // Rule 2: prefer matching scope.
    r = prefer(
        gnio_dial_scope(&a->destination) == gnio_dial_scope(&a->source.address),
        gnio_dial_scope(&b->destination)
            == gnio_dial_scope(&b->source.address));
    if (r) {
      return r;
    }
    // Rule 3: avoid deprecated addresses.
    r = prefer(!a->source.deprecated, !b->source.deprecated);
    if (r) {
      return r;
    }
    // Rule 4: prefer home addresses. One that is both home and care-of
    // beats one that is not; one that is only home beats one only care-of.
    r = prefer(a->source.home && a->source.care_of,
        b->source.home && b->source.care_of);
    if (r) {
      return r;
    }
    if (a->source.home && !a->source.care_of && b->source.care_of
        && !b->source.home) {
      return -1;
    }
    if (b->source.home && !b->source.care_of && a->source.care_of
        && !a->source.home) {
      return 1;
    }
    // Rule 5: prefer matching label.
    unsigned sp;
    unsigned sl_a;
    unsigned sl_b;
    gnio_dial_policy(&a->source.address, &sp, &sl_a);
    gnio_dial_policy(&b->source.address, &sp, &sl_b);
    r = prefer(sl_a == label_a, sl_b == label_b);
    if (r) {
      return r;
    }
  }
  // Rule 6: prefer higher precedence.
  if (prec_a != prec_b) {
    return prec_a > prec_b ? -1 : 1;
  }
  if (sources) {
    // Rule 7: prefer native transport.
    r = prefer(!a->source.encapsulated, !b->source.encapsulated);
    if (r) {
      return r;
    }
  }
  // Rule 8: prefer smaller scope.
  unsigned scope_a = gnio_dial_scope(&a->destination);
  unsigned scope_b = gnio_dial_scope(&b->destination);
  if (scope_a != scope_b) {
    return scope_a < scope_b ? -1 : 1;
  }
  // Rule 9: use the longest matching prefix, within one family.
  if (sources && a->destination.family == b->destination.family) {
    int la = matching_prefix(a);
    int lb = matching_prefix(b);
    if (la >= 0 && lb >= 0 && la != lb) {
      return la > lb ? -1 : 1;
    }
  }
  return 0;
}

void gnio_dial_sort(const GNIO_SortEntry * entries, uint16_t * order,
    size_t count) {
  // Rule 10 is the insertion's stability over the order given. Insertion
  // rather than qsort: the rules that apply to one family only do not make a
  // total order, and the result must not depend on the platform's sort.
  for (size_t i = 1; i < count; i++) {
    uint16_t x = order[i];
    size_t j = i;
    while (j > 0) {
      const GNIO_SortEntry * p = &entries[order[j - 1]];
      int r = gnio_dial_compare(&entries[x], p);
      if (r > 0 || (r == 0 && entries[x].order > p->order)) {
        break;
      }
      order[j] = order[j - 1];
      j--;
    }
    order[j] = x;
  }
}
