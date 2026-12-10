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
 * Client keys and the per-key connection table. RFC 4291, section 2.5.5.2,
 * for the IPv4-mapped IPv6 address.
 */

#include <ghoti.io/net/macros.h>

#include "caps_internal.h"

#include <string.h>

struct GNIO_CapNode {
  GNIO_CapNode * left;
  GNIO_CapNode * right;
  unsigned level; // AA-tree level; a leaf is 1, NULL is 0
  uint64_t count;
  GNIO_ClientKey key;
};

static bool ipv4_mapped(const uint8_t b[16]) {
  static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
  return memcmp(b, prefix, sizeof prefix) == 0;
}

void gnio_client_key(const GCU_Socket_Address * a, GNIO_ClientKey * out) {
  memset(out, 0, sizeof *out);
  if (!a) {
    return;
  }
  if (a->family == GCU_SOCKET_IPV4) {
    out->b[0] = 4;
    memcpy(out->b + 1, a->bytes, 4);
  } else if (a->family == GCU_SOCKET_IPV6) {
    if (ipv4_mapped(a->bytes)) {
      out->b[0] = 4;
      memcpy(out->b + 1, a->bytes + 12, 4);
    } else {
      out->b[0] = 6;
      memcpy(out->b + 1, a->bytes, 8); // the /64
    }
  }
}

void gnio_cap_table_init(GNIO_CapTable * t, const GNIO_Allocator * alloc) {
  t->root = NULL;
  t->alloc = alloc ? alloc : gnio_allocator_default();
  t->keys = 0;
}

static int cmp(const GNIO_ClientKey * a, const GNIO_ClientKey * b) {
  return memcmp(a->b, b->b, GNIO_CLIENT_KEY_BYTES);
}

static unsigned level(const GNIO_CapNode * n) {
  return n ? n->level : 0;
}

/* The two AA-tree rotations: skew removes a left horizontal link, split a
 * pair of right horizontal links. */
static GNIO_CapNode * skew(GNIO_CapNode * n) {
  if (n && n->left && n->left->level == n->level) {
    GNIO_CapNode * l = n->left;
    n->left = l->right;
    l->right = n;
    return l;
  }
  return n;
}

static GNIO_CapNode * split(GNIO_CapNode * n) {
  if (n && n->right && n->right->right && n->right->right->level == n->level) {
    GNIO_CapNode * r = n->right;
    n->right = r->left;
    r->left = n;
    r->level++;
    return r;
  }
  return n;
}

static GNIO_CapNode * insert(GNIO_CapNode * n, GNIO_CapNode * fresh) {
  if (!n) {
    return fresh;
  }
  if (cmp(&fresh->key, &n->key) < 0) {
    n->left = insert(n->left, fresh);
  } else {
    n->right = insert(n->right, fresh);
  }
  return split(skew(n));
}

/* Remove the node with @p key from the subtree; *gone receives it. */
static GNIO_CapNode * remove_key(GNIO_CapNode * n, const GNIO_ClientKey * key,
    GNIO_CapNode ** gone) {
  if (!n) {
    return NULL;
  }
  int c = cmp(key, &n->key);
  if (c < 0) {
    n->left = remove_key(n->left, key, gone);
  } else if (c > 0) {
    n->right = remove_key(n->right, key, gone);
  } else if (!n->left && !n->right) {
    *gone = n;
    return NULL;
  } else if (!n->left) {
    // Take the successor's place: move its key and count here, and remove
    // the successor node instead, which is freed in this node's stead.
    GNIO_CapNode * s = n->right;
    while (s->left) {
      s = s->left;
    }
    GNIO_ClientKey k = s->key;
    uint64_t cnt = s->count;
    n->right = remove_key(n->right, &k, gone);
    n->key = k;
    n->count = cnt;
  } else {
    GNIO_CapNode * p = n->left;
    while (p->right) {
      p = p->right;
    }
    GNIO_ClientKey k = p->key;
    uint64_t cnt = p->count;
    n->left = remove_key(n->left, &k, gone);
    n->key = k;
    n->count = cnt;
  }
  // Rebalance on the way up.
  unsigned want = (level(n->left) < level(n->right) ? level(n->left)
                                                     : level(n->right)) + 1;
  if (want < n->level) {
    n->level = want;
    if (want < level(n->right)) {
      n->right->level = want;
    }
  }
  n = skew(n);
  n->right = skew(n->right);
  if (n->right) {
    n->right->right = skew(n->right->right);
  }
  n = split(n);
  n->right = split(n->right);
  return n;
}

static GNIO_CapNode * find(const GNIO_CapTable * t, const GNIO_ClientKey * key) {
  GNIO_CapNode * n = t->root;
  while (n) {
    int c = cmp(key, &n->key);
    if (c == 0) {
      return n;
    }
    n = c < 0 ? n->left : n->right;
  }
  return NULL;
}

GNIO_Result gnio_cap_table_take(GNIO_CapTable * t, const GNIO_ClientKey * key,
    uint64_t limit) {
  GNIO_CapNode * n = find(t, key);
  if (n) {
    if (n->count >= limit) {
      return GNIO_ERR_LIMIT;
    }
    n->count++;
    return GNIO_OK;
  }
  if (limit == 0) {
    return GNIO_ERR_LIMIT;
  }
  n = t->alloc->malloc_fn(t->alloc->ctx, sizeof *n);
  if (!n) {
    return GNIO_ERR_OOM;
  }
  memset(n, 0, sizeof *n);
  n->level = 1;
  n->count = 1;
  n->key = *key;
  t->root = insert(t->root, n);
  t->keys++;
  return GNIO_OK;
}

void gnio_cap_table_give(GNIO_CapTable * t, const GNIO_ClientKey * key) {
  GNIO_CapNode * n = find(t, key);
  if (!n || n->count == 0) {
    return;
  }
  if (--n->count > 0) {
    return;
  }
  GNIO_CapNode * gone = NULL;
  t->root = remove_key(t->root, key, &gone);
  if (gone) {
    t->alloc->free_fn(t->alloc->ctx, gone);
    t->keys--;
  }
}

uint64_t gnio_cap_table_count(const GNIO_CapTable * t,
    const GNIO_ClientKey * key) {
  const GNIO_CapNode * n = find(t, key);
  return n ? n->count : 0;
}

/* Checks the subtree; counts its nodes into *nodes. lo and hi bound its
 * keys (NULL: unbounded). */
static bool valid(const GNIO_CapNode * n, const GNIO_ClientKey * lo,
    const GNIO_ClientKey * hi, size_t * nodes) {
  if (!n) {
    return true;
  }
  ++*nodes;
  if (n->count == 0 || (lo && cmp(&n->key, lo) <= 0)
      || (hi && cmp(&n->key, hi) >= 0)) {
    return false;
  }
  if (!n->left && !n->right && n->level != 1) {
    return false;
  }
  if (level(n->left) + 1 != n->level) {
    return false;
  }
  if (level(n->right) != n->level && level(n->right) + 1 != n->level) {
    return false;
  }
  if (n->right && level(n->right->right) == n->level) {
    return false;
  }
  return valid(n->left, lo, &n->key, nodes)
      && valid(n->right, &n->key, hi, nodes);
}

bool gnio_cap_table_valid(const GNIO_CapTable * t) {
  size_t nodes = 0;
  return valid(t->root, NULL, NULL, &nodes) && nodes == t->keys;
}

static void free_all(const GNIO_Allocator * a, GNIO_CapNode * n) {
  while (n) {
    free_all(a, n->left);
    GNIO_CapNode * r = n->right;
    a->free_fn(a->ctx, n);
    n = r;
  }
}

void gnio_cap_table_clear(GNIO_CapTable * t) {
  free_all(t->alloc, t->root);
  t->root = NULL;
  t->keys = 0;
}
