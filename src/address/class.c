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
 * What class an address is in, and whether a rule lets a connection go there
 * (address.h). An address that carries another is judged as the one it carries.
 * The rest is looked up in special.inc, which is written from IANA's registries.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/address.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/** Addresses that begin with the same bits, and their class; 0 is public. */
typedef struct SpecialBlock {
  uint8_t prefix[16];
  unsigned bits;
  unsigned cls;
} SpecialBlock;

#include "special.inc"

static bool has_prefix(const uint8_t * a, const SpecialBlock * block) {
  const unsigned whole = block->bits / 8;
  const unsigned rest = block->bits % 8;
  return memcmp(a, block->prefix, whole) == 0 &&
      (rest == 0 || ((a[whole] ^ block->prefix[whole]) >> (8 - rest)) == 0);
}

// The class of the narrowest block that holds an address: the tables have the
// longest prefix first. An address in no block is public.
static unsigned class_in(const SpecialBlock * blocks, size_t count,
    const uint8_t * a) {
  for (size_t i = 0; i < count; i++) {
    if (has_prefix(a, &blocks[i])) {
      return blocks[i].cls;
    }
  }
  return 0;
}

static unsigned classify_v4(const uint8_t * a) {
  return class_in(SPECIAL_V4, sizeof SPECIAL_V4 / sizeof *SPECIAL_V4, a);
}

static bool all_zero(const uint8_t * a, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (a[i] != 0) {
      return false;
    }
  }
  return true;
}

static unsigned classify_v6(const uint8_t * a) {
  // ::ffff:a.b.c.d, the IPv4-mapped form: the address it carries.
  if (all_zero(a, 10) && a[10] == 0xff && a[11] == 0xff) {
    return classify_v4(a + 12);
  }
  // ::ffff:0:a.b.c.d, the IPv4-translated form (RFC 2765, RFC 6145): the
  // address it carries.
  if (all_zero(a, 8) && a[8] == 0xff && a[9] == 0xff && a[10] == 0 &&
      a[11] == 0) {
    return classify_v4(a + 12);
  }
  // ::a.b.c.d, the deprecated IPv4-compatible form, is not routable as
  // anything: what it carries if that is special, reserved if it is not. The
  // unspecified address and loopback have this form and are neither.
  if (all_zero(a, 12) && !(all_zero(a + 12, 3) && a[15] <= 1)) {
    const unsigned c = classify_v4(a + 12);
    return c ? c : GNIO_ADDRESS_RESERVED;
  }
  // 64:ff9b::/96, NAT64 (RFC 6052): the address it carries.
  if (a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xff && a[3] == 0x9b &&
      all_zero(a + 4, 8)) {
    return classify_v4(a + 12);
  }
  // 2002::/16, 6to4: the address in bits 16 to 47.
  if (a[0] == 0x20 && a[1] == 0x02) {
    return classify_v4(a + 2);
  }
  return class_in(SPECIAL_V6, sizeof SPECIAL_V6 / sizeof *SPECIAL_V6, a);
}

unsigned gnio_address_classify(const GCU_Socket_Address * address) {
  if (address && address->family == GCU_SOCKET_IPV4) {
    return classify_v4(address->bytes);
  }
  if (address && address->family == GCU_SOCKET_IPV6) {
    return classify_v6(address->bytes);
  }
  return GNIO_ADDRESS_RESERVED;
}

bool gnio_address_allowed(const GNIO_AddressRule * rule,
    const GCU_Socket_Address * address) {
  // What is not an address is not one to connect to, whatever the rule.
  if (!address
      || (address->family != GCU_SOCKET_IPV4
          && address->family != GCU_SOCKET_IPV6)) {
    return false;
  }
  unsigned allow = rule ? rule->allow : 0;
  return (gnio_address_classify(address) & ~allow) == 0;
}
