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
 * An address prefix's text, and the text of an address inside other formats.
 *
 * RFC 4291, sections 2.2 (the text forms of an IPv6 address) and 2.3 (a
 * prefix's, which is written as an IPv4 one is). The system's reader is not
 * used: which spellings it takes differs from one to the next.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/server.h>

#include <stdint.h>
#include <string.h>

#include "address_internal.h"

static int hex_value(uint8_t c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

bool gnio_decimal(const uint8_t * s, size_t n, unsigned max_digits,
    unsigned long max, unsigned long * out) {
  if (n == 0 || n > max_digits || (n > 1 && s[0] == '0')) {
    return false;
  }
  unsigned long v = 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') {
      return false;
    }
    v = v * 10 + (unsigned long)(s[i] - '0');
  }
  if (v > max) {
    return false;
  }
  *out = v;
  return true;
}

bool gnio_ipv4_text(const uint8_t * s, size_t n, uint8_t out[4]) {
  size_t start = 0;
  for (int part = 0; part < 4; part++) {
    size_t end = start;
    while (end < n && s[end] != '.') {
      end++;
    }
    if ((part < 3) != (end < n)) {
      return false; // too few dots, or a fourth one
    }
    unsigned long v = 0;
    if (!gnio_decimal(s + start, end - start, 3, 255, &v)) {
      return false;
    }
    out[part] = (uint8_t)v;
    start = end + 1;
  }
  return true;
}

bool gnio_ipv6_text(const uint8_t * s, size_t n, uint8_t out[16]) {
  uint16_t groups[8];
  int count = 0;
  int gap = -1; // where "::" stands, in groups
  size_t i = 0;
  if (n >= 2 && s[0] == ':' && s[1] == ':') {
    gap = 0;
    i = 2;
    if (i == n) {
      memset(out, 0, 16);
      return true;
    }
  } else if (n >= 1 && s[0] == ':') {
    return false; // a lone leading colon
  }
  for (;;) {
    // One group, or a trailing dotted quad.
    size_t start = i;
    while (i < n && s[i] != ':' && s[i] != '.') {
      i++;
    }
    if (i < n && s[i] == '.') {
      // The rest is an IPv4 address in the last 32 bits.
      if (count > 6) {
        return false;
      }
      uint8_t v4[4];
      if (!gnio_ipv4_text(s + start, n - start, v4)) {
        return false;
      }
      groups[count++] = (uint16_t)((v4[0] << 8) | v4[1]);
      groups[count++] = (uint16_t)((v4[2] << 8) | v4[3]);
      break;
    }
    size_t len = i - start;
    if (len == 0 || len > 4 || count == 8) {
      return false;
    }
    unsigned v = 0;
    for (size_t k = start; k < i; k++) {
      int h = hex_value(s[k]);
      if (h < 0) {
        return false;
      }
      v = (v << 4) | (unsigned)h;
    }
    groups[count++] = (uint16_t)v;
    if (i == n) {
      break;
    }
    // s[i] is ':'.
    i++;
    if (i < n && s[i] == ':') {
      if (gap >= 0) {
        return false; // a second "::"
      }
      gap = count;
      i++;
      if (i == n) {
        break;
      }
    } else if (i == n) {
      return false; // a lone trailing colon
    }
  }
  if (gap < 0 ? count != 8 : count > 7) {
    return false;
  }
  int fill = 8 - count;
  int g = 0;
  for (int k = 0; k < count; k++) {
    if (k == gap) {
      for (int z = 0; z < fill; z++) {
        out[2 * g] = 0;
        out[2 * g + 1] = 0;
        g++;
      }
    }
    out[2 * g] = (uint8_t)(groups[k] >> 8);
    out[2 * g + 1] = (uint8_t)groups[k];
    g++;
  }
  if (gap == count) {
    for (int z = 0; z < fill; z++) {
      out[2 * g] = 0;
      out[2 * g + 1] = 0;
      g++;
    }
  }
  return true;
}

/* Whether the bits of @p bytes past the first @p bits, up to @p width, are
 * all zero. */
static bool rest_is_zero(const uint8_t * bytes, unsigned bits, unsigned width) {
  for (unsigned i = bits; i < width; i++) {
    if (bytes[i / 8] & (0x80u >> (i % 8))) {
      return false;
    }
  }
  return true;
}

GNIO_Result gnio_prefix_parse(const char * text, size_t length,
    GNIO_AddressPrefix * out_prefix) {
  static const uint8_t MAPPED[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
  if (!text || !out_prefix) {
    return GNIO_ERR_INVALID;
  }
  const char * slash = length ? memchr(text, '/', length) : NULL;
  if (!slash) {
    return GNIO_ERR_FORMAT; // one address, or a network whose length is lost?
  }
  const uint8_t * s = (const uint8_t *)text;
  size_t n = (size_t)(slash - text);
  uint8_t bytes[16] = {0};
  bool v4 = gnio_ipv4_text(s, n, bytes);
  if (!v4 && !gnio_ipv6_text(s, n, bytes)) {
    return GNIO_ERR_FORMAT;
  }
  unsigned width = v4 ? 32 : 128;
  unsigned long bits = 0;
  if (!gnio_decimal(s + n + 1, length - n - 1, 3, width, &bits)
      || !rest_is_zero(bytes, (unsigned)bits, width)
      || (!v4 && bits >= 96 && memcmp(bytes, MAPPED, sizeof MAPPED) == 0)) {
    return GNIO_ERR_FORMAT;
  }
  GNIO_AddressPrefix p;
  memset(&p, 0, sizeof p);
  p.bits = (unsigned)bits;
  GCU_Socket_Result r = v4 ? gcu_socket_address_ipv4(&p.address, bytes, 0)
                           : gcu_socket_address_ipv6(&p.address, bytes, 0, 0);
  if (r != GCU_SOCKET_OK) {
    return GNIO_ERR_INTERNAL; // neither argument is NULL
  }
  *out_prefix = p;
  return GNIO_OK;
}
