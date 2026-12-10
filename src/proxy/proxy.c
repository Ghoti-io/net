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
 * The PROXY protocol header, versions 1 and 2.
 *
 * HAProxy's `proxy-protocol.txt` (served with HAProxy 3.0): section 2.1
 * (version 1), 2.2 (version 2) and 2.2.1 to 2.2.8 (the type-length-value
 * fields). RFC 4291, section 2.2, for the text forms of an IPv6 address;
 * RFC 4960, appendix B, for the CRC32c.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/proxy.h>
#include <string.h>

/* The version 2 signature, section 2.2. */
static const uint8_t SIG2[12] = {
  0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
};

/* The version 1 prefix: "PROXY" and exactly one space. */
static const char SIG1[] = "PROXY ";
#define SIG1_LEN 6

#define PP2_CMD_LOCAL 0x0
#define PP2_CMD_PROXY 0x1
#define PP2_FAM_UNSPEC 0x0
#define PP2_FAM_INET 0x1
#define PP2_FAM_INET6 0x2
#define PP2_FAM_UNIX 0x3
#define PP2_PROTO_UNSPEC 0x0
#define PP2_PROTO_STREAM 0x1
#define PP2_PROTO_DGRAM 0x2
#define PP2_TYPE_CRC32C 0x03
#define PP2_TYPE_UNIQUE_ID 0x05
#define PP2_UNIQUE_ID_MAX 128

/* Internal only: the bytes so far are a valid start and no header yet. */
#define NEED_MORE ((GNIO_Result)-1)

/*
 * CRC32c (Castagnoli), RFC 4960 appendix B: the reflected polynomial
 * 0x82F63B78, the register started at all ones and complemented at the end.
 * Bit at a time: a header is small, and a table would be 1 KiB of data for
 * nothing measurable.
 */
static uint32_t crc32c_update(uint32_t crc, const uint8_t * p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int k = 0; k < 8; k++) {
      crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
  }
  return crc;
}

static const uint8_t ZEROS[4] = {0, 0, 0, 0};

/* ---- Version 1 text fields -------------------------------------------- */

static bool is_digit(uint8_t c) {
  return c >= '0' && c <= '9';
}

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

/*
 * A decimal number of at most @p max_digits digits, no leading zero unless it
 * is "0" alone, at most @p max. Section 2.1: "Heading zeroes are not
 * permitted in front of numbers in order to avoid any possible confusion with
 * octal numbers."
 */
static bool decimal(const uint8_t * s, size_t n, unsigned max_digits,
    unsigned long max, unsigned long * out) {
  if (n == 0 || n > max_digits || (n > 1 && s[0] == '0')) {
    return false;
  }
  unsigned long v = 0;
  for (size_t i = 0; i < n; i++) {
    if (!is_digit(s[i])) {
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

/* Exactly four decimal parts in [0, 255], one dot between each. */
static bool ipv4_text(const uint8_t * s, size_t n, uint8_t out[4]) {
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
    if (!decimal(s + start, end - start, 3, 255, &v)) {
      return false;
    }
    out[part] = (uint8_t)v;
    start = end + 1;
  }
  return true;
}

/*
 * RFC 4291, section 2.2: eight groups of one to four hexadecimal digits, one
 * "::" standing for one or more groups of zeros, and the last 32 bits
 * optionally as a dotted-quad IPv4 address. No zone, no brackets.
 */
static bool ipv6_text(const uint8_t * s, size_t n, uint8_t out[16]) {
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
      if (!ipv4_text(s + start, n - start, v4)) {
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

/* The next field of a version 1 line: up to the next space or the end. */
static bool field(const uint8_t * line, size_t n, size_t * pos,
    const uint8_t ** out, size_t * out_len, bool last) {
  size_t start = *pos;
  size_t i = start;
  while (i < n && line[i] != ' ') {
    i++;
  }
  if (i == start || (last ? i != n : i == n)) {
    return false;
  }
  *out = line + start;
  *out_len = i - start;
  *pos = last ? i : i + 1;
  return true;
}

static GNIO_Result parse_v1(const uint8_t * d, size_t len,
    GNIO_ProxyHeader * out, size_t * out_used) {
  size_t probe = len < SIG1_LEN ? len : SIG1_LEN;
  if (memcmp(d, SIG1, probe) != 0) {
    return GNIO_ERR_FORMAT;
  }
  // The line ends at the first CRLF, which must end within the first 107
  // bytes; a CR or an LF alone ends nothing.
  size_t limit = len < GNIO_PROXY_V1_MAX ? len : GNIO_PROXY_V1_MAX;
  size_t cr = SIZE_MAX;
  for (size_t i = 0; i + 1 < limit; i++) {
    if (d[i] == '\r' && d[i + 1] == '\n') {
      cr = i;
      break;
    }
  }
  if (cr == SIZE_MAX) {
    return len >= GNIO_PROXY_V1_MAX ? GNIO_ERR_FORMAT : NEED_MORE;
  }
  if (cr < SIG1_LEN) {
    return GNIO_ERR_FORMAT;
  }
  const uint8_t * line = d + SIG1_LEN;
  size_t n = cr - SIG1_LEN;
  GNIO_ProxyHeader h;
  memset(&h, 0, sizeof h);
  h.version = 1;
  // "UNKNOWN": the rest of the line, if any, after one space, is ignored.
  if (n >= 7 && memcmp(line, "UNKNOWN", 7) == 0 && (n == 7 || line[7] == ' ')) {
    h.local = true;
    *out = h;
    *out_used = cr + 2;
    return GNIO_OK;
  }
  size_t pos = 0;
  const uint8_t * f[5];
  size_t fl[5];
  const uint8_t * proto;
  size_t proto_len;
  if (!field(line, n, &pos, &proto, &proto_len, false)) {
    return GNIO_ERR_FORMAT;
  }
  bool v6;
  if (proto_len == 4 && memcmp(proto, "TCP4", 4) == 0) {
    v6 = false;
  } else if (proto_len == 4 && memcmp(proto, "TCP6", 4) == 0) {
    v6 = true;
  } else {
    return GNIO_ERR_FORMAT;
  }
  for (int k = 0; k < 4; k++) {
    if (!field(line, n, &pos, &f[k], &fl[k], k == 3)) {
      return GNIO_ERR_FORMAT;
    }
  }
  unsigned long sport = 0;
  unsigned long dport = 0;
  if (!decimal(f[2], fl[2], 5, 65535, &sport)
      || !decimal(f[3], fl[3], 5, 65535, &dport)) {
    return GNIO_ERR_FORMAT;
  }
  if (v6) {
    uint8_t a[16];
    uint8_t b[16];
    if (!ipv6_text(f[0], fl[0], a) || !ipv6_text(f[1], fl[1], b)) {
      return GNIO_ERR_FORMAT;
    }
    (void)gcu_socket_address_ipv6(&h.source, a, 0, (uint16_t)sport);
    (void)gcu_socket_address_ipv6(&h.destination, b, 0, (uint16_t)dport);
  } else {
    uint8_t a[4];
    uint8_t b[4];
    if (!ipv4_text(f[0], fl[0], a) || !ipv4_text(f[1], fl[1], b)) {
      return GNIO_ERR_FORMAT;
    }
    (void)gcu_socket_address_ipv4(&h.source, a, (uint16_t)sport);
    (void)gcu_socket_address_ipv4(&h.destination, b, (uint16_t)dport);
  }
  *out = h;
  *out_used = cr + 2;
  return GNIO_OK;
}

/* ---- Version 2 ----------------------------------------------------------- */

static uint16_t be16(const uint8_t * p) {
  return (uint16_t)((p[0] << 8) | p[1]);
}

/*
 * The type-length-value fields after a known address block, section 2.2:
 * each must fit; a CRC32c field is checked (section 2.2.3), a unique ID is
 * bounded (section 2.2.5), and the rest are skipped.
 */
static GNIO_Result tlvs(const uint8_t * d, size_t at, size_t end) {
  size_t crc_at = SIZE_MAX;
  while (at < end) {
    if (end - at < 3) {
      return GNIO_ERR_FORMAT;
    }
    uint8_t type = d[at];
    size_t tlen = be16(d + at + 1);
    if (tlen > end - at - 3) {
      return GNIO_ERR_FORMAT;
    }
    if (type == PP2_TYPE_CRC32C) {
      if (tlen != 4 || crc_at != SIZE_MAX) {
        return GNIO_ERR_FORMAT;
      }
      crc_at = at + 3;
    } else if (type == PP2_TYPE_UNIQUE_ID && tlen > PP2_UNIQUE_ID_MAX) {
      return GNIO_ERR_FORMAT;
    }
    at += 3 + tlen;
  }
  if (crc_at != SIZE_MAX) {
    // The CRC32c of the whole header with the field's value taken as zeros,
    // a number in network byte order like every other in the header.
    uint32_t crc = 0xFFFFFFFFu;
    crc = crc32c_update(crc, d, crc_at);
    crc = crc32c_update(crc, ZEROS, 4);
    crc = crc32c_update(crc, d + crc_at + 4, end - crc_at - 4);
    crc ^= 0xFFFFFFFFu;
    uint32_t got = ((uint32_t)d[crc_at] << 24) | ((uint32_t)d[crc_at + 1] << 16)
        | ((uint32_t)d[crc_at + 2] << 8) | (uint32_t)d[crc_at + 3];
    if (crc != got) {
      return GNIO_ERR_CORRUPT;
    }
  }
  return GNIO_OK;
}

static GNIO_Result parse_v2(const uint8_t * d, size_t len,
    GNIO_ProxyHeader * out, size_t * out_used) {
  size_t probe = len < sizeof SIG2 ? len : sizeof SIG2;
  if (memcmp(d, SIG2, probe) != 0) {
    return GNIO_ERR_FORMAT;
  }
  if (len < 13) {
    return NEED_MORE;
  }
  unsigned version = d[12] >> 4;
  unsigned command = d[12] & 0x0Fu;
  if (version != 2 || (command != PP2_CMD_LOCAL && command != PP2_CMD_PROXY)) {
    return GNIO_ERR_FORMAT;
  }
  if (len < 14) {
    return NEED_MORE;
  }
  unsigned family = d[13] >> 4;
  unsigned proto = d[13] & 0x0Fu;
  // LOCAL discards the block, "including the family which is ignored".
  if (command == PP2_CMD_PROXY
      && (family > PP2_FAM_UNIX || proto > PP2_PROTO_DGRAM)) {
    return GNIO_ERR_FORMAT;
  }
  if (len < 16) {
    return NEED_MORE;
  }
  size_t alen = be16(d + 14);
  // The address block a known family and transport need, or 0 when the
  // block is to be skipped whole.
  size_t block = 0;
  bool known = false;
  if (command == PP2_CMD_PROXY && family != PP2_FAM_UNSPEC
      && proto != PP2_PROTO_UNSPEC) {
    known = true;
    block = family == PP2_FAM_INET ? 12 : family == PP2_FAM_INET6 ? 36 : 216;
    if (alen < block) {
      return GNIO_ERR_FORMAT; // decided at the length, before the block
    }
  }
  size_t total = 16 + alen;
  if (len < total) {
    return NEED_MORE;
  }
  GNIO_ProxyHeader h;
  memset(&h, 0, sizeof h);
  h.version = 2;
  h.local = true;
  if (known) {
    GNIO_Result r = tlvs(d, 16 + block, total);
    if (r != GNIO_OK) {
      return r;
    }
    if (proto == PP2_PROTO_STREAM && family == PP2_FAM_INET) {
      const uint8_t * a = d + 16;
      (void)gcu_socket_address_ipv4(&h.source, a, be16(a + 8));
      (void)gcu_socket_address_ipv4(&h.destination, a + 4, be16(a + 10));
      h.local = false;
    } else if (proto == PP2_PROTO_STREAM && family == PP2_FAM_INET6) {
      const uint8_t * a = d + 16;
      (void)gcu_socket_address_ipv6(&h.source, a, 0, be16(a + 32));
      (void)gcu_socket_address_ipv6(&h.destination, a + 16, 0, be16(a + 34));
      h.local = false;
    }
    // UDP and Unix sockets: a receiver "falls back to the UNSPEC mode for
    // the valid combinations ... that it does not support"; the connection's
    // own endpoints stand.
  }
  *out = h;
  *out_used = total;
  return GNIO_OK;
}

GNIO_Result gnio_proxy_parse(const uint8_t * data, size_t len,
    GNIO_ProxyHeader * out_header, size_t * out_used) {
  if (!out_header || !out_used || (!data && len > 0)) {
    return GNIO_ERR_INVALID;
  }
  *out_used = 0;
  if (len == 0) {
    return GNIO_OK;
  }
  GNIO_Result r;
  if (data[0] == SIG1[0]) {
    r = parse_v1(data, len, out_header, out_used);
  } else if (data[0] == SIG2[0]) {
    r = parse_v2(data, len, out_header, out_used);
  } else {
    // Not a header, and never taken for a connection without one.
    r = GNIO_ERR_FORMAT;
  }
  if (r == NEED_MORE) {
    *out_used = 0;
    return GNIO_OK;
  }
  return r;
}
