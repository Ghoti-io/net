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

/* ---- Version 1, decided byte by byte ------------------------------------ */

/*
 * Section 2.1 recommends aborting "as soon as possible", and the parser
 * promises a refusal at the first byte that differs: so each field is
 * checked as it arrives, for whether what has come so far can still begin a
 * valid field, and checked whole when its terminator arrives.
 */

/* Whether s[0..n) can begin a port: 0 to 65535, no leading zero. */
static bool port_viable(const uint8_t * s, size_t n) {
  if (n > 5 || (n > 1 && s[0] == '0')) {
    return false;
  }
  unsigned long v = 0;
  for (size_t i = 0; i < n; i++) {
    if (!is_digit(s[i])) {
      return false;
    }
    v = v * 10 + (unsigned long)(s[i] - '0');
  }
  return v <= 65535;
}

/* Whether s[0..n) can begin a dotted-quad IPv4 address. */
static bool ipv4_viable(const uint8_t * s, size_t n) {
  unsigned dots = 0;
  size_t part = 0; // digits in the current part
  unsigned v = 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] == '.') {
      if (part == 0 || ++dots > 3) {
        return false;
      }
      part = 0;
      v = 0;
      continue;
    }
    if (!is_digit(s[i]) || (part == 1 && v == 0)) {
      return false; // not a digit, or a digit after a leading zero
    }
    v = v * 10 + (unsigned)(s[i] - '0');
    if (++part > 3 || v > 255) {
      return false;
    }
  }
  return true;
}

/*
 * Whether s[0..n) can begin an IPv6 address in a text form of RFC 4291,
 * section 2.2: hexadecimal groups of at most four digits, at most one "::",
 * at most eight groups (seven with the "::", which stands for at least one),
 * and an IPv4 address only as the last 32 bits.
 */
static bool ipv6_viable(const uint8_t * s, size_t n) {
  unsigned groups = 0; // groups ended by a colon
  bool gap = false;
  size_t cur = 0;      // characters of the group being read
  size_t cur_at = 0;
  for (size_t i = 0; i < n; i++) {
    uint8_t c = s[i];
    if (c == ':') {
      if (cur == 0) {
        // A colon with no group before it: only as the second of "::".
        if (i == 0) {
          continue; // a leading colon: must be followed by another
        }
        if (s[i - 1] != ':' || gap || (i >= 2 && s[i - 2] == ':')) {
          return false; // a lone colon, a second "::", or ":::"
        }
        gap = true;
        if (groups > 7) {
          return false;
        }
        continue;
      }
      groups++;
      cur = 0;
      if (groups + (gap ? 1u : 0u) > 7) {
        return false; // no room for another group after this colon
      }
      continue;
    }
    if (i == 1 && s[0] == ':') {
      return false; // ":x"
    }
    if (c == '.') {
      // The rest is an IPv4 address, in place of the last two groups, and
      // nothing follows it: six groups before it, or at most five and "::".
      if (cur == 0 || (gap ? groups > 5 : groups != 6)) {
        return false;
      }
      return ipv4_viable(s + cur_at, n - cur_at);
    }
    if (hex_value(c) < 0) {
      return false;
    }
    if (cur == 0) {
      cur_at = i;
    }
    if (++cur > 4) {
      return false;
    }
    if (groups + 1 + (gap ? 1u : 0u) > 8) {
      return false;
    }
  }
  return true;
}

/* The protocol names a version 1 line may carry. */
static const char * const V1_PROTOS[] = {"TCP4", "TCP6", "UNKNOWN"};

/* Whether s[0..n) begins one of the protocol names. */
static bool proto_viable(const uint8_t * s, size_t n) {
  for (size_t k = 0; k < sizeof V1_PROTOS / sizeof V1_PROTOS[0]; k++) {
    size_t len = strlen(V1_PROTOS[k]);
    if (n <= len && memcmp(s, V1_PROTOS[k], n) == 0) {
      return true;
    }
  }
  return false;
}

static bool is_proto(const uint8_t * s, size_t n, const char * name) {
  return n == strlen(name) && memcmp(s, name, n) == 0;
}

/* Bytes ran out at @p i before the line could be decided: wait for more,
 * or refuse once the 107 bytes a line may take are all in. */
static GNIO_Result v1_short(size_t len) {
  return len >= GNIO_PROXY_V1_MAX ? GNIO_ERR_FORMAT : NEED_MORE;
}

/* The CRLF at @p i ends the line: the next byte must be the LF, within the
 * 107 bytes. */
static GNIO_Result v1_crlf(const uint8_t * d, size_t len, size_t limit,
    size_t i) {
  if (i + 1 >= limit) {
    return v1_short(len);
  }
  return d[i + 1] == '\n' ? GNIO_OK : GNIO_ERR_FORMAT;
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
  size_t i = SIG1_LEN;
  if (len <= i) {
    return NEED_MORE;
  }
  // The protocol name.
  size_t start = i;
  while (i < limit && d[i] != ' ' && d[i] != '\r') {
    if (!proto_viable(d + start, i - start + 1)) {
      return GNIO_ERR_FORMAT;
    }
    i++;
  }
  if (i == limit) {
    return v1_short(len);
  }
  const uint8_t * proto = d + start;
  size_t proto_len = i - start;
  GNIO_ProxyHeader h;
  memset(&h, 0, sizeof h);
  h.version = 1;
  if (is_proto(proto, proto_len, "UNKNOWN")) {
    // The rest of the line, if any, after one space, is ignored.
    if (d[i] == ' ') {
      for (i++; i < limit; i++) {
        if (d[i] == '\r' && i + 1 < limit && d[i + 1] == '\n') {
          break;
        }
      }
      if (i >= limit) {
        return v1_short(len);
      }
    }
    GNIO_Result r = v1_crlf(d, len, limit, i);
    if (r != GNIO_OK) {
      return r;
    }
    h.local = true;
    *out = h;
    *out_used = i + 2;
    return GNIO_OK;
  }
  bool v6 = is_proto(proto, proto_len, "TCP6");
  if ((!v6 && !is_proto(proto, proto_len, "TCP4")) || d[i] != ' ') {
    return GNIO_ERR_FORMAT;
  }
  i++;
  // Two addresses and two ports, one space between each, then the CRLF.
  const uint8_t * f[4];
  size_t fl[4];
  for (int k = 0; k < 4; k++) {
    start = i;
    while (i < limit && d[i] != ' ' && d[i] != '\r') {
      size_t n = i - start + 1;
      bool ok = k >= 2 ? port_viable(d + start, n)
          : v6         ? ipv6_viable(d + start, n)
                       : ipv4_viable(d + start, n);
      if (!ok) {
        return GNIO_ERR_FORMAT;
      }
      i++;
    }
    if (i == limit) {
      return v1_short(len);
    }
    f[k] = d + start;
    fl[k] = i - start;
    if (fl[k] == 0 || d[i] != (k == 3 ? '\r' : ' ')) {
      return GNIO_ERR_FORMAT;
    }
    // The field is whole: checked whole, so that one too short (an IPv4
    // address of three parts) is refused at its terminator.
    bool whole = k >= 2 ? port_viable(f[k], fl[k])
        : v6            ? ipv6_text(f[k], fl[k], (uint8_t[16]){0})
                        : ipv4_text(f[k], fl[k], (uint8_t[4]){0});
    if (!whole) {
      return GNIO_ERR_FORMAT;
    }
    if (k < 3) {
      i++;
    }
  }
  GNIO_Result r = v1_crlf(d, len, limit, i);
  if (r != GNIO_OK) {
    return r;
  }
  unsigned long sport = 0;
  unsigned long dport = 0;
  (void)decimal(f[2], fl[2], 5, 65535, &sport);
  (void)decimal(f[3], fl[3], 5, 65535, &dport);
  if (v6) {
    uint8_t a[16];
    uint8_t b[16];
    (void)ipv6_text(f[0], fl[0], a);
    (void)ipv6_text(f[1], fl[1], b);
    (void)gcu_socket_address_ipv6(&h.source, a, 0, (uint16_t)sport);
    (void)gcu_socket_address_ipv6(&h.destination, b, 0, (uint16_t)dport);
  } else {
    uint8_t a[4];
    uint8_t b[4];
    (void)ipv4_text(f[0], fl[0], a);
    (void)ipv4_text(f[1], fl[1], b);
    (void)gcu_socket_address_ipv4(&h.source, a, (uint16_t)sport);
    (void)gcu_socket_address_ipv4(&h.destination, b, (uint16_t)dport);
  }
  *out = h;
  *out_used = i + 2;
  return GNIO_OK;
}

/* ---- Version 2 ----------------------------------------------------------- */

static uint16_t be16(const uint8_t * p) {
  return (uint16_t)((p[0] << 8) | p[1]);
}

/*
 * The type-length-value fields after an address block, section 2.2:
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
  bool proxy = command == PP2_CMD_PROXY;
  // The address block a defined family carries (section 2.2's union):
  // nothing for UNSPEC, 12, 36 or 216 bytes; the fields follow it.
  bool family_defined = family <= PP2_FAM_UNIX;
  size_t block = family == PP2_FAM_INET ? 12
      : family == PP2_FAM_INET6         ? 36
      : family == PP2_FAM_UNIX          ? 216
                                        : 0;
  // A family and transport the specification lists: the length must hold
  // the addresses, decided at the length, before the block arrives.
  bool listed = proxy && family != PP2_FAM_UNSPEC && proto != PP2_PROTO_UNSPEC;
  if (listed && alen < block) {
    return GNIO_ERR_FORMAT;
  }
  size_t total = 16 + alen;
  if (len < total) {
    return NEED_MORE;
  }
  GNIO_ProxyHeader h;
  memset(&h, 0, sizeof h);
  h.version = 2;
  h.local = true;
  if (listed || (proxy && family == PP2_FAM_UNSPEC)) {
    // The fields after the block are the header's own, and must each fit.
    // An UNSPEC family has no address block, so what follows the fixed
    // part can only be fields; one whose bytes are not is refused, which
    // section 2.2 leaves to the receiver for an UNSPEC family.
    GNIO_Result r = tlvs(d, 16 + block, total);
    if (r != GNIO_OK) {
      return r;
    }
  } else if (family_defined && alen >= block) {
    // LOCAL, whose block is discarded "including the family which is
    // ignored", or PROXY with an unspecified transport, whose address
    // block's form section 2.2 does not give. Fields found where the
    // family's block ends (right after the fixed part for UNSPEC, which has
    // no block) are still the header's: a CRC32c among them is verified
    // (section 2.2.3: the receiver MUST), and a wrong one refuses the
    // connection. Bytes that do not read as fields hold none that can be
    // found, and are discarded with the block.
    if (tlvs(d, 16 + block, total) == GNIO_ERR_CORRUPT) {
      return GNIO_ERR_CORRUPT;
    }
  }
  if (listed && proto == PP2_PROTO_STREAM && family == PP2_FAM_INET) {
    const uint8_t * a = d + 16;
    (void)gcu_socket_address_ipv4(&h.source, a, be16(a + 8));
    (void)gcu_socket_address_ipv4(&h.destination, a + 4, be16(a + 10));
    h.local = false;
  } else if (listed && proto == PP2_PROTO_STREAM && family == PP2_FAM_INET6) {
    const uint8_t * a = d + 16;
    (void)gcu_socket_address_ipv6(&h.source, a, 0, be16(a + 32));
    (void)gcu_socket_address_ipv6(&h.destination, a + 16, 0, be16(a + 34));
    h.local = false;
  }
  // UDP and Unix sockets: a receiver "falls back to the UNSPEC mode for the
  // valid combinations ... that it does not support"; the connection's own
  // endpoints stand.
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
