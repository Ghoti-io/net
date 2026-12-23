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
 * SOCKS version 5, the client's half: RFC 1928, and the user name and password of RFC
 * 1929. Octets in, octets out; hop.c has the connection.
 */

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>

#include "hop_internal.h"

#include <string.h>

enum {
  METHOD, // which way to say who asks (section 3)
  WHO,    // whether that was enough (RFC 1929, section 2)
  REPLY,  // whether the place was reached (section 6)
  DONE
};

enum {
  NOBODY = 0x00,   // no authentication required
  PASSWORD = 0x02, // user name and password
  NO_METHOD = 0xFF // none of those offered
};

enum { IPV4 = 1, NAME = 3, IPV6 = 4 };

static void add(GNIO_Socks * s, const void * data, size_t len) {
  memcpy(s->say + s->say_len, data, len);
  s->say_len += len;
}

static void add_octet(GNIO_Socks * s, uint8_t octet) {
  s->say[s->say_len++] = octet;
}

void gnio_socks_begin(GNIO_Socks * s, const GNIO_RouteHop * hop,
    const char * host, uint16_t port) {
  memset(s, 0, sizeof *s);
  s->hop = hop;
  s->host = host;
  s->port = port;
  s->state = METHOD;
  add_octet(s, 5);
  add_octet(s, hop->username_len ? 2 : 1);
  add_octet(s, NOBODY);
  if (hop->username_len) {
    add_octet(s, PASSWORD);
  }
}

// Section 4. A name goes as a name: looking it up is the proxy's.
static void ask(GNIO_Socks * s) {
  GCU_Socket_Address a;
  add(s, "\x05\x01", 3); // version 5, CONNECT, reserved
  if (gcu_socket_address_parse(&a, s->host, s->port) == GCU_SOCKET_OK
      && (a.family == GCU_SOCKET_IPV4 || a.family == GCU_SOCKET_IPV6)) {
    const bool v4 = a.family == GCU_SOCKET_IPV4;
    add_octet(s, v4 ? IPV4 : IPV6);
    add(s, a.bytes, v4 ? 4 : 16);
  } else {
    const size_t len = strlen(s->host); // at most GNIO_NAME_MAX
    add_octet(s, NAME);
    add_octet(s, (uint8_t)len);
    add(s, s->host, len);
  }
  add_octet(s, (uint8_t)(s->port >> 8));
  add_octet(s, (uint8_t)s->port);
  s->state = REPLY;
}

// How long the answer is that is being read, as far as what is there says.
static size_t length_of(const GNIO_Socks * s) {
  if (s->state != REPLY) {
    return 2;
  }
  if (s->have < 5) {
    return 5; // with the first octet of the address, which may be its length
  }
  switch (s->in[3]) {
  case IPV4:
    return 4 + 4 + 2;
  case IPV6:
    return 4 + 16 + 2;
  default:
    return 4 + 1 + (size_t)s->in[4] + 2;
  }
}

static GNIO_HopStep method_chosen(GNIO_Socks * s) {
  if (s->in[0] != 5) {
    return GNIO_HOP_BROKEN;
  }
  const GNIO_RouteHop * h = s->hop;
  switch (s->in[1]) {
  case NOBODY:
    ask(s);
    return GNIO_HOP_MORE;
  case NO_METHOD:
    return GNIO_HOP_AUTH;
  case PASSWORD:
    if (!h->username_len) {
      return GNIO_HOP_BROKEN; // It was not offered.
    }
    add_octet(s, 1);
    add_octet(s, h->username_len);
    add(s, h->username, h->username_len);
    add_octet(s, h->password_len);
    add(s, h->password, h->password_len);
    s->state = WHO;
    return GNIO_HOP_MORE;
  default:
    return GNIO_HOP_BROKEN;
  }
}

// What can be told from the octets of the answer that are there.
static GNIO_HopStep judge(GNIO_Socks * s, bool whole) {
  if (s->state == METHOD) {
    return whole ? method_chosen(s) : GNIO_HOP_MORE;
  }
  if (s->state == WHO) {
    if (!whole) {
      return GNIO_HOP_MORE;
    }
    if (s->in[0] != 1) {
      return GNIO_HOP_BROKEN;
    }
    if (s->in[1] != 0) {
      return GNIO_HOP_AUTH;
    }
    ask(s);
    return GNIO_HOP_MORE;
  }
  if (s->have >= 1 && s->in[0] != 5) {
    return GNIO_HOP_BROKEN;
  }
  if (s->have >= 2 && s->in[1] != 0) {
    s->reply = s->in[1];
    return GNIO_HOP_REFUSED; // Some leave the rest out then.
  }
  if (s->have >= 4 && s->in[3] != IPV4 && s->in[3] != NAME
      && s->in[3] != IPV6) {
    return GNIO_HOP_BROKEN;
  }
  if (!whole) {
    return GNIO_HOP_MORE;
  }
  s->state = DONE; // The address it is bound to says nothing to a client.
  return GNIO_HOP_OPEN;
}

GNIO_HopStep gnio_socks_feed(
    GNIO_Socks * s, const uint8_t * data, size_t len, size_t * out_used) {
  size_t at = 0;
  GNIO_HopStep step = s->state == DONE ? GNIO_HOP_OPEN : GNIO_HOP_MORE;
  while (at < len && step == GNIO_HOP_MORE && !s->say_len) {
    s->in[s->have++] = data[at++];
    const bool whole = s->have == length_of(s);
    step = judge(s, whole);
    if (whole) {
      s->have = 0;
    }
  }
  *out_used = at;
  return step;
}
