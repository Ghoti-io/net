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
 * @file address.h
 *
 * What an address is, for deciding where a connection may go: on the public
 * internet, or one of the classes that are not. A program that connects to a
 * name or an address somebody else chose (a URL in a certificate, a webhook, a
 * redirect) can be made to reach its own machine, its private network, or the
 * service that hands out its cloud credentials. The name cannot be judged,
 * since it resolves to whatever the resolver says when it is dialed, and an
 * address has more than one spelling. So the address is judged, after the name
 * is resolved and before a connection is made: gnio_resolver_judged()
 * (resolve.h) does that for a dialer.
 */

#ifndef GHOTI_IO_GNIO_ADDRESS_H
#define GHOTI_IO_GNIO_ADDRESS_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief The classes of address that are not public.
 *
 * An address is in one class at most; a public address is in none. An address
 * that carries another (an IPv4-mapped or IPv4-translated IPv6 address, NAT64,
 * 6to4) is in the class of the one it carries. A network that translates with a
 * NAT64 prefix of its own (RFC 6052 section 2.2) cannot be told from any other:
 * such an address is judged by its prefix alone.
 */
typedef enum GNIO_AddressClass {
  GNIO_ADDRESS_UNSPECIFIED = 1u << 0, ///< 0.0.0.0/8 and `::`.
  GNIO_ADDRESS_LOOPBACK = 1u << 1,    ///< 127.0.0.0/8 and `::1`.
  GNIO_ADDRESS_LINK_LOCAL = 1u << 2,  ///< 169.254.0.0/16 and fe80::/10.
  /** RFC 1918, 100.64.0.0/10, fc00::/7, 64:ff9b:1::/48 and the deprecated
   *  site-local addresses. */
  GNIO_ADDRESS_PRIVATE = 1u << 3,
  /** A cloud's metadata service (169.254.169.254 and its kin). */
  GNIO_ADDRESS_METADATA = 1u << 4,
  /** 224.0.0.0/4, the limited broadcast address and ff00::/8. */
  GNIO_ADDRESS_MULTICAST = 1u << 5,
  /** Every other block that IANA's registries of special-purpose addresses do
   *  not call globally reachable: 240.0.0.0/4, 192.0.0.0/24, 192.88.99.0/24,
   *  the documentation and benchmarking ranges, 100::/64, 100:0:0:1::/64,
   *  5f00::/16, Teredo, and what of 2001::/23 is not assigned to a public use.
   *  Also the anycast addresses for port mapping, TURN and service registration
   *  (192.0.0.9, 192.0.0.10, 2001:1::1 to 2001:1::3): IANA calls them
   *  reachable, and what answers is a server of the caller's own network. */
  GNIO_ADDRESS_RESERVED = 1u << 6,
  GNIO_ADDRESS_ALL = 0x7fu            ///< Every class above.
} GNIO_AddressClass;

/**
 * @brief Where a connection may go.
 *
 * The zero value allows public addresses only. Each bit of `allow` lets a
 * connection go to the addresses of that class too. ::GNIO_ADDRESS_METADATA is
 * a class of its own, so allowing link-local or private addresses does not
 * allow it.
 */
typedef struct GNIO_AddressRule {
  unsigned allow; ///< ::GNIO_AddressClass bits, besides public addresses.
} GNIO_AddressRule;

/**
 * @brief The class of an address. Its port and zone are not looked at.
 *
 * @param address The address.
 * @return A ::GNIO_AddressClass bit, or 0 for a public address. NULL, and an
 *         address of neither family, is ::GNIO_ADDRESS_RESERVED.
 */
GNIO_API unsigned gnio_address_classify(const GCU_Socket_Address * address);

/**
 * @brief Whether a rule lets a connection go to an address.
 *
 * @param rule The rule; NULL is a zero one, which allows public addresses.
 * @param address The address. NULL, and an address of neither family, is
 *        refused whatever the rule.
 * @return Whether the address is public or of a class the rule allows.
 */
GNIO_API bool gnio_address_allowed(const GNIO_AddressRule * rule,
    const GCU_Socket_Address * address);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_ADDRESS_H
