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
 * @file core.h
 *
 * Result codes, the limits and timeouts, and the version this build reports.
 */

#ifndef GHOTI_IO_GNIO_CORE_H
#define GHOTI_IO_GNIO_CORE_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/socket.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief An address prefix: `bits` leading bits of `address` (its port is
 *        ignored).
 *
 * An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`), which is how a dual-stack
 * listener sees an IPv4 client, is its IPv4 address here. An IPv4 prefix
 * matches it, and an IPv6 one never does, `::/0` included. A prefix of mapped
 * addresses alone (`::ffff:192.0.2.0` with 120 bits) is likewise the IPv4
 * prefix (`192.0.2.0` with 24) and matches what that does.
 */
typedef struct GNIO_AddressPrefix {
  GCU_Socket_Address address; ///< The family and the leading bits.
  unsigned bits;              ///< 0 to 32 for IPv4, 0 to 128 for IPv6.
} GNIO_AddressPrefix;

/**
 * @brief Result of an operation.
 *
 * Zero is success. ::GNIO_RESULT_COUNT closes the enum so that a test can
 * check the string table is complete. The first nine are the vocabulary the
 * Ghoti.io libraries share, in their order, so a value means the same thing in
 * each of them. The last two are the shared vocabulary's optional pair, in the
 * order and with the numbers they have wherever a Ghoti.io library uses them,
 * so the same name means the same number across the suite. A code this
 * library comes to need later is added before ::GNIO_RESULT_COUNT, so the
 * values here keep their numbers.
 */
typedef enum {
  GNIO_OK = 0,          ///< Operation succeeded.
  GNIO_ERR_IO,          ///< A read, a write or an operating-system call failed.
  GNIO_ERR_FORMAT,      ///< The input is not in a format this library handles.
  GNIO_ERR_UNSUPPORTED, ///< A feature this library does not implement.
  GNIO_ERR_LIMIT,       ///< A limit was exceeded; nothing is truncated instead.
  GNIO_ERR_CORRUPT,     ///< The format is right and the bytes are wrong.
  GNIO_ERR_OOM,         ///< The allocator returned NULL.
  GNIO_ERR_INVALID,     ///< A caller-supplied argument is wrong.
  GNIO_ERR_INTERNAL,    ///< The library's own invariant failed; a bug.
  /**
   * Well-formed work the library declines to start: a dial with a dialer
   * that is stopping or at its cap, a connection of a server that is
   * stopping, over a cap, or with the memory budget nearly spent. Nothing was attempted, and the same call may succeed later or
   * elsewhere. `documentation/design.md`, under *Results*, says which calls
   * return it.
   */
  GNIO_ERR_REFUSED,
  /**
   * The operation was withdrawn before it finished, by its caller or by the
   * object it was waiting on going away: a lookup canceled, a socket handed
   * to an event loop that stopped before taking it. It is not a failure of
   * the operation itself, and a caller that canceled must not treat it as
   * one. `documentation/design.md`, under *Results*, says which calls return
   * it.
   */
  GNIO_ERR_CANCELLED,
  GNIO_RESULT_COUNT     ///< Number of result codes; not itself one.
} GNIO_Result;

/**
 * @brief Convert a result code to a human-readable string.
 *
 * @param result The result code, including a value outside the enum.
 * @return A static description, never NULL; it must not be freed. Every code
 *         has its own, and a value outside the enum is "Unknown error".
 */
GNIO_API const char * gnio_result_string(GNIO_Result result);

/**
 * @brief Caps on what a peer, or many peers, can make the library hold.
 *
 * Every field is a `uint64_t` (a count or a number of bytes) so that the
 * struct has no padding and one test can see that gnio_limits_default() sets
 * every field. Each default and its reason is in `documentation/design.md`,
 * under *Limits and timeouts*. The mechanism that reads a field (a listener,
 * TLS, a dialer) is named on it; a connection made on its own reads only its
 * own two, the holding buffer and the output bound.
 */
typedef struct {
  /** Connections open at once, in total (read by the listener). 10,000. */
  uint64_t max_connections;
  /**
   * Connections open at once from one client address: an IPv4-mapped IPv6
   * address counts as its IPv4 address, and IPv6 is keyed per /64 (read by
   * the listener). 256.
   */
  uint64_t max_connections_per_address;
  /**
   * Connections open at once from one trusted proxy whose clients are named
   * only per request, inside the protocol (read by the listener). 10,000.
   */
  uint64_t max_connections_per_proxy;
  /** TLS handshakes in progress at once on one event loop (read by TLS
   *  wrapping). 256. */
  uint64_t max_handshakes_per_loop;
  /**
   * The holding buffer: bytes read from the peer while the protocol has
   * paused reading, so that a close or reset is still seen. Allocated through
   * the connection's allocator, so counted in its budget. At least 1.
   * 16 KiB.
   */
  uint64_t hold_bytes;
  /**
   * Bytes of output a connection holds that the peer has not yet taken. A
   * write that would pass it is refused whole with ::GNIO_ERR_LIMIT. At
   * least 1. 64 KiB.
   */
  uint64_t max_output_bytes;
  /**
   * Bytes of one connection's output the operating system may hold without
   * having sent them (`TCP_NOTSENT_LOWAT`), beyond which the connection keeps
   * its output itself, where `max_output_bytes` and the budget bound it (read
   * by the listener and the dialer). It is exceeded by at most one segment as
   * the system builds them, up to 64 KiB. What was sent and not yet
   * acknowledged is not counted: the peer's receive window and the congestion
   * window bound that. 0 selects the default, so a field left
   * at zero is bounded; a value past `INT32_MAX` sets
   * nothing and leaves the system's own limits. Linux; elsewhere it sets
   * nothing. 128 KiB.
   */
  uint64_t max_unsent_bytes;
  /**
   * The size of the receive buffer the operating system may give one
   * connection, and so what it holds of input that the connection has not read
   * (read by the listener and the dialer). It is the size as `SO_RCVBUF`
   * reads back: the system's memory, of which the octets are about two thirds
   * or less. The system sizes the buffer by how fast the connection reads, as
   * it does by itself, and once that has passed half the bound the size is
   * settled, never above the bound. So a connection takes at most about two
   * thirds of the bound in each round trip. A buffer that grew past the bound
   * between two reads is set back, and then `net.core.rmem_max` can make it
   * smaller than the bound: a host that takes large uploads over long paths
   * sets that to half the bound or more. A connection of an adopted listener
   * whose own receive buffer was given a size (`SO_RCVBUF`) keeps that size,
   * above the bound too, since the system does not enlarge it.
   *
   * **Below 64 KiB uploads can crawl.** The window a peer is offered is then
   * less than the largest segment it may send, and it waits, by a timer of its
   * own, before it sends a smaller one. A segment is up to 64 KiB on loopback:
   * there 48 KiB gave 131 KB/s, and 64 KiB full speed. With segments of 1,460
   * octets, an Ethernet's, 48 KiB is enough and 4 to 16 KiB is slow. Any value
   * is legal. 0 selects the default, so a field
   * left at zero is bounded; a value past
   * `INT32_MAX` sets nothing and leaves the system's own limits. Linux;
   * elsewhere it sets nothing. 2 MiB.
   */
  uint64_t max_unread_bytes;
  /** The memory budget shared by everything a server holds, in bytes; see
   *  gnio_budget_create(). 512 MiB. */
  uint64_t budget_bytes;
  /**
   * The share of `budget_bytes`, in thousandths, at which the budget is
   * pressed and listeners refuse new connections (gnio_budget_pressed();
   * read by the listener). 1 to 1000; 0 selects the default, 875.
   */
  uint64_t budget_pressure_permille;
  /** Name lookups in flight at once on one dialer (read by the dialer); a
   *  dial past it is ::GNIO_ERR_LIMIT. At least 1. 256. */
  uint64_t max_dial_lookups;
  /** RFC 8305's First Address Family Count: addresses of the first family
   *  tried before the two alternate (read by the dialer). At least 1. 1. */
  uint64_t first_address_family_count;
} GNIO_Limits;

/**
 * @brief Set every field of @p limits to its default.
 *
 * @param limits The struct to fill; NULL does nothing.
 */
GNIO_API void gnio_limits_default(GNIO_Limits * limits);

/**
 * @brief How long the library waits on a peer, in milliseconds.
 *
 * These are the timeouts no protocol owns. A protocol's own (a request head,
 * an idle connection) are its own settings, built on the per-connection
 * deadline and progress rates of `conn.h`. Every field is a `uint64_t`, as in
 * ::GNIO_Limits, and each default's reason is in `documentation/design.md`.
 */
typedef struct {
  /** From accept to the end of the TLS handshake, a revocation suspension
   *  included (read by TLS wrapping). 10 s. */
  uint64_t handshake_ms;
  /** From accept to the end of a PROXY header, on a listener that takes one
   *  (read by the listener). At least 1. 10 s. */
  uint64_t proxy_header_ms;
  /** From a dial call to its outcome, lookups and every attempt included
   *  (read by the dialer). At least 1. 30 s. */
  uint64_t dial_ms;
  /** RFC 8305's Resolution Delay: how long an IPv4 answer that came first
   *  waits for IPv6 (read by the dialer). At most `dial_ms`. 50 ms. */
  uint64_t resolution_delay_ms;
  /** RFC 8305's Connection Attempt Delay: from one attempt's start to the
   *  next's (read by the dialer). 10 to 2000 ms. 250 ms. */
  uint64_t connection_attempt_delay_ms;
  /** For each proxy of a dial's route (route.h), from the connection to it to
   *  its leave to go on, its TLS handshake included (read by the dialer). The
   *  whole dial still has `dial_ms`. At least 1. 10 s. */
  uint64_t hop_ms;
} GNIO_Timeouts;

/**
 * @brief Set every field of @p timeouts to its default.
 *
 * @param timeouts The struct to fill; NULL does nothing.
 */
GNIO_API void gnio_timeouts_default(GNIO_Timeouts * timeouts);

/**
 * @brief The version of the library that is linked.
 *
 * ::GNIO_VERSION_STRING is the version of the headers a program was
 * compiled against; this is the version of the library it runs with.
 *
 * @return A static string such as "1.2.3", never NULL.
 */
GNIO_API const char * gnio_version_string(void);

/**
 * @brief The linked library's version, packed as ::GNIO_MAKE_VERSION.
 *
 * @return The packed version, which compares with `<` and `==`.
 */
GNIO_API unsigned gnio_version_number(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_CORE_H
