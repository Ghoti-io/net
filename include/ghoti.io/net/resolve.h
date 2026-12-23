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
 * @file resolve.h
 *
 * The resolver a dialer asks (dial.h): an interface of one asynchronous,
 * cancelable lookup of a name, answered family by family as each answer
 * arrives (RFC 8305, section 3), with a slot for SVCB and HTTPS records.
 * gnio_resolver_system() is the operating system's resolver behind it, and
 * gnio_resolver_judged() refuses a name that leads where a rule does not allow.
 */

#ifndef GHOTI_IO_GNIO_RESOLVE_H
#define GHOTI_IO_GNIO_RESOLVE_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/resolver.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief One lookup a dialer has started; the dialer's, opaque. */
typedef struct GNIO_Lookup GNIO_Lookup;

/** @brief How one family's answer went. */
typedef enum GNIO_ResolveStatus {
  GNIO_RESOLVE_OK = 0,    ///< Answered; the addresses may be none.
  GNIO_RESOLVE_NOT_FOUND, ///< The name has no address of this family.
  GNIO_RESOLVE_TRY_AGAIN, ///< A temporary failure.
  GNIO_RESOLVE_FAILED,    ///< The resolver failed.
  GNIO_RESOLVE_OOM,       ///< The resolver had no memory.
  /** It was answered, with an address a rule does not allow (address.h). */
  GNIO_RESOLVE_NOT_ALLOWED,
} GNIO_ResolveStatus;

/** @brief One family's answer, or part of it. */
typedef struct GNIO_ResolveAnswer {
  GCU_Socket_Family family;  ///< ::GCU_SOCKET_IPV6 or ::GCU_SOCKET_IPV4.
  GNIO_ResolveStatus status; ///< How it went.
  int os_error;              ///< The system's error for a failure, or 0.
  /** The addresses, in the resolver's order of preference, with the port
   *  to connect to. Read during the call only. */
  const GCU_Socket_Address * addresses;
  size_t count;              ///< How many.
  /** No further answer comes for this lookup, of either family. */
  bool final;
  /** An SVCB or HTTPS record set (RFC 9460), or NULL. The system resolver
   *  gives none; a dialer does not read it yet. */
  const uint8_t * svcb;
  size_t svcb_len;           ///< Its length.
} GNIO_ResolveAnswer;

/**
 * @brief A resolver.
 *
 * `start` begins one lookup of `name` (not terminated; `name_len` bytes
 * of printable ASCII, no trailing dot) on behalf of `lookup`, on the
 * thread of `loop` (NULL for a dialer without one). It returns ::GNIO_OK,
 * and then delivers answers through gnio_lookup_deliver() on that thread
 * until one marked `final`, or until `cancel`; on any other result it
 * delivers nothing. It may deliver from within `start` itself.
 *
 * `cancel` is final and never waits: once it returns, the resolver does
 * not touch the lookup again. It is not called for a lookup whose final
 * answer was delivered.
 *
 * `destroy` releases the resolver, never waiting for a lookup in the
 * system.
 */
typedef struct GNIO_Resolver {
  void * ctx; ///< Passed to each function.
  /** Begin a lookup. */
  GNIO_Result (*start)(void * ctx, GNIO_Lookup * lookup, GCU_Loop * loop,
      const char * name, size_t name_len, uint16_t port);
  /** Withdraw one. */
  void (*cancel)(void * ctx, GNIO_Lookup * lookup);
  /** Release the resolver. */
  void (*destroy)(void * ctx);
} GNIO_Resolver;

/**
 * @brief Deliver an answer to a lookup, on the lookup's thread.
 *
 * @param lookup The lookup, as `start` was given it.
 * @param answer The answer; read during the call only. A NULL `lookup` or
 *        `answer`, a family that is neither, or a delivery after the final
 *        one does nothing.
 */
GNIO_API void gnio_lookup_deliver(GNIO_Lookup * lookup,
    const GNIO_ResolveAnswer * answer);

/** @brief Keep a pointer of the resolver's with a lookup. */
GNIO_API void gnio_lookup_set_data(GNIO_Lookup * lookup, void * data);

/** @brief The pointer gnio_lookup_set_data() kept, or NULL. */
GNIO_API void * gnio_lookup_data(const GNIO_Lookup * lookup);

/**
 * @brief The system's resolver, through cutil's: each lookup asks for IPv6
 * first and then IPv4, and delivers each answer as it comes. A name with no
 * address of a family is an empty answer for that family.
 *
 * Its lookups answer on the loop they are started with, so a dial through it
 * needs a loop. Destroying it (`destroy`) never waits for a lookup the
 * system still has; see cutil's `resolver.h` for what that leaves running.
 *
 * @param allocator Allocates the resolver's own records; NULL is
 *        gnio_allocator_default().
 * @param config cutil's resolver settings, or NULL for its defaults with
 *        `max_queued` twice the default `max_dial_lookups`. A lookup here is
 *        two of cutil's, so a resolver takes half as many as cutil's
 *        `max_running` and `max_queued` together. Its
 *        allocator must outlive every thread it starts, which a budget's does
 *        not promise.
 * @param out_resolver Receives the resolver; give it to one dialer with
 *        `own_resolver`, or call its `destroy` yourself.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM; ::GNIO_ERR_IO; or
 *         ::GNIO_ERR_UNSUPPORTED where this build has no event loop.
 */
GNIO_API GNIO_Result gnio_resolver_system(const GNIO_Allocator * allocator,
    const GCU_Resolver_Config * config, GNIO_Resolver * out_resolver);

/**
 * @brief A resolver that asks another one, and refuses a name that leads to an
 * address a rule does not allow (address.h).
 *
 * Each address of each family is judged. Nothing is passed on until the last
 * answer is in, and then a name with one address the rule refuses fails whole,
 * as ::GNIO_RESOLVE_NOT_ALLOWED for both families: such a name
 * may be meant to be tried until the refused address is the one connected to.
 * Waiting for both families gives up the head start RFC 8305 allows the first
 * to answer. An SVCB or HTTPS record set is not passed on, since its address
 * hints are not judged.
 *
 * It judges names. A dialer never asks a resolver about an IP literal, or about
 * the addresses of gnio_dial_address(): ask gnio_address_allowed() before
 * dialing one, or give the dial its own rule
 * (::GNIO_DialOptions.address_rule), which judges all three.
 *
 * @param allocator Allocates its records, and those of the system's resolver
 *        when it makes one; NULL is gnio_allocator_default().
 * @param inner The resolver to ask; copied. NULL makes gnio_resolver_system()
 *        with its defaults.
 * @param own_inner Destroy `inner` with this one. Not read when `inner` is
 *        NULL. On failure `inner` is still the caller's.
 * @param rule Copied; NULL is a zero rule, public addresses only.
 * @param out_resolver Receives the resolver; give it to one dialer with
 *        `own_resolver`, or call its `destroy` yourself.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for no `out_resolver`, or an `inner`
 *         without a `start` or a `cancel`; ::GNIO_ERR_OOM; or what
 *         gnio_resolver_system() returned.
 */
GNIO_API GNIO_Result gnio_resolver_judged(const GNIO_Allocator * allocator,
    const GNIO_Resolver * inner, bool own_inner, const GNIO_AddressRule * rule,
    GNIO_Resolver * out_resolver);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_RESOLVE_H
