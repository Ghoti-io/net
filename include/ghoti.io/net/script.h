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
 * @file script.h
 *
 * The scripted transport: a peer that follows a script, for tests.
 *
 * A protocol built on this library is tested against a scripted peer instead
 * of a socket, so that every cut of its input, every pause, close and reset
 * can be reproduced byte for byte and under a virtual clock: no network, no
 * real time, no sleeping. This is public interface, not test code, because a
 * protocol library above this one builds its own tests on it.
 *
 * A script is a list of the peer's actions. Building it records them; running
 * it carries them out in order against a connection, telling the connection
 * what a socket's readiness would have told it:
 *
 * - **send**: the peer sends bytes, as one cut. A read never returns bytes
 *   from two cuts at once, so the cuts a test writes are the cuts the
 *   connection sees.
 * - **advance**: time passes on the virtual clock. The connection's deadlines
 *   and progress windows fire at the times they are due, in order, not all at
 *   the end.
 * - **peer read**: the peer takes bytes of the connection's output, opening
 *   its receive window; until it does, a write blocks.
 * - **fin**: the peer closes its sending side.
 * - **reset**: the peer resets the connection.
 * - **call**: a function of the test runs at that point, for what the
 *   protocol side does between the peer's actions.
 *
 * The script also records what the peer received: every byte the connection
 * sent, whether it closed its sending side, whether it closed the transport.
 */

#ifndef GHOTI_IO_GNIO_SCRIPT_H
#define GHOTI_IO_GNIO_SCRIPT_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A receive window with no end: the peer takes everything at once. */
#define GNIO_SCRIPT_UNLIMITED SIZE_MAX

/** @brief A scripted peer and the transport it presents. */
typedef struct GNIO_Script GNIO_Script;

/** @brief A test's function, run by a ::GNIO_Script "call" action. */
typedef void (*GNIO_ScriptCall)(void * ctx);

/**
 * @brief Create an empty script.
 *
 * @param allocator Where the script and everything it records are allocated;
 *        NULL means gnio_allocator_default().
 * @param clock The virtual clock that "advance" moves; borrowed.
 * @param window How many bytes of the connection's output the peer takes
 *        before its first "peer read": ::GNIO_SCRIPT_UNLIMITED for a peer that
 *        always reads, 0 for one that reads only when the script says.
 * @param out_script Receives the script.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p clock or
 *         @p out_script; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_create(const GNIO_Allocator * allocator,
    GNIO_VirtualClock * clock, size_t window, GNIO_Script ** out_script);

/**
 * @brief Destroy a script and what it recorded. The connection it was the
 *        transport of must have ended. NULL does nothing.
 *
 * @param script The script.
 */
GNIO_API void gnio_script_destroy(GNIO_Script * script);

/**
 * @brief The transport to give gnio_conn_create().
 *
 * @param script The script.
 * @return A pointer valid until the script is destroyed; NULL if @p script is
 *         NULL.
 */
GNIO_API const GNIO_Transport * gnio_script_transport(GNIO_Script * script);

/**
 * @brief Append "the peer sends these bytes, as one cut".
 *
 * @param script The script.
 * @param data The bytes, copied; may be NULL when @p len is zero, which
 *        appends nothing.
 * @param len How many.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_send(GNIO_Script * script,
    const uint8_t * data, size_t len);

/**
 * @brief Append the bytes as consecutive cuts of @p cut bytes each (the last
 *        may be shorter).
 *
 * @param script The script.
 * @param data The bytes, copied.
 * @param len How many.
 * @param cut The size of each cut; at least 1.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_send_cuts(GNIO_Script * script,
    const uint8_t * data, size_t len, size_t cut);

/**
 * @brief Append "@p ms milliseconds pass".
 *
 * @param script The script.
 * @param ms The time.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_advance(GNIO_Script * script, uint64_t ms);

/**
 * @brief Append "the peer takes up to @p bytes more of the output".
 *
 * @param script The script.
 * @param bytes Added to the peer's receive window.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_peer_read(GNIO_Script * script, size_t bytes);

/**
 * @brief Append "the peer closes its sending side", after the bytes it has
 *        sent before.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_fin(GNIO_Script * script);

/**
 * @brief Append "the peer resets the connection". Bytes it sent that were
 *        not yet read are lost, as a reset loses them.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_reset(GNIO_Script * script);

/**
 * @brief Append "run @p fn(@p ctx)".
 *
 * @param script The script.
 * @param fn The function.
 * @param ctx Its argument.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_call(GNIO_Script * script, GNIO_ScriptCall fn,
    void * ctx);

/**
 * @brief Carry out every action not yet run, in order, against @p conn.
 *
 * The connection must have been created over this script's transport and
 * started. Actions appended later are run by the next call. Once the
 * connection has ended, the remaining actions still run (so a test's calls
 * still happen), but the connection is told nothing more.
 *
 * @param script The script.
 * @param conn The connection.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL arguments.
 */
GNIO_API GNIO_Result gnio_script_run(GNIO_Script * script, GNIO_Conn * conn);

/**
 * @brief Every byte the peer has received, in order.
 *
 * @param script The script.
 * @param out_len Receives the count; must not be NULL.
 * @return The bytes, valid until the next run or until the script is
 *         destroyed; NULL when there are none.
 */
GNIO_API const uint8_t * gnio_script_received(const GNIO_Script * script,
    size_t * out_len);

/**
 * @brief Whether the connection has closed its sending side to the peer.
 *
 * @param script The script.
 * @return True once it has.
 */
GNIO_API bool gnio_script_peer_saw_fin(const GNIO_Script * script);

/**
 * @brief Whether the connection has closed the transport.
 *
 * @param script The script.
 * @return True once it has.
 */
GNIO_API bool gnio_script_closed(const GNIO_Script * script);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SCRIPT_H
