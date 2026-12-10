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
 * - **read error**, **write error**: the transport fails, as a socket's
 *   error other than a reset would.
 * - **call**: a function of the test runs at that point, for what the
 *   protocol side does between the peer's actions.
 *
 * A script that could not happen is refused as it is built
 * (::GNIO_ERR_INVALID): the peer sends nothing after its fin, a reset or a
 * read error, and nothing about its streams follows a reset.
 *
 * The script also records what the peer received: every byte the connection
 * sent, whether it closed its sending side, whether it closed the transport
 * and whether that close was orderly or abortive.
 *
 * Several connections, each over its own script, share one virtual clock
 * through gnio_script_run_many(), which interleaves their scripts by time.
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

/** @brief A script and the connection it drives, for gnio_script_run_many(). */
typedef struct GNIO_ScriptConn {
  GNIO_Script * script; ///< The script.
  GNIO_Conn * conn;     ///< The connection over its transport.
} GNIO_ScriptConn;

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
 * @brief Make the transport report what the peer has not acknowledged.
 *
 * Without this call the scripted transport cannot tell (its `unacked` is
 * NULL), as a transport on a platform that does not report it. After it,
 * every byte the connection writes, and its FIN, count as unacknowledged
 * until a gnio_script_ack() takes them off. Call it before running.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL.
 */
GNIO_API GNIO_Result gnio_script_track_acks(GNIO_Script * script);

/**
 * @brief Append "the peer acknowledges up to @p bytes more of what it was
 *        sent" (the FIN counting as one), for a script that tracks
 *        acknowledgments (gnio_script_track_acks()).
 *
 * @param script The script.
 * @param bytes How many; ::GNIO_SCRIPT_UNLIMITED for everything sent so far.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_ack(GNIO_Script * script, size_t bytes);

/**
 * @brief How many bytes (the FIN counting as one) the connection has passed
 *        to a script that tracks acknowledgments and the peer has not yet
 *        acknowledged.
 *
 * @param script The script.
 * @return The count; 0 for NULL.
 */
GNIO_API size_t gnio_script_unacked(const GNIO_Script * script);

/**
 * @brief Append "the peer closes its sending side", after the bytes it has
 *        sent before.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_OOM; ::GNIO_ERR_INVALID for NULL, or after a
 *         fin, a reset or a read error.
 */
GNIO_API GNIO_Result gnio_script_fin(GNIO_Script * script);

/**
 * @brief Append "the peer resets the connection". Bytes it sent that were
 *        not yet read are lost, as a reset loses them; reads and writes fail
 *        from then on.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_OOM; ::GNIO_ERR_INVALID for NULL or after a
 *         reset.
 */
GNIO_API GNIO_Result gnio_script_reset(GNIO_Script * script);

/**
 * @brief Append "reading fails": once the bytes sent before have been read,
 *        the next read reports a transport error (::GNIO_IO_ERROR) in place
 *        of more bytes or an end of stream.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_OOM; ::GNIO_ERR_INVALID for NULL, or after a
 *         fin, a reset or a read error.
 */
GNIO_API GNIO_Result gnio_script_read_error(GNIO_Script * script);

/**
 * @brief Append "writing fails": every write, and the closing of the sending
 *        side, reports a transport error (::GNIO_IO_ERROR) from then on.
 *
 * @param script The script.
 * @return ::GNIO_OK; ::GNIO_ERR_OOM; ::GNIO_ERR_INVALID for NULL or after a
 *         reset.
 */
GNIO_API GNIO_Result gnio_script_write_error(GNIO_Script * script);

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
 * connection has closed its transport, the remaining actions still run (so a
 * test's calls still happen), but the connection is told nothing more, and is
 * never touched again: it may have been destroyed from one of its callbacks
 * or by a call action.
 *
 * @param script The script.
 * @param conn The connection.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL arguments.
 */
GNIO_API GNIO_Result gnio_script_run(GNIO_Script * script, GNIO_Conn * conn);

/**
 * @brief Run several scripts, each against its own connection, on their one
 *        shared virtual clock.
 *
 * At each instant every script whose time has come runs, in the order given,
 * up to its next advance; then time passes to the earliest instant any
 * script waits for, firing every connection's wakeups on the way in time
 * order, as gnio_script_run() does for one. gnio_script_run() is this with a
 * set of one.
 *
 * @param set The scripts and their connections.
 * @param count How many; at least one.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL or empty @p set, a NULL
 *         script or connection, a script or connection named twice, or
 *         scripts on different clocks.
 */
GNIO_API GNIO_Result gnio_script_run_many(const GNIO_ScriptConn * set,
    size_t count);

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

/**
 * @brief Whether the connection closed the transport abortively: something
 *        was cut short, and a socket would have reset the connection.
 *
 * @param script The script.
 * @return True once it has closed so; false while open or after an orderly
 *         close.
 */
GNIO_API bool gnio_script_closed_abortively(const GNIO_Script * script);

/**
 * @name The scripted fetcher
 *
 * A ::GNIO_TlsFetcher for tests: what it does with a suspended handshake's
 * wants is chosen when it is made, and it finishes the fetch as a script
 * action, so that the time a fetch takes is the script's to say.
 * @{
 */

/** @brief What the scripted fetcher does with each want. */
typedef enum GNIO_ScriptFetchMode {
  /**
   * Hand in the answer set by gnio_script_fetcher_set_answer() for every
   * want. An answer that fails with `GTLS_ERR_OOM` leaves the want open, as
   * `tls` documents, so that want is then marked unavailable: a want is
   * never left open, and the handshake always resumes.
   */
  GNIO_SCRIPT_FETCH_ANSWER = 0,
  /** Mark every want unavailable: what a fetcher that timed out does. */
  GNIO_SCRIPT_FETCH_UNAVAILABLE,
  /** Never finish: the handshake stays suspended until something ends it. */
  GNIO_SCRIPT_FETCH_NEVER,
} GNIO_ScriptFetchMode;

/** @brief A scripted fetcher. */
typedef struct GNIO_ScriptFetcher GNIO_ScriptFetcher;

/** The most suspended connections one scripted fetcher serves at a time. */
#define GNIO_SCRIPT_FETCHER_MAX 16

/**
 * @brief Create a scripted fetcher.
 *
 * Each suspension it is told of is finished by actions appended to
 * @p script when the fetch starts: "advance @p delay_ms" (when nonzero) and
 * then a call that answers, marks unavailable, and resumes the connection
 * with gnio_conn_tls_resume(). They run in the gnio_script_run() that
 * suspended the handshake, after the actions already in the script. With a
 * NULL @p script nothing is appended, and gnio_script_fetcher_finish() does
 * the same when the test says.
 *
 * @param allocator Where it is allocated; NULL means gnio_allocator_default().
 * @param script The script its actions go in, borrowed; NULL for none.
 * @param mode What it does with each want.
 * @param delay_ms How long a fetch takes, in the script's time.
 * @param out Receives the fetcher.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p out or an unknown
 *         @p mode; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_fetcher_create(
    const GNIO_Allocator * allocator, GNIO_Script * script,
    GNIO_ScriptFetchMode mode, uint64_t delay_ms, GNIO_ScriptFetcher ** out);

/**
 * @brief Free a scripted fetcher. Every connection it served must have
 *        ended first.
 *
 * @param fetcher The fetcher, or NULL.
 */
GNIO_API void gnio_script_fetcher_destroy(GNIO_ScriptFetcher * fetcher);

/**
 * @brief The ::GNIO_TlsFetcher to put in ::GNIO_TlsSettings::fetcher.
 *
 * @param fetcher The fetcher.
 * @return Valid until the fetcher is destroyed; NULL for a NULL @p fetcher.
 */
GNIO_API const GNIO_TlsFetcher * gnio_script_fetcher_fetcher(
    GNIO_ScriptFetcher * fetcher);

/**
 * @brief Set the answer ::GNIO_SCRIPT_FETCH_ANSWER hands in.
 *
 * @param fetcher The fetcher.
 * @param kind The evidence kind `tls` takes (an OCSP response or a CRL).
 * @param der The bytes, copied.
 * @param len Their length, at least 1.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_script_fetcher_set_answer(
    GNIO_ScriptFetcher * fetcher, unsigned kind, const void * der, size_t len);

/**
 * @brief Finish every fetch now: what the appended call does.
 *
 * @param fetcher The fetcher.
 * @return How many connections were resumed.
 */
GNIO_API size_t gnio_script_fetcher_finish(GNIO_ScriptFetcher * fetcher);

/** @brief The counts a test reads. */
typedef struct GNIO_ScriptFetcherCounts {
  size_t starts;      ///< Fetches started.
  size_t cancels;     ///< Fetches cancelled.
  size_t answers;     ///< Answers `tls` took.
  size_t oom;         ///< Answers `tls` refused for want of memory.
  size_t unavailable; ///< Wants marked unavailable.
  size_t resumes;     ///< Connections resumed.
  size_t pending;     ///< Fetches started and neither finished nor cancelled.
} GNIO_ScriptFetcherCounts;

/**
 * @brief Read the fetcher's counts.
 *
 * @param fetcher The fetcher.
 * @return Its counts; all zero for a NULL @p fetcher.
 */
GNIO_API GNIO_ScriptFetcherCounts gnio_script_fetcher_counts(
    const GNIO_ScriptFetcher * fetcher);

/** @} */

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_SCRIPT_H
