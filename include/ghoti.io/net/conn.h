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
 * @file conn.h
 *
 * A connection: a byte stream between a protocol and a transport.
 *
 * A protocol is a set of callbacks (::GNIO_ConnHandler) that receives bytes
 * and writes bytes. A transport (::GNIO_Transport) is what the bytes cross: a
 * socket, or, in a test, the scripted peer of `script.h`. Between them the
 * connection keeps everything no protocol should have to: backpressure both
 * ways, the half-close, the bounded holding read that still sees a peer's
 * close while the protocol has paused reading, the bound on output, the
 * deadline and the progress rates, and one report of how the connection
 * ended.
 *
 * Nothing here reads a clock or a socket on its own. A driver (the event
 * loop, or a script) tells the connection when the transport is readable or
 * writable and when its next wakeup time has come, and the connection calls
 * the protocol back from inside those calls, on the driver's thread. A
 * connection is used from one thread at a time.
 */

#ifndef GHOTI_IO_GNIO_CONN_H
#define GHOTI_IO_GNIO_CONN_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/core.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What a transport's read or write did. */
typedef enum {
  GNIO_IO_OK = 0,      ///< Some bytes moved; the count is in the output.
  GNIO_IO_WOULD_BLOCK, ///< Nothing can move until the driver says so.
  GNIO_IO_EOF,         ///< (read) The peer closed its side; no more bytes.
  GNIO_IO_RESET,       ///< The peer reset the connection.
  GNIO_IO_ERROR,       ///< The transport failed.
} GNIO_IoStatus;

/**
 * @brief The far side of a connection's bytes.
 *
 * Every function must be non-NULL. None blocks: one that cannot move a byte
 * now returns ::GNIO_IO_WOULD_BLOCK, and the driver later calls
 * gnio_conn_readable() or gnio_conn_writable().
 */
typedef struct GNIO_Transport {
  void * ctx; ///< Passed to each function.
  /**
   * Read up to @p cap bytes (@p cap > 0) into @p buf. On ::GNIO_IO_OK,
   * `*out_n` is between 1 and @p cap.
   */
  GNIO_IoStatus (*read)(void * ctx, uint8_t * buf, size_t cap, size_t * out_n);
  /**
   * Write up to @p len bytes (@p len > 0). On ::GNIO_IO_OK, `*out_n` is
   * between 1 and @p len. Never returns ::GNIO_IO_EOF.
   */
  GNIO_IoStatus (*write)(void * ctx, const uint8_t * data, size_t len,
      size_t * out_n);
  /** Close the sending side (a TCP FIN): ::GNIO_IO_OK or an error. */
  GNIO_IoStatus (*shutdown_write)(void * ctx);
  /** Release the transport. Called once, when the connection ends. */
  void (*close)(void * ctx);
} GNIO_Transport;

/**
 * @brief How a connection ended, reported once to the protocol and to
 *        whatever observes the connection.
 */
typedef enum {
  GNIO_END_OPEN = 0, ///< Not ended; only gnio_conn_end_reason() returns it.
  GNIO_END_CLOSED,   ///< Both sides closed their sending side; all sent.
  GNIO_END_LOCAL,    ///< Closed by the protocol, or by gnio_conn_destroy().
  GNIO_END_RESET,    ///< The peer reset the connection.
  GNIO_END_IO,       ///< The transport failed.
  GNIO_END_OOM,      ///< A buffer the connection needed was refused.
  GNIO_END_LIMIT,    ///< Closed by the protocol because a limit was passed.
  GNIO_END_COUNT     ///< Number of reasons; not itself one.
} GNIO_EndReason;

/**
 * @brief A static name for an end reason, never NULL; "unknown" for a value
 *        outside the enum.
 *
 * @param reason The reason.
 * @return The name.
 */
GNIO_API const char * gnio_end_reason_string(GNIO_EndReason reason);

/** @brief A connection. */
typedef struct GNIO_Conn GNIO_Conn;

/**
 * @brief What a protocol is told. Every callback receives the connection and
 *        the `ctx` given to gnio_conn_create().
 *
 * Callbacks run on the driver's thread, inside the call that made them
 * happen, and are never nested: a protocol that writes, pauses or closes from
 * inside one is not called back again until it returns. After `on_end` no
 * callback is made.
 */
typedef struct GNIO_ConnHandler {
  /**
   * The connection has started (gnio_conn_start()); the protocol may write
   * its greeting. May be NULL.
   */
  void (*on_open)(GNIO_Conn * conn, void * ctx);
  /**
   * Bytes from the peer, in order. The protocol takes all of them: they are
   * valid only during the call. To stop the flow it calls
   * gnio_conn_pause_read(), and bytes after these are held until it resumes.
   * Required.
   */
  void (*on_data)(GNIO_Conn * conn, void * ctx, const uint8_t * data,
      size_t len);
  /**
   * The peer has closed its sending side, after every byte already
   * delivered. The protocol may go on writing (a half-closed connection);
   * the connection ends cleanly once it calls gnio_conn_shutdown_write() and
   * its output is sent. May be NULL.
   */
  void (*on_read_eof)(GNIO_Conn * conn, void * ctx);
  /**
   * While the protocol has paused reading, the peer closed its sending side.
   * @p held bytes are still held, and will be delivered, followed by
   * `on_read_eof`, when the protocol resumes; this is the early notice, so a
   * protocol waiting on its own work can learn that the peer has gone. A
   * reset while paused ends the connection instead (`on_end`). May be NULL.
   */
  void (*on_hangup)(GNIO_Conn * conn, void * ctx, size_t held);
  /** Every byte written has been taken by the transport. May be NULL. */
  void (*on_drain)(GNIO_Conn * conn, void * ctx);
  /**
   * The connection has ended, for @p reason; its buffers are released and
   * its transport closed. The last callback. May be NULL.
   */
  void (*on_end)(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason);
} GNIO_ConnHandler;

/**
 * @brief Create a connection over a transport.
 *
 * The connection is created idle: nothing is read or called back until
 * gnio_conn_start().
 *
 * @param allocator Where the connection and its buffers are allocated; NULL
 *        means gnio_allocator_default(). A server passes its budget's
 *        allocator, so that every connection is counted.
 * @param limits Its limits (`hold_bytes` and `max_output_bytes` are read);
 *        NULL means gnio_limits_default(). Copied.
 * @param transport The transport, borrowed until the connection ends (when
 *        its `close` is called). Copied.
 * @param clock The clock deadlines are kept on; borrowed for the
 *        connection's life. Copied.
 * @param handler The protocol's callbacks. Copied.
 * @param ctx Passed to every callback.
 * @param out_conn Receives the connection on success.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p transport, @p clock,
 *         @p handler, `on_data` or @p out_conn, a transport or clock with a
 *         NULL function, or a `hold_bytes` or `max_output_bytes` of zero or
 *         above `SIZE_MAX`; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_conn_create(const GNIO_Allocator * allocator,
    const GNIO_Limits * limits, const GNIO_Transport * transport,
    const GNIO_Clock * clock, const GNIO_ConnHandler * handler, void * ctx,
    GNIO_Conn ** out_conn);

/**
 * @brief Destroy a connection, ending it first (::GNIO_END_LOCAL, with its
 *        `on_end`) if it has not ended.
 *
 * May be called from inside a callback; the connection is then freed when
 * the outermost call into it returns. NULL does nothing.
 *
 * @param conn The connection.
 */
GNIO_API void gnio_conn_destroy(GNIO_Conn * conn);

/**
 * @brief Start the connection: `on_open`, then whatever the transport
 *        already holds is read.
 *
 * @param conn The connection.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL, or a connection already
 *         started or ended.
 */
GNIO_API GNIO_Result gnio_conn_start(GNIO_Conn * conn);

/**
 * @brief The driver: the transport may have bytes, an end of stream or a
 *        reset to read. Reads until it would block (or the holding buffer is
 *        full), calling the protocol back.
 *
 * @param conn The connection.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL or a connection not started
 *         or already ended.
 */
GNIO_API GNIO_Result gnio_conn_readable(GNIO_Conn * conn);

/**
 * @brief The driver: the transport may take bytes again. Writes held output
 *        until it would block.
 *
 * @param conn The connection.
 * @return As gnio_conn_readable().
 */
GNIO_API GNIO_Result gnio_conn_writable(GNIO_Conn * conn);

/**
 * @brief Queue bytes for the peer, and send what the transport takes now.
 *
 * All or nothing: bytes that would take the output held past
 * `max_output_bytes` are refused whole, with nothing queued, and the protocol
 * waits for `on_drain` before trying again.
 *
 * @param conn The connection.
 * @param data The bytes; may be NULL when @p len is zero.
 * @param len How many.
 * @return ::GNIO_OK; ::GNIO_ERR_LIMIT past the output bound;
 *         ::GNIO_ERR_OOM if the budget refused the buffer;
 *         ::GNIO_ERR_INVALID for a NULL @p conn, NULL @p data with a nonzero
 *         @p len, or a connection not started, ended, or shut for writing.
 */
GNIO_API GNIO_Result gnio_conn_write(GNIO_Conn * conn, const uint8_t * data,
    size_t len);

/**
 * @brief Close the sending side once every queued byte has been sent: the
 *        half-close. Reading goes on until the peer closes too.
 *
 * Calling it again changes nothing.
 *
 * @param conn The connection.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL or a connection not started
 *         or already ended.
 */
GNIO_API GNIO_Result gnio_conn_shutdown_write(GNIO_Conn * conn);

/**
 * @brief Stop delivering bytes to the protocol.
 *
 * The connection keeps one bounded read going (into the holding buffer, up to
 * `hold_bytes`), so that the peer's close or reset is still seen while
 * paused: a close is reported by `on_hangup`, a reset by ending the
 * connection. Once the holding buffer is full nothing more is read until the
 * protocol resumes.
 *
 * @param conn The connection.
 * @return ::GNIO_OK (also if already paused); ::GNIO_ERR_INVALID for NULL or
 *         an ended connection.
 */
GNIO_API GNIO_Result gnio_conn_pause_read(GNIO_Conn * conn);

/**
 * @brief Deliver bytes again: first those held, then an end of stream held,
 *        then whatever the transport has.
 *
 * @param conn The connection.
 * @return ::GNIO_OK (also if not paused); ::GNIO_ERR_INVALID for NULL or an
 *         ended connection.
 */
GNIO_API GNIO_Result gnio_conn_resume_read(GNIO_Conn * conn);

/**
 * @brief End the connection now: queued output is discarded, the transport
 *        closed, and `on_end` called with @p reason.
 *
 * @param conn The connection.
 * @param reason Why; one of ::GNIO_EndReason other than ::GNIO_END_OPEN.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL, an ended connection, or a
 *         reason out of range.
 */
GNIO_API GNIO_Result gnio_conn_close(GNIO_Conn * conn, GNIO_EndReason reason);

/**
 * @brief Bytes queued for the peer and not yet taken by the transport.
 *
 * @param conn The connection; NULL gives 0.
 * @return The count, never above `max_output_bytes`.
 */
GNIO_API size_t gnio_conn_output_buffered(const GNIO_Conn * conn);

/**
 * @brief Bytes held while reading is paused.
 *
 * @param conn The connection; NULL gives 0.
 * @return The count, never above `hold_bytes`.
 */
GNIO_API size_t gnio_conn_held(const GNIO_Conn * conn);

/**
 * @brief Whether the protocol has paused reading.
 *
 * @param conn The connection; NULL gives false.
 * @return True while paused.
 */
GNIO_API bool gnio_conn_is_paused(const GNIO_Conn * conn);

/**
 * @brief How the connection ended, or ::GNIO_END_OPEN if it has not.
 *
 * @param conn The connection; NULL gives ::GNIO_END_OPEN.
 * @return The reason.
 */
GNIO_API GNIO_EndReason gnio_conn_end_reason(const GNIO_Conn * conn);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_CONN_H
