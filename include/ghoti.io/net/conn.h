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
 *
 * **A call that freed the connection.** A protocol may destroy its connection
 * from inside a callback; it is then freed when the outermost call into it
 * returns, and that call returns ::GNIO_ERR_CANCELLED. Every function here
 * that can call the protocol back says so; after ::GNIO_ERR_CANCELLED the
 * caller must not use the pointer again. A driver that only ever destroys a
 * connection itself never sees it.
 */

#ifndef GHOTI_IO_GNIO_CONN_H
#define GHOTI_IO_GNIO_CONN_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/net/tls.h>
#include <ghoti.io/cutil/loop.h>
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
 * Every function must be non-NULL, except `unsent` and `unacked`, which a
 * transport that cannot tell leaves NULL. None blocks: one that cannot move a byte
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
  /**
   * Release the transport. Called once, when the connection ends. With
   * @p abortive false the close is orderly: the connection's FIN has gone
   * out after every byte it queued, and it discarded no byte the peer sent.
   * With @p abortive true something was cut short (queued output dropped,
   * received bytes unread, a timeout, a failure), and a socket transport
   * resets the connection rather than letting the peer read a truncated
   * stream as a complete one.
   */
  void (*close)(void * ctx, bool abortive);
  /**
   * Bytes `write` has taken that the transport has not yet passed on: a
   * socket transport's write still in flight. While it is above zero the
   * connection does not count its output as sent: `on_drain` waits, the FIN
   * waits (so it always follows the last byte), and the write rule goes on
   * measuring. A driver calls gnio_conn_writable() when it falls. NULL
   * means the transport passes every byte on at once, as the scripted one
   * does.
   */
  size_t (*unsent)(void * ctx);
  /**
   * Bytes (and the FIN) the transport has passed on that the peer has not
   * yet acknowledged; 0 once it has acknowledged all of them, and 0 when
   * the transport cannot tell. A staged close starts its time bound when
   * this is 0 after the FIN (see gnio_conn_close_staged()); nothing reports
   * the change, so the connection asks again every few milliseconds while
   * it waits. NULL means the transport cannot tell.
   */
  size_t (*unacked)(void * ctx);
} GNIO_Transport;

/**
 * @brief How a connection ended, reported once to the protocol by `on_end`
 *        and readable afterwards with gnio_conn_end_reason().
 */
typedef enum {
  GNIO_END_OPEN = 0, ///< Not ended; only gnio_conn_end_reason() returns it.
  GNIO_END_CLOSED,   ///< Both sides closed their sending side; all sent.
  GNIO_END_LOCAL,    ///< Closed by the protocol, or by gnio_conn_destroy().
  GNIO_END_RESET,    ///< The peer reset the connection.
  GNIO_END_IO,       ///< The transport failed.
  GNIO_END_OOM,      ///< A buffer the connection needed was refused.
  /**
   * Closed by the protocol (gnio_conn_close()) because one of its own limits
   * was passed: a line, a header or a body too long. The connection never
   * chooses this reason itself; its own bound on output refuses a write
   * instead (::GNIO_ERR_LIMIT), leaving the decision to the protocol.
   */
  GNIO_END_LIMIT,
  GNIO_END_DEADLINE, ///< The deadline passed.
  GNIO_END_READ_STALL,  ///< No byte arrived for the read rule's stall time.
  GNIO_END_READ_RATE,   ///< Too few bytes arrived in a read-rule window.
  GNIO_END_WRITE_STALL, ///< The peer took no byte for the write rule's stall.
  GNIO_END_WRITE_RATE,  ///< The peer took too few bytes in a write window.
  /**
   * A staged close (gnio_conn_close_staged()) reached its time bound before
   * the peer closed: the connection was closed as an orderly one, its FIN
   * sent (and, where the transport can tell, acknowledged).
   */
  GNIO_END_LINGER_TIMEOUT,
  /**
   * A staged close discarded more than its byte bound: the peer went on
   * sending, and the connection was reset, since bytes it sent were left
   * unread.
   */
  GNIO_END_LINGER_LIMIT,
  /**
   * The server stopped, and the connection was still open at the end of the
   * stop's drain time (see gnio_server_stop()); it was reset, as whatever
   * it was doing was cut short.
   */
  GNIO_END_STOPPED,
  /**
   * TLS failed: the peer's records or handshake were refused, or it sent a
   * fatal alert. gnio_conn_tls_failure() and gnio_conn_tls_alert() say how;
   * neither ever carries a secret. Over a socket of this library's (a
   * listener's connection or a dialed one) the alert that tells the peer why
   * is still sent after the connection has ended, and the socket closes a
   * moment later, as `documentation/design.md` says under *Failure*. Another
   * transport was given the alert if it took it at once.
   */
  GNIO_END_TLS_FAILED,
  /**
   * The peer's stream ended without a close_notify, after every plaintext
   * byte it carried had been delivered. Never reported as `on_read_eof`:
   * the data may have been cut short (RFC 8446 section 6.1).
   */
  GNIO_END_TLS_TRUNCATED,
  /**
   * Plaintext had been read past a protocol's TLS upgrade command, and the
   * upgrade was refused (RFC 3207 section 4.2); the connection was reset.
   */
  GNIO_END_TLS_INJECTED,
  /**
   * The TLS handshake did not complete within its deadline
   * (`GNIO_Timeouts.handshake_ms`, a revocation suspension included). The
   * connection was closed with a FIN and no alert.
   */
  GNIO_END_HANDSHAKE_DEADLINE,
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

/** @brief Which of a connection's timers fired. */
typedef enum {
  GNIO_TIMEOUT_DEADLINE = 0, ///< The deadline (gnio_conn_set_deadline()).
  GNIO_TIMEOUT_READ_STALL,   ///< The read rule's stall time.
  GNIO_TIMEOUT_READ_RATE,    ///< The read rule's minimum over a window.
  GNIO_TIMEOUT_WRITE_STALL,  ///< The write rule's stall time.
  GNIO_TIMEOUT_WRITE_RATE,   ///< The write rule's minimum over a window.
  GNIO_TIMEOUT_COUNT         ///< Number of kinds; not itself one.
} GNIO_Timeout;

/**
 * @brief A static name for a timeout kind, never NULL; "unknown" for a value
 *        outside the enum.
 *
 * @param which The kind.
 * @return The name.
 */
GNIO_API const char * gnio_timeout_string(GNIO_Timeout which);

/**
 * @brief A progress rule: how slowly a peer may send, or take, bytes.
 *
 * Measured on the monotonic clock in fixed windows: the first starts when the
 * grace ends, and each later one where the last ended - never at the last
 * byte, so a peer cannot keep a window open by sending one byte just before
 * it closes. A window in which fewer than `min_bytes` moved fires the rate
 * timeout at its end; a window must ask for at least one byte. Separately,
 * `stall_ms` with no byte at all fires the stall timeout. A rule fires once,
 * and is set again to re-arm it.
 */
typedef struct GNIO_Progress {
  uint64_t grace_ms;  ///< From when the rule is set to the first window.
  uint64_t window_ms; ///< A window's length; 0 means no rate check.
  uint64_t min_bytes; ///< Bytes required per window; at least 1 with a window.
  uint64_t stall_ms;  ///< Longest gap between bytes; 0 means no stall check.
} GNIO_Progress;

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
   * its greeting. On a connection started with TLS from the first byte
   * (gnio_conn_start_tls()), this comes when the handshake completes; one
   * whose handshake fails or runs out of time ends without it, and gets
   * only `on_end`. May be NULL.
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
   * its output is sent. Not called if the connection ends while the protocol
   * has paused reading (see `on_hangup`). May be NULL.
   */
  void (*on_read_eof)(GNIO_Conn * conn, void * ctx);
  /**
   * While the protocol has paused reading, the peer closed its sending side.
   * @p held bytes are still held, and will be delivered, followed by
   * `on_read_eof`, when the protocol resumes; this is the early notice, so a
   * protocol waiting on its own work can learn that the peer has gone. If
   * the protocol has closed its own sending side (gnio_conn_shutdown_write()),
   * or closes it before resuming, both sides are closed and the connection
   * ends (::GNIO_END_CLOSED) with the held bytes discarded: nothing could be
   * answered. A reset while paused ends the connection instead (`on_end`).
   * May be NULL.
   */
  void (*on_hangup)(GNIO_Conn * conn, void * ctx, size_t held);
  /** Every byte written has been taken by the transport. During a TLS
   *  handshake nothing can be written, so a drain due then (the plaintext
   *  queued before an upgrade has gone) waits, and comes once, after
   *  `on_tls_ready`. May be NULL. */
  void (*on_drain)(GNIO_Conn * conn, void * ctx);
  /**
   * The connection has ended, for @p reason; its buffers are released and
   * its transport closed. The last callback. Not called for a connection
   * that was never started: closing or destroying one only releases it.
   * Called without `on_open` before it for a connection whose TLS handshake
   * did not complete. May be NULL.
   */
  void (*on_end)(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason);
  /**
   * A timer fired (@p which); it is disarmed, and the protocol decides: close
   * with a response of its own, set it again, or let the connection go on.
   * NULL means the connection ends at once with the matching reason
   * (::GNIO_END_DEADLINE and so on).
   */
  void (*on_timeout)(GNIO_Conn * conn, void * ctx, GNIO_Timeout which);
  /**
   * The server that accepted the connection is stopping (gnio_server_stop()):
   * the protocol finishes what it has in hand and closes, before the stop's
   * drain time ends, when every connection still open is ended with
   * ::GNIO_END_STOPPED. Called once, and only for a connection a listener
   * made. NULL means the connection goes on until it ends or the drain time
   * does.
   */
  void (*on_stop)(GNIO_Conn * conn, void * ctx);
  /**
   * A TLS upgrade (gnio_conn_start_tls() on a started connection) completed
   * its handshake: plaintext flows again, now over TLS. Runs on the loop
   * thread; the protocol may close or destroy the connection inside it, and
   * if it destroys it the call that ran it returns ::GNIO_ERR_CANCELLED, as
   * for every callback. For TLS from the
   * start, `on_open` is this event. May be NULL.
   */
  void (*on_tls_ready)(GNIO_Conn * conn, void * ctx);
  /**
   * The peer asked to renegotiate, which tls never does: it answers with a
   * warning no_renegotiation and the connection goes on, up to the cap on
   * such attempts (::GTLS_Limits::max_renegotiations). TLS 1.2 only. Called
   * once after each read that raised gtls_conn_renegotiation_attempts(),
   * whether or not the read carried application data, while reading is paused
   * too, and before any byte of that read is delivered; after `on_open` or
   * `on_tls_ready` when the attempt arrived with the end of the handshake. A
   * protocol that forbids renegotiation closes the connection here (HTTP/2,
   * RFC 9113 section 9.2.1). Not called for a read that also fails the
   * connection, one past the cap included. May be NULL.
   */
  void (*on_tls_renegotiation)(GNIO_Conn * conn, void * ctx);
  /**
   * A post-handshake authentication asked for with
   * gnio_conn_tls_request_client_auth() has an outcome: @p status is
   * ::GTLS_CLIENT_AUTH_AUTHENTICATED, ::GTLS_CLIENT_AUTH_DECLINED or
   * ::GTLS_CLIENT_AUTH_REFUSED. Called once for each request that is
   * decided, on the loop thread, after the answer has been taken and before
   * anything that followed it is read: plaintext `tls` held when the answer
   * completed is delivered after this call, and may have preceded the
   * answer on the wire. gnio_conn_tls_peer_chain(), gnio_conn_tls_client_auth()
   * and gnio_conn_tls_revocation() report the new identity from here on.
   * After a refusal the connection ends with ::GNIO_END_TLS_FAILED once this
   * returns. Not called for a request the connection's end abandons (a
   * Finished that failed to verify leaves ::GTLS_CLIENT_AUTH_PENDING and
   * fails the connection), nor for a connection that ended first.
   * May be NULL.
   */
  void (*on_tls_client_auth)(GNIO_Conn * conn, void * ctx,
      GTLS_ClientAuthStatus status);
  /**
   * The server gave this client connection a session to resume with. Called
   * once for each one, on the loop thread, in the order they came: after
   * `on_open` or `on_tls_ready`, and before any byte the same read brought.
   * @p session is the protocol's from here, to give back with
   * gnio_tls_session_release(). One there is no memory for is lost and not
   * told: resuming only saves time. NULL if the protocol keeps none; nothing
   * is made then.
   */
  void (*on_tls_session)(GNIO_Conn * conn, void * ctx,
      GNIO_TlsSession * session);
  /**
   * The next @p len bytes `tls` accepted as early data (a TLS 1.3 server;
   * 0-RTT, RFC 9846 section 2.3), in order. **These bytes may have been
   * replayed**: whoever recorded the connection can send them again, so a
   * protocol acts on them only where doing it twice does no harm (RFC 8470).
   * They come before any byte `on_data` delivers, at most `hold_bytes` a
   * call, and valid only during it.
   *
   * Called while the handshake runs, and so **before `on_open`** (before
   * `on_tls_ready` for an upgrade), when what `tls` has of them arrives ahead
   * of the client's Finished; and after it for what was received then and not
   * yet delivered because reading was paused. A write made before the
   * handshake completes is ::GNIO_ERR_REFUSED, as every write then is.
   * A connection that fails in the handshake ends with `on_end` and no
   * further call of this one.
   *
   * NULL, the default, delivers them through `on_data` instead, after
   * `on_open` or `on_tls_ready`: nothing is acted on until the handshake has
   * shown the peer to be live.
   */
  void (*on_early_data)(GNIO_Conn * conn, void * ctx, const uint8_t * data,
      size_t len);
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
 *        `on_end` if it was started) if it has not ended.
 *
 * May be called from inside a callback; the connection is then freed when
 * the outermost call into it returns, and that call returns
 * ::GNIO_ERR_CANCELLED. NULL does nothing.
 *
 * @param conn The connection.
 */
GNIO_API void gnio_conn_destroy(GNIO_Conn * conn);

/**
 * @brief Start the connection: `on_open`, then whatever the transport
 *        already holds is read.
 *
 * @param conn The connection.
 * @return ::GNIO_OK;
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for NULL, or a connection already started or
 *         ended.
 */
GNIO_API GNIO_Result gnio_conn_start(GNIO_Conn * conn);

/**
 * @brief The driver: the transport may have bytes, an end of stream or a
 *        reset to read. Reads until it would block (or the holding buffer is
 *        full), calling the protocol back.
 *
 * @param conn The connection.
 * @return ::GNIO_OK;
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for NULL or a connection not started or already
 *         ended.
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
 *         ::GNIO_ERR_REFUSED during a TLS handshake (gnio_conn_start_tls()),
 *         with nothing queued: write again after `on_tls_ready` (or
 *         `on_open`, when TLS ran from the start);
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for a NULL @p conn, NULL @p data with a nonzero
 *         @p len, or a connection not started, ended, or shut for writing.
 */
GNIO_API GNIO_Result gnio_conn_write(GNIO_Conn * conn, const uint8_t * data,
    size_t len);

/**
 * @brief Close the sending side once every queued byte has been sent: the
 *        half-close. Reading goes on until the peer closes too.
 *
 * The connection ends cleanly (::GNIO_END_CLOSED) once both sides have
 * closed: when the peer's end of stream has been delivered, or, if the
 * protocol has paused reading, as soon as the peer's close has been seen
 * (`on_hangup`), with any bytes still held discarded. Calling it again
 * changes nothing.
 *
 * @param conn The connection.
 * @return ::GNIO_OK;
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for NULL or a connection not started or already
 *         ended.
 */
GNIO_API GNIO_Result gnio_conn_shutdown_write(GNIO_Conn * conn);

/**
 * @brief Close in stages: send what is queued, close the sending side, then
 *        read and discard what the peer still sends, within the bounds
 *        given, before closing.
 *
 * The staged (lingering) close. A protocol that closes while the peer may
 * still be sending (a request in flight behind the one just answered) would
 * otherwise close with unread bytes, and a socket closed so resets the
 * connection: the reset can reach the peer before it has read the answer,
 * which is then lost. Closing the sending side first and reading on gives
 * the peer the answer and the end of the stream in order (RFC 9293,
 * sections 3.6 and 3.6.1).
 *
 * From this call on the protocol is told of no more bytes: those held and
 * those still to come are read and discarded, and neither `on_data`,
 * `on_read_eof` nor `on_hangup` is called; the read rule stops. The queued
 * output is sent, then the FIN. The connection then ends at the first of:
 *
 * - the peer closes its side: ::GNIO_END_CLOSED, an orderly close;
 * - @p linger_ms pass after the peer acknowledged everything sent, the FIN
 *   included, or after the FIN went out without that acknowledgment:
 *   ::GNIO_END_LINGER_TIMEOUT, an orderly close (the stream the peer was
 *   given is complete);
 * - more than @p linger_bytes are discarded: ::GNIO_END_LINGER_LIMIT, an
 *   abortive close (bytes the peer sent are left unread).
 *
 * The time bound starts when the peer has the whole stream: what it sent is
 * read on for @p linger_ms from the moment its acknowledgment of the last
 * byte and the FIN arrives, so that a long answer still crossing a slow path
 * does not use up the time the peer has to read it. The wait for that
 * acknowledgment is bounded by @p linger_ms too, counted from the FIN, so a
 * staged close never reads on for more than twice @p linger_ms after its
 * FIN. Where the transport cannot tell what the peer has acknowledged
 * (`unacked` NULL, or 0), the time bound runs from the FIN. The socket
 * transport the server gives its connections tells on Linux (the socket's
 * unacknowledged send queue, `SIOCOUTQ`); on every other platform it cannot
 * tell, and the time bound runs from the FIN.
 *
 * The bounds are the protocol's own: how long and how much to wait depends
 * on what the protocol expects the peer to send, so this library has no
 * default for either. Until the FIN goes out the protocol's deadline and
 * write rule still apply, and bound the sending of what was queued. From
 * the FIN on, the protocol has closed: neither its deadline nor its read or
 * write rule calls `on_timeout` again, and only these bounds apply.
 *
 * During a TLS handshake (gnio_conn_start_tls(), before `on_tls_ready`) no
 * close_notify can be sent: the connection ends at once with
 * ::GNIO_END_LOCAL, with a FIN and no alert, and gives its handshake count
 * back in the call; the bounds are not used.
 *
 * @param conn The connection.
 * @param linger_ms How long to read after the peer acknowledged the FIN
 *        (or after the FIN, where that cannot be told); 0 closes as soon as
 *        it has.
 * @param linger_bytes How many bytes to discard, counted from this call,
 *        before giving up on the peer.
 * @return ::GNIO_OK;
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for NULL, a connection not started or ended,
 *         or a second staged close. One already shut for writing
 *         (gnio_conn_shutdown_write()) may still be closed in stages: its
 *         FIN is already out, so its bounds run from the call (the time
 *         bound from the call, or from the acknowledgment if the peer has
 *         not yet acknowledged everything).
 */
GNIO_API GNIO_Result gnio_conn_close_staged(GNIO_Conn * conn,
    uint64_t linger_ms, uint64_t linger_bytes);

/**
 * @brief Close a stream that is being cut short: send what was already
 *        written, then the FIN, and over TLS no close_notify.
 *
 * For a protocol whose message ends at the close and that cannot finish it.
 * The peer receives every byte written before the call, and then a TLS peer
 * sees a stream that ended without close_notify, which it must not take for a
 * complete one (RFC 8446, section 6.1). gnio_conn_close() would discard the
 * bytes not yet sent, and gnio_conn_shutdown_write() or
 * gnio_conn_close_staged() would send close_notify after them.
 *
 * **On a cleartext connection** the peer sees the bytes and a FIN, which
 * looks the same as a complete stream: nothing in the transport can say
 * otherwise. A protocol that needs the mark there has to carry it in its own
 * framing.
 *
 * **Bounds.** @p send_ms bounds the sending: if the FIN has not gone out that
 * long after the call, the connection ends with ::GNIO_END_DEADLINE, an
 * abortive close, without asking `on_timeout`. It goes out in the call, or
 * the connection ends in it, when @p send_ms is 0. ::GNIO_NEVER sets no bound
 * of its own, leaving the protocol's deadline and write rule, which apply
 * until the FIN whatever @p send_ms is. From the FIN on, the close is a staged
 * one: gnio_conn_close_staged() describes @p linger_ms, @p linger_bytes, the
 * discarding of what the peer sends, and the end reasons
 * (::GNIO_END_CLOSED, ::GNIO_END_LINGER_TIMEOUT, ::GNIO_END_LINGER_LIMIT). So
 * a peer that does not read holds the connection for at most @p send_ms and
 * twice @p linger_ms.
 *
 * During a TLS handshake it does as gnio_conn_close_staged() does there.
 *
 * @param conn The connection.
 * @param send_ms How long the sending may take, from the call.
 * @param linger_ms As for gnio_conn_close_staged().
 * @param linger_bytes As for gnio_conn_close_staged().
 * @return ::GNIO_OK;
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for NULL, a connection not started or ended, one
 *         already shut for writing (gnio_conn_shutdown_write()), whose stream
 *         has been declared complete, or one already closed in stages.
 */
GNIO_API GNIO_Result gnio_conn_close_truncated(GNIO_Conn * conn,
    uint64_t send_ms, uint64_t linger_ms, uint64_t linger_bytes);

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
 * @return ::GNIO_OK (also if not paused);
 *         ::GNIO_ERR_CANCELLED if the protocol destroyed the connection
 *         during the call (it is freed; do not use @p conn again);
 *         ::GNIO_ERR_INVALID for NULL or an ended connection.
 */
GNIO_API GNIO_Result gnio_conn_resume_read(GNIO_Conn * conn);

/**
 * @brief End the connection now: queued output is discarded, the transport
 *        closed, and `on_end` called with @p reason (if it was started).
 *
 * @param conn The connection.
 * @param reason Why; one of ::GNIO_EndReason other than ::GNIO_END_OPEN.
 * @return ::GNIO_OK; ::GNIO_ERR_CANCELLED if `on_end` destroyed the
 *         connection (it is freed); ::GNIO_ERR_INVALID for NULL, an ended
 *         connection, or a reason out of range.
 */
GNIO_API GNIO_Result gnio_conn_close(GNIO_Conn * conn, GNIO_EndReason reason);

/**
 * @brief Set the connection's deadline, an absolute time on the monotonic
 *        clock; ::GNIO_NEVER clears it.
 *
 * It fires once, at the end of the first outermost call into the connection
 * (gnio_conn_tick(), or any other call that moves bytes) at or after that
 * time; gnio_conn_next_wakeup() tells the driver when to tick. It is never
 * compared with the wall clock, so setting the system clock neither fires
 * nor delays it. Set from `on_timeout` to a time already passed, it fires at
 * the next call, not again within the same one.
 *
 * @param conn The connection.
 * @param at_ms When, in the clock's monotonic milliseconds.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for NULL or an ended connection.
 */
GNIO_API GNIO_Result gnio_conn_set_deadline(GNIO_Conn * conn, uint64_t at_ms);

/**
 * @brief The deadline set, or ::GNIO_NEVER.
 *
 * @param conn The connection; NULL gives ::GNIO_NEVER.
 * @return The time.
 */
GNIO_API uint64_t gnio_conn_deadline(const GNIO_Conn * conn);

/**
 * @brief Set, replace or (with NULL) clear the read progress rule.
 *
 * It measures the peer: it runs while the connection is reading, and is
 * suspended while the protocol has paused reading and after the peer's end of
 * stream; on resume a new window starts. Setting it starts its grace now.
 *
 * @param conn The connection.
 * @param rule The rule, copied; NULL clears it.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL or ended @p conn, a
 *         rule with neither a `window_ms` nor a `stall_ms`, or one with a
 *         `window_ms` and a `min_bytes` of 0 (which would wake the driver
 *         every window to check nothing).
 */
GNIO_API GNIO_Result gnio_conn_set_read_progress(GNIO_Conn * conn,
    const GNIO_Progress * rule);

/**
 * @brief Set, replace or (with NULL) clear the write progress rule.
 *
 * It measures the bytes the transport takes, and runs only while output is
 * waiting; once all is taken it is suspended, and the next write starts a
 * new window.
 *
 * @param conn The connection.
 * @param rule The rule, copied; NULL clears it.
 * @return As gnio_conn_set_read_progress().
 */
GNIO_API GNIO_Result gnio_conn_set_write_progress(GNIO_Conn * conn,
    const GNIO_Progress * rule);

/**
 * @brief When the connection next needs gnio_conn_tick(): the earliest of its
 *        deadline, its running progress rules, a TLS handshake's own deadline,
 *        and the bounds of a close in progress, on the monotonic clock.
 *
 * @param conn The connection; NULL gives ::GNIO_NEVER.
 * @return The time, or ::GNIO_NEVER when nothing is armed or the connection
 *         is not started or has ended. A driver waits until then (or until
 *         I/O) and ticks.
 */
GNIO_API uint64_t gnio_conn_next_wakeup(const GNIO_Conn * conn);

/**
 * @brief The driver: time has passed. Fires every timer that is due, in the
 *        order deadline, read stall, read rate, write stall, write rate, each
 *        at most once per call.
 *
 * @param conn The connection.
 * @return As gnio_conn_readable().
 */
GNIO_API GNIO_Result gnio_conn_tick(GNIO_Conn * conn);

/**
 * @brief The connection's clock, now, in monotonic milliseconds.
 *
 * @param conn The connection; NULL gives 0.
 * @return The time.
 */
GNIO_API uint64_t gnio_conn_now_ms(const GNIO_Conn * conn);

/**
 * @brief The event loop a connection runs on, whether a listener accepted it or
 *        a dialer made it: every callback comes on that loop's thread, and a
 *        timer or a posted operation of the loop's runs beside them.
 *
 * Known from the connection's start until its `on_end` returns, and so in every
 * callback and in a fetcher's `start` and `cancel` (::GNIO_TlsFetcher). Later the
 * loop may be gone, and what this returns is not to be used.
 *
 * @param conn The connection.
 * @return The loop; NULL for NULL, and for a connection on no loop (one over a
 *         transport of the caller's, a scripted one among them).
 */
GNIO_API GCU_Loop * gnio_conn_loop(const GNIO_Conn * conn);

/**
 * @brief Bytes queued for the peer and not yet taken by the transport.
 *
 * Over TLS, the plaintext queued and the ciphertext `tls` holds, together.
 * gnio_conn_write() admits a write only when this plus its length fits in
 * `max_output_bytes`, so over plaintext the count never passes the bound.
 * Over TLS it can, by what `tls` adds on its own: the record framing of what
 * was admitted (at most 256 bytes and a 5-byte header for each record of up
 * to 16 KiB, RFC 8446 section 5.2), and its own messages (the handshake's,
 * alerts, tickets, key updates), which `tls` bounds with its own
 * `GTLS_Limits.max_output_bytes`. Plaintext is sealed only once the
 * transport has taken every record before it, so writes made while the peer
 * is slow are counted as plaintext and sealed together into full records:
 * many small writes cost the bound their bytes, not a record's framing
 * each. At a small bound the framing is a large share: a bound of 1000
 * admits a little under 1000 bytes of small writes, the first of which
 * went out sealed, and the count can pass the bound by up to 261 bytes.
 *
 * @param conn The connection; NULL gives 0.
 * @return The count.
 */
GNIO_API size_t gnio_conn_output_buffered(const GNIO_Conn * conn);

/**
 * @brief Bytes read from the transport so far: ciphertext, over TLS. A PROXY
 *        header is read before the connection exists and is not among them.
 *
 * What ::GNIO_EndReport.bytes_in reports for this connection; inside `on_end`
 * it is already that figure.
 *
 * @param conn The connection; NULL gives 0.
 * @return The count.
 */
GNIO_API uint64_t gnio_conn_bytes_in(const GNIO_Conn * conn);

/**
 * @brief Bytes the transport has taken so far: ciphertext, over TLS.
 *
 * What ::GNIO_EndReport.bytes_out reports for this connection; inside
 * `on_end` it is already that figure.
 *
 * @param conn The connection; NULL gives 0.
 * @return The count.
 */
GNIO_API uint64_t gnio_conn_bytes_out(const GNIO_Conn * conn);

/**
 * @brief Milliseconds on the connection's clock since it was accepted (or,
 *        dialed, since its connection was made).
 *
 * It stops when the connection ends: inside `on_end` and afterwards it is
 * ::GNIO_EndReport.duration_ms.
 *
 * @param conn The connection; NULL, or one not started, gives 0.
 * @return The age.
 */
GNIO_API uint64_t gnio_conn_age_ms(const GNIO_Conn * conn);

/**
 * @brief The most bytes gnio_conn_write() would accept now: the room left
 *        under `max_output_bytes`.
 *
 * A protocol that writes in units of its own (frames, records) sizes the
 * next one by it rather than learning the bound from a refusal. The budget
 * may still refuse the buffer (::GNIO_ERR_OOM).
 *
 * @param conn The connection; NULL gives 0.
 * @return The room; 0 for a connection not started, ended, shut for writing,
 *         or still in its TLS handshake.
 */
GNIO_API size_t gnio_conn_output_room(const GNIO_Conn * conn);

/**
 * @brief Bytes held while reading is paused.
 *
 * Over TLS this includes early data received and not yet delivered
 * (GNIO_ConnHandler::on_early_data), which `tls` holds, bounded by the
 * allowance it grants.
 *
 * @param conn The connection; NULL gives 0.
 * @return The count: never above `hold_bytes`, plus the early data `tls`
 *         holds; and, over TLS, once the peer has ended its side, plus what
 *         `tls` had already decrypted.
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

/**
 * @brief Run the connection over TLS, from the start or as an upgrade.
 *
 * **From the start.** On a connection not yet started, this starts it with
 * TLS under the protocol: the handshake runs first, and `on_open` is called
 * when it completes, not before. Until then nothing is delivered, and
 * gnio_conn_write() is ::GNIO_ERR_REFUSED. A handshake that fails or runs
 * out of time ends the connection with `on_end` alone: the protocol was
 * never opened. On a listener that serves TLS the server calls this itself.
 *
 * **As an upgrade.** On a started connection, from the protocol's upgrade
 * command (STARTTLS): plaintext the protocol queued before the call is sent
 * first, as it is, and every byte after it is TLS. `on_tls_ready` reports
 * the end of the handshake; until then nothing is delivered, writes are
 * ::GNIO_ERR_REFUSED and `on_drain` waits. Plaintext already read past the
 * command - bytes the protocol has and has not acted on (@p start
 * `trailing`), bytes held while paused, or bytes a `GNIO_FiberConn` has that
 * its fiber has not read - cannot be trusted (RFC 3207 section 4.2): the upgrade is refused
 * with ::GNIO_ERR_REFUSED and the connection ends at once, abortively, with
 * ::GNIO_END_TLS_INJECTED. No byte the connection read before the upgrade
 * is ever given to TLS, and none is delivered after it. Bytes past the
 * command that it had not yet read (it reads at most `hold_bytes` at a time)
 * are read afterwards as TLS, and fail the handshake
 * (::GNIO_END_TLS_FAILED): still nothing is delivered. The peer's end of
 * stream before the handshake completes ends the connection with
 * ::GNIO_END_CLOSED, abortively, with no `on_open` or `on_tls_ready`.
 *
 * Either way, until the handshake completes the transport is read and TLS
 * fed whatever the protocol's pause (`documentation/design.md`, *TLS*). The
 * handshake must complete within its deadline, counted from @p start
 * `start_ms` (::GNIO_END_HANDSHAKE_DEADLINE), and is counted against the
 * loop's handshake cap; past the cap the connection ends at once with
 * ::GNIO_END_LIMIT. Afterwards pause, resume, the output bound, deadlines,
 * progress rules and the staged close keep their meaning over plaintext;
 * the output bound counts plaintext queued and ciphertext not yet taken by
 * the transport (gnio_conn_output_buffered()). gnio_conn_shutdown_write() and gnio_conn_close_staged()
 * send a close_notify after the last plaintext byte and before the FIN; an
 * abortive end sends no alert. The end of the peer's stream is reported as
 * `on_read_eof` only after its close_notify: without one the connection
 * ends with ::GNIO_END_TLS_TRUNCATED, after every plaintext byte has been
 * delivered and everything the protocol wrote meanwhile has been sent.
 *
 * The connection takes a reference to @p endpoint's current context and
 * gives it back when it ends. The endpoint's role is the connection's: a
 * server's takes no `host`, a client's requires one (a dial with TLS does
 * this itself). An upgrade as a client refuses the server's plaintext past
 * its go-ahead the same way (RFC 3207, section 4.2: what was learned before
 * TLS is discarded). A client
 * resumes a session it is given in @p start `session`, when the server takes
 * it (gnio_conn_tls_resumed()).
 *
 * May call the protocol back.
 *
 * @param conn The connection.
 * @param endpoint What TLS is served with.
 * @param start How; NULL for all defaults.
 * @return ::GNIO_OK; ::GNIO_ERR_REFUSED (an upgrade with plaintext past it;
 *         the connection has ended); ::GNIO_ERR_LIMIT (past the handshake
 *         cap; the connection has ended); ::GNIO_ERR_OOM (the connection
 *         has ended); ::GNIO_ERR_INVALID (a NULL argument, an ended or
 *         half-closed connection, one already over TLS, or a `host` the
 *         endpoint's role does not take); ::GNIO_ERR_IO (no random bytes
 *         could be had; the connection has ended); ::GNIO_ERR_INTERNAL (`tls`
 *         could not start the handshake; the connection has ended);
 *         ::GNIO_ERR_CANCELLED.
 */
GNIO_API GNIO_Result gnio_conn_start_tls(GNIO_Conn * conn,
    GNIO_TlsEndpoint * endpoint, const GNIO_TlsStart * start);

/**
 * @brief Resume a handshake suspended for revocation evidence (or a
 *        post-handshake authentication's check), once the
 *        fetcher has answered every want (`gtls_conn_revocation_answer()`)
 *        or marked it unavailable.
 *
 * Calls `gtls_conn_revocation_resume()` with the clock's Unix second and goes
 * on. On the connection's loop thread. May call the protocol back.
 *
 * @param conn The connection.
 * @return ::GNIO_OK (the handshake went on, or failed and the connection
 *         ended with ::GNIO_END_TLS_FAILED); ::GNIO_ERR_INVALID (no
 *         suspension is open, or a want is still open: nothing changed);
 *         ::GNIO_ERR_CANCELLED.
 */
GNIO_API GNIO_Result gnio_conn_tls_resume(GNIO_Conn * conn);

/**
 * @brief Ask the client for a certificate after the handshake (TLS 1.3, a
 *        server; `gtls_conn_request_client_auth()`).
 *
 * A pass-through, on the connection's loop thread: @p result is what `tls`
 * says, with the meanings its header gives (::GTLS_ERR_UNSUPPORTED when the
 * client did not offer the extension or ALPN selected `h2`,
 * ::GTLS_ERR_INVALID for TLS 1.2 or a context that does not allow it, an
 * outstanding request or an authenticated client, ::GTLS_ERR_LIMIT past the
 * context's bound or for lack of output room, and so on). The request is
 * written out by the call. While it is outstanding the connection goes on
 * reading and feeding `tls` whatever the protocol's pause (plaintext `tls`
 * would not hold is kept for the protocol, up to the holding bound), so the
 * client's answer stays reachable behind about 64 KiB of application data
 * sent ahead of it (48 KiB held by `tls`, `hold_bytes` by the connection)
 * and waits for the protocol to read behind more; the outcome is
 * `on_tls_client_auth`, told before the plaintext held behind the answer is
 * delivered, so that plaintext is the new identity's to parse, and a
 * protocol that serves several users on one connection must not ask. A
 * revocation check of the answer that waits for a fetcher suspends the
 * connection while it stays connected: reading, writing and closing go on,
 * and only the identity is withheld; gnio_conn_tls_resume() ends it.
 *
 * @param conn The connection.
 * @param mode ::GTLS_CLIENT_AUTH_REQUEST or ::GTLS_CLIENT_AUTH_REQUIRE.
 * @param result Receives tls's result when ::GNIO_OK is returned.
 * @return ::GNIO_OK (tls was asked; read @p result); ::GNIO_ERR_INVALID (a
 *         NULL argument, a connection not started, ended, closing, failed,
 *         without TLS, or whose handshake has not completed);
 *         ::GNIO_ERR_CANCELLED.
 */
GNIO_API GNIO_Result gnio_conn_tls_request_client_auth(GNIO_Conn * conn,
    GTLS_ClientAuthMode mode, GTLS_Result * result);

/** @brief Whether gnio_conn_start_tls() took the connection. NULL gives
 *         false. */
GNIO_API bool gnio_conn_is_tls(const GNIO_Conn * conn);

/*
 * The accessors below pass through to the `gtls_conn_*` accessor of the same
 * name, documented in `tls`'s headers. A connection that is not over TLS, or
 * has ended and been reported, gives `GTLS_ERR_INVALID` (or 0). Pointers they
 * return are valid until `on_end` returns.
 */

/** @brief The application protocol selected (`gtls_conn_alpn()`). */
GNIO_API GTLS_Result gnio_conn_tls_alpn(const GNIO_Conn * conn,
    const unsigned char ** protocol, size_t * len);
/** @brief The name the client sent (`gtls_conn_server_name()`); readable
 *         after a refusal for it, to log. */
GNIO_API GTLS_Result gnio_conn_tls_server_name(const GNIO_Conn * conn,
    const unsigned char ** name, size_t * len);
/** @brief The protocol version (`gtls_conn_version()`); 0 for none. */
GNIO_API uint16_t gnio_conn_tls_version(const GNIO_Conn * conn);
/** @brief Whether the handshake resumed an earlier session
 *         (`gtls_conn_resumed()`): no certificate was sent or checked in it.
 *         False before the handshake completes. */
GNIO_API bool gnio_conn_tls_resumed(const GNIO_Conn * conn);
/** @brief The cipher suite (`gtls_conn_suite()`); 0 for none. */
GNIO_API uint16_t gnio_conn_tls_suite(const GNIO_Conn * conn);
/** @brief The identity served (`gtls_conn_identity()`). */
GNIO_API GTLS_Result gnio_conn_tls_identity(const GNIO_Conn * conn,
    size_t * index);
/** @brief The leaf certificate of the identity served on this connection
 *         (`gtls_conn_local_certificate()`): of the context this connection
 *         took, whatever the endpoint has been given since. */
GNIO_API GTLS_Result gnio_conn_tls_local_certificate(const GNIO_Conn * conn,
    const unsigned char ** der, size_t * len);
/** @brief The client's certificate chain (`gtls_conn_peer_chain()`). */
GNIO_API GTLS_Result gnio_conn_tls_peer_chain(const GNIO_Conn * conn,
    GTLS_PeerChain * out);
/**
 * @brief Send bytes as TLS early data (RFC 8446, section 2.3), on a client's
 *        connection whose handshake is under way.
 *
 * The connection was started with a session that permits early data, by an
 * endpoint whose settings offer it, and asking for it
 * (GNIO_TlsStart::offer_early_data). gnio_conn_write() takes nothing until the
 * handshake is over; this takes what may go before that. A call that would take
 * the total past what the session and the settings permit takes nothing.
 *
 * **What is sent this way can be replayed** by anyone who records it, so give
 * only what may be acted on twice. **The server may refuse it**, and then has
 * not had it: once the handshake is over, gnio_conn_tls_early_status() says
 * which, and nothing is kept here to send again. A caller that sends it again
 * checks first that the protocol chosen is the one it wrote in.
 *
 * @param c The connection.
 * @param data The bytes.
 * @param len How many.
 * @param out_taken How many of them went, which may be fewer than @p len when
 *                  the output is full; zero when they are more than is
 *                  permitted. Set on ::GNIO_OK.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a missing argument or a connection
 *         that is not started or has ended; ::GNIO_ERR_REFUSED without TLS,
 *         without a session that permits early data, once the server has
 *         answered or the handshake is over; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_conn_write_early(GNIO_Conn * c, const uint8_t * data,
    size_t len, size_t * out_taken);

/**
 * @brief What became of a client's offer of early data.
 *
 * ::gtls_conn_early_status on the connection's `tls`; which bytes were early is
 * said by the call that delivers them (GNIO_ConnHandler::on_early_data).
 *
 * @param conn The connection.
 * @param out_status Receives a ::GTLS_EarlyStatus. Not NULL.
 * @return ::GTLS_OK, or ::GTLS_ERR_EARLY_REJECTED when it was offered and not
 *         accepted; ::GTLS_ERR_FAILED; ::GTLS_ERR_INVALID for NULL or a
 *         connection without TLS.
 */
GNIO_API GTLS_Result gnio_conn_tls_early_status(const GNIO_Conn * conn,
    GTLS_EarlyStatus * out_status);

/** @brief The outcome of client authentication
 *         (`gtls_conn_client_auth()`): what tells a certificate that was not
 *         asked for from one the client declined to send, which an empty
 *         chain does not. */
GNIO_API GTLS_Result gnio_conn_tls_client_auth(const GNIO_Conn * conn,
    GTLS_ClientAuthStatus * status, size_t * identity);
/** @brief The revocation check's report (`gtls_conn_revocation()`). */
GNIO_API GTLS_Result gnio_conn_tls_revocation(const GNIO_Conn * conn,
    GTLS_RevocationReport * out);
/** @brief Why TLS failed (`gtls_conn_failure()`). */
GNIO_API GTLS_Result gnio_conn_tls_failure(const GNIO_Conn * conn);
/** @brief The alert this end sent when it failed (`gtls_conn_alert()`); 0 for
 *         none. */
GNIO_API unsigned gnio_conn_tls_alert(const GNIO_Conn * conn);
/** @brief The fatal alert the peer sent (`gtls_conn_peer_alert()`), with
 *         ::GTLS_ERR_ALERT for a failure; 0 for none. */
GNIO_API unsigned gnio_conn_tls_peer_alert(const GNIO_Conn * conn);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_CONN_H
