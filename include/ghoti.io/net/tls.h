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
 * @file tls.h
 *
 * TLS under a protocol: the settings a listener (or a protocol's upgrade)
 * serves TLS with, the endpoint that turns them into reference-counted
 * contexts, the borrowed objects those contexts read, and the interface a
 * revocation fetcher implements.
 *
 * A ::GNIO_Conn runs over TLS without its protocol seeing records: `on_data`
 * delivers plaintext and gnio_conn_write() takes plaintext (`conn.h`,
 * gnio_conn_start_tls()). This header holds what the wrapping is configured
 * with. `documentation/design.md`, *TLS*, gives every rule with the clause it
 * comes from and every default with its reason.
 *
 * **Ownership.** An endpoint borrows nothing it is not given a
 * ::GNIO_TlsRef for. The trust store, the local OCSP responders, the status
 * store, the revocation store and the user data of the callbacks are each
 * wrapped in a ref, whose release callback runs once, when the last context
 * built from it is freed. The ::GTLS_ContextConfig a ::GNIO_TlsSettings
 * points at is read whenever a context is built from it: at creation, at a
 * swap, and at a ticket-key rotation, which rebuilds from the current
 * settings. It, the arrays it points at and the settings' `alpn` list must
 * therefore stay valid while those settings are current (until the next
 * swap, or the endpoint's destruction); the ::GNIO_TlsSettings struct itself
 * is copied. What `tls` itself borrows from it (the identities' private
 * keys) must stay valid until every context built from it is freed: give the
 * settings a `user_data` ref and free them from its release callback.
 *
 * **Threads.** gnio_tls_endpoint_swap(), gnio_tls_endpoint_rotate_ticket_key()
 * and gnio_tls_strict_in_effect() may be called from any thread while
 * connections on loop threads take and release contexts; the endpoint keeps
 * its own lock. Creating and destroying an endpoint are not thread-safe.
 */

#ifndef GHOTI_IO_GNIO_TLS_H
#define GHOTI_IO_GNIO_TLS_H

#include <ghoti.io/net/macros.h>

#include <ghoti.io/net/allocator.h>
#include <ghoti.io/net/core.h>
#include <ghoti.io/tls/tls.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GNIO_Conn GNIO_Conn;

/**
 * @brief A borrowed object, held by reference.
 *
 * Made with a count of one, the caller's. Each context built from settings
 * that name it takes one more, and gives it back when the context is freed.
 * When the last is given back the release callback runs, once.
 */
typedef struct GNIO_TlsRef GNIO_TlsRef;

/**
 * @brief Called once, when the last reference to a ::GNIO_TlsRef is given
 *        back.
 *
 * That is the thread the last context holding it was freed on: a loop
 * thread, when the last connection holding that context ended there, or the
 * caller's own, at a swap or the endpoint's destruction. It must not call
 * into the endpoint.
 *
 * @param user The `user` given to gnio_tls_ref_create().
 * @param object The object the ref wraps.
 */
typedef void (*GNIO_TlsReleaseFn)(void * user, void * object);

/**
 * @brief Wrap a borrowed object in a ref.
 *
 * @param allocator NULL for cutil's default. Kept; it must outlive the ref.
 * @param object The object; not NULL.
 * @param release Called once at the last release; NULL for none.
 * @param user Passed to @p release.
 * @param out_ref Receives the ref, holding the caller's one reference.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL @p object or
 *         @p out_ref; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_tls_ref_create(const GNIO_Allocator * allocator,
    void * object, GNIO_TlsReleaseFn release, void * user,
    GNIO_TlsRef ** out_ref);

/**
 * @brief Give back the caller's reference.
 *
 * The ref is freed, and its release callback runs, when this was the last
 * reference; otherwise that happens when the last context holding it is
 * freed. The caller's reference is given back once: a second call while a
 * context still holds the ref is a defect this call detects, returning
 * ::GNIO_ERR_INVALID and changing nothing. After the ref is freed it is gone,
 * as any freed object is.
 *
 * @param ref The ref; NULL is ::GNIO_ERR_INVALID.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID.
 */
GNIO_API GNIO_Result gnio_tls_ref_release(GNIO_TlsRef * ref);

/**
 * @brief The fetcher a context with `revocation_fetch` on hands each
 *        revocation suspension to.
 *
 * When `tls` suspends a handshake to wait for revocation evidence
 * (`gtls_conn_revocation_wanted()` reports a nonzero count), the connection
 * calls `start`. The fetcher obtains what each want names, hands each answer
 * in with `gtls_conn_revocation_answer()` or says it could not with
 * `gtls_conn_revocation_unavailable()`, on the connection's loop thread, and
 * then calls gnio_conn_tls_resume(). An answer refused with `GTLS_ERR_OOM`
 * leaves its want open: the fetcher then marks it unavailable, so that no
 * want is left open. The handshake deadline (`GNIO_Timeouts.handshake_ms`)
 * runs through the suspension, and ends a connection whose fetcher never
 * resumes it.
 *
 * Copied into each context; `ctx` must outlive every context built with it.
 */
typedef struct GNIO_TlsFetcher {
  /** Passed to both calls. */
  void * ctx;
  /**
   * A suspension began. @p conn, @p tls and every `GTLS_RevocationWant` read
   * from @p tls are valid until gnio_conn_tls_resume() is called or `cancel`
   * runs; copy anything kept past that. Runs on the loop thread, inside a
   * call into the connection; it may answer and resume at once, from inside
   * this call.
   */
  void (*start)(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls);
  /**
   * The connection ended while suspended. Called once, on the loop thread,
   * before the connection's `on_end`. It must not call into the connection,
   * and after it returns the fetcher never touches @p conn or @p tls again.
   */
  void (*cancel)(void * ctx, GNIO_Conn * conn, GTLS_Conn * tls);
} GNIO_TlsFetcher;

/** @brief How the server's identity is chosen by the name a client sends. */
typedef enum GNIO_SniStrict {
  /**
   * The default: strict when at least one identity has a name, and not
   * strict when none has (a server with one certificate and no names serves
   * every name). Resolved when a context is built; see
   * gnio_tls_strict_in_effect().
   */
  GNIO_SNI_STRICT_AUTO = 0,
  /**
   * A client that sends a name no identity matches is refused with
   * `unrecognized_name` (RFC 9325 section 3.7). Needs an identity with a
   * name: with none, the settings are refused; give the identities their
   * names, or choose ::GNIO_SNI_STRICT_AUTO or ::GNIO_SNI_STRICT_OFF.
   */
  GNIO_SNI_STRICT_ON = 1,
  /** A name no identity matches is served by the default identity. */
  GNIO_SNI_STRICT_OFF = 2,
} GNIO_SniStrict;

/**
 * @brief What TLS is served with. Fill it with gnio_tls_settings_default().
 *
 * The name and protocol choices are the listener's, not the TLS
 * configuration's: `config` must leave `alpn`, `alpn_count`,
 * `strict_server_name` and `require_server_name` unset, and set no store,
 * trust store or local responders except through the refs below. Settings
 * that do are refused (::GNIO_ERR_INVALID), and gnio_tls_settings_problem()
 * says why.
 */
typedef struct GNIO_TlsSettings {
  /** The TLS configuration: suites, groups, identities, revocation and the
   *  rest. Required. Read whenever a context is built (see the file's
   *  documentation). Its `role` is replaced by the endpoint's, and its ticket
   *  keys, when it names any, replace the endpoint's keyring. */
  const GTLS_ContextConfig * config;
  /** The application protocols, from the protocol: a server selects the
   *  first of these the client offered, and refuses a client whose list
   *  holds none of them (`no_application_protocol`, RFC 7301 section 3.2).
   *  A client that offers no list at all is served with no protocol
   *  selected (gnio_conn_tls_alpn() gives NULL and 0): there is no setting
   *  to refuse it in the handshake, so a protocol that needs ALPN checks
   *  that one was selected and closes otherwise. Copied when a context is
   *  built. NULL with 0 for none. */
  const char * const * alpn;
  /** How many. */
  size_t alpn_count;
  /** ::GNIO_SNI_STRICT_AUTO by default. */
  GNIO_SniStrict strict_server_name;
  /** A client that sends no name is served by the default identity. True by
   *  default; false refuses it (`missing_extension`, or
   *  `handshake_failure` under TLS 1.2). */
  bool serve_absent_name;
  /** The trust store (a `GCERT_TrustStore`) client certificates are checked
   *  against; NULL for none. */
  GNIO_TlsRef * trust;
  /** The locally trusted OCSP responders (an array of
   *  `GCERT_OcspLocalResponder`, `config->revocation_responder_count` long);
   *  NULL for none. */
  GNIO_TlsRef * responders;
  /** Held for as long as a context built from these settings lives, for the
   *  callbacks' user data and anything else the configuration borrows; its
   *  object is not read. NULL for none. */
  GNIO_TlsRef * user_data;
  /** The revocation fetcher. Required when `config` sets
   *  `revocation_fetch`, and not used otherwise. The struct is copied by the
   *  call that takes the settings (the endpoint keeps its own copy for the
   *  contexts it builds later, at a key rotation); its `ctx` is not, and
   *  must outlive every connection started under a context built from it. */
  const GNIO_TlsFetcher * fetcher;
} GNIO_TlsSettings;

/**
 * @brief Fill @p settings with the defaults: nothing set, strict SNI
 *        ::GNIO_SNI_STRICT_AUTO, an absent name served.
 *
 * @param settings The struct to fill; NULL does nothing.
 */
GNIO_API void gnio_tls_settings_default(GNIO_TlsSettings * settings);

/**
 * @brief Why @p settings would be refused, or NULL when they would not be.
 *
 * Checks what gnio_tls_endpoint_create() and gnio_tls_endpoint_swap() check,
 * this library's rules first and then `tls`'s own, by building a context with
 * cutil's default allocator and freeing it.
 *
 * @param settings The settings.
 * @param role `GTLS_ROLE_SERVER` or `GTLS_ROLE_CLIENT`.
 * @return A static description, never containing configuration data; NULL
 *         when the settings are accepted.
 */
GNIO_API const char * gnio_tls_settings_problem(
    const GNIO_TlsSettings * settings, GTLS_Role role);

/**
 * @brief Set @p config's suites and groups to the NIST SP 800-52 Rev. 2
 *        selection, and nothing else.
 *
 * TLS 1.3: `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. TLS 1.2:
 * the four ECDHE suites with AES-GCM, set here only when @p config's
 * `versions` enables TLS 1.2 (`tls` refuses a TLS 1.2 list on a context
 * without it). The endpoint recognizes the preset by its TLS 1.3 list and
 * completes it when it builds a context, so the order does not matter:
 * versions changed after this get the NIST TLS 1.2 list when TLS 1.2 is
 * enabled and no other list was set, and none when it is not. A TLS 1.2
 * list of the caller's own that names a suite the preset excludes is
 * refused (gnio_tls_settings_problem() says so). Groups: P-256 and P-384 (sections
 * 3.3.1.1, 3.3.1.2 and 3.4.2.2). No ChaCha20-Poly1305 and no X25519, which the
 * guideline does not list. The lists are static, so nothing is allocated.
 *
 * @param config The configuration to change; NULL does nothing.
 */
GNIO_API void gnio_tls_nist_preset(GTLS_ContextConfig * config);

/**
 * @brief TLS contexts, reference-counted, built from settings that can be
 *        swapped while connections run.
 */
typedef struct GNIO_TlsEndpoint GNIO_TlsEndpoint;

/** @brief What an endpoint is made from. */
typedef struct GNIO_TlsEndpointConfig {
  /** `GTLS_ROLE_SERVER`, for listeners and server-side upgrades, or
   *  `GTLS_ROLE_CLIENT`, for dialing and client-side upgrades. A client's
   *  settings leave `strict_server_name` AUTO and name no ticket keys,
   *  `status_store` is NULL, `serve_absent_name` is not read, and `alpn` is
   *  the list offered. */
  GTLS_Role role;
  /** The first settings. Required. */
  const GNIO_TlsSettings * settings;
  /** The status store (a `GTLS_StatusStore`) a server staples from; NULL for
   *  none. Passed into every context the endpoint builds, so that no swap
   *  can lose or replace it. */
  GNIO_TlsRef * status_store;
  /** The revocation store (a `GCERT_RevocationStore`); NULL for none. Passed
   *  into every context that checks a peer's certificate (a client's, and a
   *  server's with `client_auth` or `post_handshake_auth` set): `tls` refuses
   *  revocation settings on a server that checks none, and the store is
   *  evidence only for that check. */
  GNIO_TlsRef * revocation_store;
  /** What contexts and connections are allocated with: a server's budget
   *  allocator (gnio_budget_allocator() of gnio_server_budget()), so that
   *  TLS state is counted with the rest; NULL for cutil's default. Kept; it
   *  must outlive the endpoint. */
  const GNIO_Allocator * allocator;
} GNIO_TlsEndpointConfig;

/**
 * @brief Make an endpoint and its first context.
 *
 * The ticket keyring starts as `settings->config`'s keys, copied; NULL with 0
 * keys means no tickets are sealed until gnio_tls_endpoint_rotate_ticket_key()
 * adds a key.
 *
 * @param config The configuration.
 * @param out_endpoint Receives the endpoint.
 * @return ::GNIO_OK; ::GNIO_ERR_UNSUPPORTED for a role other than server
 *         or client;
 *         ::GNIO_ERR_INVALID for settings gnio_tls_settings_problem()
 *         describes, or a NULL argument; ::GNIO_ERR_LIMIT for more than
 *         `GTLS_TICKET_KEYS_MAX` keys; ::GNIO_ERR_OOM.
 */
GNIO_API GNIO_Result gnio_tls_endpoint_create(
    const GNIO_TlsEndpointConfig * config, GNIO_TlsEndpoint ** out_endpoint);

/**
 * @brief Build a context from @p settings and make it current: connections
 *        that start from now on use it.
 *
 * Connections that started under an earlier context keep it, and it is freed
 * when the last of them ends, never earlier. The stores given at creation go
 * into the new context too; settings whose configuration names a store of
 * its own are refused. When the configuration names ticket keys they replace
 * the keyring, and the old keys are wiped; when it names none the keyring
 * stays as it is.
 *
 * @param endpoint The endpoint.
 * @param settings The new settings.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID (nothing changes); ::GNIO_ERR_LIMIT;
 *         ::GNIO_ERR_OOM (nothing changes).
 */
GNIO_API GNIO_Result gnio_tls_endpoint_swap(GNIO_TlsEndpoint * endpoint,
    const GNIO_TlsSettings * settings);

/**
 * @brief Rotate the ticket keys (RFC 9325 section 3.4): add @p key and rebuild
 *        the current context with the new keyring, everything else as it is.
 *
 * `tls` seals with the newest valid key and opens with every unexpired one.
 * The new keyring is @p key, then every key already there whose `not_after`
 * is past @p now_unix, its `not_after` cut to `s + ticket_lifetime`, where
 * `s` is the second @p key starts sealing (the later of its `not_before` and
 * @p now_unix) and `ticket_lifetime` the configuration's (or `tls`'s
 * default). A ticket sealed under an older key just before `s` keeps opening
 * for its whole lifetime, and no longer. A key past its `not_after` is
 * dropped and its bytes in the endpoint are wiped. A context built before
 * this keeps its own copy of the keyring, the dropped key among it, until
 * the last connection started under it ends and it is freed (`tls` wipes
 * it then). The keyring is built in a block from the endpoint's allocator,
 * wiped before it is freed.
 *
 * @param endpoint The endpoint.
 * @param key The new key; copied.
 * @param now_unix The current Unix second.
 * @return ::GNIO_OK; ::GNIO_ERR_LIMIT when the keyring would pass
 *         `GTLS_TICKET_KEYS_MAX` (nothing changes); ::GNIO_ERR_INVALID (a
 *         NULL argument, a key whose name is already in the keyring, or
 *         `tls` refusing the keyring; nothing changes); ::GNIO_ERR_OOM
 *         (nothing changes).
 */
GNIO_API GNIO_Result gnio_tls_endpoint_rotate_ticket_key(
    GNIO_TlsEndpoint * endpoint, const GTLS_TicketKey * key,
    int64_t now_unix);

/**
 * @brief Whether the current context refuses a name no identity matches:
 *        ::GNIO_SNI_STRICT_AUTO resolved.
 *
 * @param endpoint The endpoint; NULL gives false.
 */
GNIO_API bool gnio_tls_strict_in_effect(const GNIO_TlsEndpoint * endpoint);

/**
 * @brief Destroy an endpoint, unless a context it built is still held.
 *
 * A context is held by each connection that started under it, and counts
 * until it has been freed, its refs' release callbacks included (which run
 * on the thread the last connection ended on); the endpoint is held by each
 * listener that serves it, until the listener has closed and every
 * connection it accepted has ended. While any is, nothing is destroyed.
 *
 * @param endpoint The endpoint; NULL is ::GNIO_OK.
 * @param out_outstanding Receives how many holds remain (0 on success); may
 *        be NULL.
 * @return ::GNIO_OK; ::GNIO_ERR_REFUSED.
 */
GNIO_API GNIO_Result gnio_tls_endpoint_destroy(GNIO_TlsEndpoint * endpoint,
    size_t * out_outstanding);

/**
 * @brief The TLS handshakes one event loop may run at once.
 *
 * `begin` is called before a handshake starts and refuses it with
 * ::GNIO_ERR_LIMIT past the cap; `end` is called once for each `begin` that
 * returned ::GNIO_OK, on every path the handshake ends by. A listener's
 * connections use their loop's own, capped at
 * `GNIO_Limits.max_handshakes_per_loop`; a refusal there is counted in
 * `GNIO_ServerStats.refused_handshakes`.
 */
typedef struct GNIO_HandshakeCounter {
  GNIO_Result (*begin)(void * ctx);
  void (*end)(void * ctx);
  void * ctx;
} GNIO_HandshakeCounter;

/**
 * @brief A session a server gave a client connection, to resume with later.
 *
 * It comes from GNIO_ConnHandler::on_tls_session and is offered through
 * GNIO_DialOptions::session or GNIO_TlsStart::session. It is **a secret**: it
 * holds the key the resumed connection starts from. It is wiped when the last
 * reference to it is given back.
 *
 * A resumed handshake checks no certificate: it rests on the check the first
 * one made. So a session belongs to the settings it was made under, and one
 * offered to another endpoint, or to the same endpoint after
 * gnio_tls_endpoint_swap(), is passed over and the handshake is a full one.
 * So is one for another host, one whose time has passed, and a TLS 1.3 one
 * that a connection has offered before: a ticket used twice lets whoever
 * watches tell that the two connections are one client's (RFC 9846, appendix
 * C.4).
 *
 * It is allocated as its endpoint's contexts are. It may outlive the endpoint,
 * and must be given back before the endpoint's allocator is gone. Any thread
 * may hold one, offer it or give it back.
 */
typedef struct GNIO_TlsSession GNIO_TlsSession;

/**
 * @brief What a session is for and until when (`gtls_session_info()`).
 *
 * @param session The session.
 * @param out_info Receives the facts; what it points at lives as long as the
 *        session.
 * @return ::GNIO_OK; ::GNIO_ERR_INVALID for a NULL argument.
 */
GNIO_API GNIO_Result gnio_tls_session_info(const GNIO_TlsSession * session,
    GTLS_SessionInfo * out_info);

/** @brief Take one more reference to @p session; NULL does nothing. */
GNIO_API void gnio_tls_session_retain(GNIO_TlsSession * session);

/** @brief Give a reference back; the last wipes and frees the session. NULL
 *         does nothing. */
GNIO_API void gnio_tls_session_release(GNIO_TlsSession * session);

/** @brief How gnio_conn_start_tls() starts TLS. Zero it, then set what is
 *         needed. */
typedef struct GNIO_TlsStart {
  /**
   * For an upgrade: how many bytes the protocol has received past its upgrade
   * command and not acted on. Any is refused (RFC 3207 section 4.2). That is
   * the rest of the delivery it is in, and, for a protocol that buffers what
   * it is delivered, every byte it still holds from earlier ones: the
   * connection cannot see those, and only this count keeps them from being
   * taken for what followed the command.
   */
  size_t trailing;
  /** When the handshake's time starts, on the connection's monotonic clock:
   *  the accept time, for TLS on a listener. 0 means now. */
  uint64_t start_ms;
  /** The handshake deadline, from `start_ms`. 0 means the server's
   *  `GNIO_Timeouts.handshake_ms` for a listener's connection, and that
   *  field's default otherwise. */
  uint64_t handshake_ms;
  /** The per-loop handshake count; the struct is copied, and its `ctx`
   *  must outlive the connection (its `end` is called when the connection's
   *  handshake ends, which may be at the connection's end). NULL means the
   *  loop's, for a listener's connection, and none otherwise. */
  const GNIO_HandshakeCounter * counter;
  /** For a client endpoint, the server's name: an A-label or an IP literal
   *  without brackets, 1 to 253 bytes, no trailing dot. It is verified
   *  against the certificate and, for a name, sent as `server_name`
   *  (RFC 6066, section 3). NULL for a server endpoint. */
  const char * host;
  /** The length of `host`; 0 for a server endpoint. */
  size_t host_len;
  /** For a client endpoint, a session to offer the server, or NULL.
   *  Borrowed during the call. One that cannot be offered is passed over
   *  (::GNIO_TlsSession), and gnio_conn_tls_resumed() says what became of it.
   *  NULL for a server endpoint. */
  GNIO_TlsSession * session;
  /**
   * For a client endpoint, nonzero to offer early data with `session`, where
   * the session and the endpoint's settings permit it, so that
   * gnio_conn_write_early() can be called. 0, the default, offers none: the
   * session is resumed all the same, and the server sees no `early_data`. 0 for
   * a server endpoint.
   */
  int offer_early_data;
} GNIO_TlsStart;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GNIO_TLS_H
