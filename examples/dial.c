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
 * Dial a host by name, send a line and print the line that comes back.
 *
 *     dial [--ca FILE] [--alpn NAME] HOST PORT [LINE]
 *
 * `--ca` dials with TLS, trusting the certificates in FILE and verifying the
 * server against HOST; `--alpn` offers one protocol. With TLS, the version
 * and the protocol chosen are written to standard error.
 */

#include <ghoti.io/net/net.h>
#include <ghoti.io/net/tls.h>

#include <ghoti.io/cutil/loop.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct State {
  GCU_Loop * loop;
  GNIO_Conn * conn;
  const char * line;
  int status;
  int done;
} State;

static void send_line(GNIO_Conn * conn, void * ctx) {
  State * s = ctx;
  if (gnio_conn_is_tls(conn)) {
    const unsigned char * alpn = NULL;
    size_t len = 0;
    if (gnio_conn_tls_alpn(conn, &alpn, &len) != GTLS_OK) {
      len = 0;
    }
    fprintf(stderr, "dial: tls %04x alpn %.*s\n",
        (unsigned)gnio_conn_tls_version(conn), (int)len,
        len ? (const char *)alpn : "");
  }
  (void)gnio_conn_write(conn, (const uint8_t *)s->line, strlen(s->line));
  (void)gnio_conn_write(conn, (const uint8_t *)"\n", 1);
}

static void receive(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  State * s = ctx;
  fwrite(data, 1, len, stdout);
  if (memchr(data, '\n', len)) {
    s->status = EXIT_SUCCESS;
    // Orderly: the peer is told the end (close_notify with TLS, then the
    // FIN), and is read for up to a second.
    (void)gnio_conn_close_staged(conn, 1000, 65536);
  }
}

static void ended(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  State * s = ctx;
  (void)conn;
  if (s->status != EXIT_SUCCESS) {
    fprintf(stderr, "dial: connection ended: %s\n",
        gnio_end_reason_string(reason));
  }
  s->done = 1;
}

static void dialed(void * user, GNIO_Dial * dial, GNIO_Result result,
    GNIO_Conn * conn, const GNIO_DialReport * report) {
  State * s = user;
  (void)dial;
  if (result != GNIO_OK) {
    fprintf(stderr, "dial: %s: %s\n", gnio_result_string(result),
        gnio_dial_failure_string(report->failure));
    s->done = 1;
    return;
  }
  s->conn = conn;
}

// A client's endpoint trusting the certificates in `ca`; NULL on failure.
// `trust` and `ref` are released by the caller, after the endpoint.
static GNIO_TlsEndpoint * client_endpoint(const char * ca, const char * alpn,
    GCERT_TrustStore ** trust, GNIO_TlsRef ** ref) {
  if (gcert_trust_new(NULL, NULL, trust) != GCERT_OK
      || gcert_trust_add_file(*trust, ca, NULL, NULL) != GCERT_OK
      || gnio_tls_ref_create(NULL, *trust, NULL, NULL, ref) != GNIO_OK) {
    fprintf(stderr, "dial: cannot load %s\n", ca);
    return NULL;
  }
  GTLS_ContextConfig config;
  gtls_context_config_default(&config);
  const char * protocols[1] = {alpn};
  GNIO_TlsSettings settings;
  gnio_tls_settings_default(&settings);
  settings.config = &config;
  settings.trust = *ref;
  settings.alpn = alpn ? protocols : NULL;
  settings.alpn_count = alpn ? 1 : 0;
  GNIO_TlsEndpointConfig ec;
  memset(&ec, 0, sizeof ec);
  ec.role = GTLS_ROLE_CLIENT;
  ec.settings = &settings;
  GNIO_TlsEndpoint * endpoint = NULL;
  if (gnio_tls_endpoint_create(&ec, &endpoint) != GNIO_OK) {
    fprintf(stderr, "dial: TLS settings refused\n");
  }
  return endpoint;
}

int main(int argc, char ** argv) {
  const char * program = argv[0];
  const char * ca = NULL;
  const char * alpn = NULL;
  while (argc > 2 && strncmp(argv[1], "--", 2) == 0) {
    if (strcmp(argv[1], "--ca") == 0) {
      ca = argv[2];
    } else if (strcmp(argv[1], "--alpn") == 0) {
      alpn = argv[2];
    } else {
      break;
    }
    argc -= 2;
    argv += 2;
  }
  if (argc < 3 || argc > 4 || strncmp(argv[1], "--", 2) == 0) {
    fprintf(stderr,
        "usage: %s [--ca FILE] [--alpn NAME] HOST PORT [LINE]\n", program);
    return 2;
  }
  State s = {NULL, NULL, argc > 3 ? argv[3] : "hello", EXIT_FAILURE, 0};
  if (gcu_loop_create(&s.loop, NULL) != GCU_LOOP_OK) {
    fprintf(stderr, "dial: this platform has no event loop\n");
    return EXIT_FAILURE;
  }
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  GNIO_Dialer * dialer = NULL;
  GNIO_Result r = gnio_dialer_create(&config, &dialer);

  GNIO_DialOptions options;
  memset(&options, 0, sizeof options);
  options.ctx = &s;
  options.user = &s;
  options.on_dialed = dialed;
  options.handler.on_open = send_line;
  options.handler.on_data = receive;
  options.handler.on_end = ended;
  GCERT_TrustStore * trust = NULL;
  GNIO_TlsRef * ref = NULL;
  if (ca) {
    options.tls = client_endpoint(ca, alpn, &trust, &ref);
    if (!options.tls) {
      r = GNIO_ERR_INVALID;
    }
  }
  if (r == GNIO_OK) {
    r = gnio_dial_name(dialer, s.loop, argv[1], strlen(argv[1]),
        (uint16_t)strtoul(argv[2], NULL, 10), &options, NULL);
  }
  if (r != GNIO_OK) {
    fprintf(stderr, "dial: %s\n", gnio_result_string(r));
    s.done = 1;
  }
  while (!s.done && gcu_loop_run_once(s.loop, -1) == GCU_LOOP_OK) {
  }
  gnio_conn_destroy(s.conn);
  // What a dial leaves behind is released by the loop.
  while (gnio_dialer_outstanding(dialer)
      && gcu_loop_run_once(s.loop, -1) == GCU_LOOP_OK) {
  }
  (void)gnio_dialer_destroy(dialer, NULL);
  (void)gcu_loop_destroy(s.loop);
  (void)gnio_tls_endpoint_destroy(options.tls, NULL);
  if (ref) {
    (void)gnio_tls_ref_release(ref);
  }
  gcert_trust_free(trust);
  return s.status;
}
