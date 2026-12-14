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
 * A line protocol served over TLS by a server's listener: TLS from the first
 * byte, or upgraded mid-stream by a STARTTLS command shaped like SMTP's
 * (RFC 3207), so that stock clients can drive it (`openssl s_client
 * -starttls smtp`, `gnutls-cli --starttls-proto=smtp`).
 *
 *     toyline --pki DIR [--starttls] [--nist] [--tls12] [--tickets] [--log]
 *             [--alpn NAME]...
 *
 * Listens on 127.0.0.1 on a port the system chooses, prints
 * `listening 127.0.0.1:PORT`, and serves until its standard input ends.
 *
 * The protocol: the server greets with `220 toy ready`. `EHLO` answers
 * `250-toy` and `250 STARTTLS` while an upgrade is possible, and `250 toy`
 * otherwise; `STARTTLS` answers `220 ready` in the clear and then starts the
 * handshake; `ECHO text` answers `250 text`; `NOOP` answers `250 ok`; `QUIT`
 * answers `221 bye` and closes. `BIG n` (n from 1 to 100000) answers n
 * lines of `250-` and 70 `x`, then `250 big done`: more than the output
 * bound holds at once, so it is written as the bound makes room (`on_drain`),
 * and the commands after it wait, unread, until it is done. Anything else is
 * `500 unknown command`.
 *
 * The identities come from DIR: `toy` (named toy.test and *.toy.test),
 * `other` (other.test), and `plain`, which has no name, each as `NAME.der`
 * (the certificate) and `NAME.pkcs8` (its key). Because identities have
 * names, strict SNI is on: a client asking for a name none of them carries is
 * refused with `unrecognized_name`, and one that sends no name is served.
 * `--nist` restricts the suites and groups to NIST SP 800-52 Rev. 2's.
 * `--alpn` lists the application protocols offered, in preference order.
 * `--tls12` enables TLS 1.2 beside TLS 1.3. `--tickets` makes a random
 * ticket key at start, valid for a day, so that clients can resume.
 * `--log` prints a line for each connection as it ends, after the listening
 * line: `end REASON eof=E version=V alert=A`, where REASON is the end
 * reason's name, E is 1 when the peer's end of stream was seen (on_read_eof),
 * V the TLS version in hex (0 for none) and A the alert sent or received (0
 * for none). A peer's request to renegotiate, which is refused, prints a line
 * `renegotiation` as it is seen.
 *
 * The certificate and key types belong to the `tls` library's interface
 * (`GTLS_Identity` holds a `GCERT_Key`), so they reach this program through
 * <ghoti.io/net/tls.h>.
 */

#include <ghoti.io/net/net.h>
#include <ghoti.io/net/server.h>
#include <ghoti.io/net/tls.h>

#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_LINE 512
#define MAX_ALPN 8
#define IDENTITIES 3
#define BIG_MAX 100000
#define BIG_WIDTH 70

typedef struct Options {
  const char * pki;
  bool starttls;
  bool nist;
  bool tls12;
  bool tickets;
  bool log;
  const char * alpn[MAX_ALPN];
  size_t alpn_count;
} Options;

typedef struct Line {
  GNIO_Conn * conn;
  GNIO_TlsEndpoint * upgrade; // the endpoint STARTTLS upgrades under; NULL for none
  bool in_tls;
  bool quit;
  bool eof;            // on_read_eof was called
  bool log;            // print the end line
  unsigned long big;   // lines of a BIG still to write; 0 for none
  uint8_t * rest;      // what followed a BIG in its delivery, read after it
  size_t rest_len;
  size_t len;
  char buf[MAX_LINE];
} Line;

typedef struct Server {
  GNIO_TlsEndpoint * endpoint;
  bool starttls;
  bool log;
} Server;

static void reply(Line * t, const char * text) {
  char out[MAX_LINE + 8];
  int n = snprintf(out, sizeof out, "%s\r\n", text);
  if (n < 0 || (size_t)n >= sizeof out) {
    (void)gnio_conn_close(t->conn, GNIO_END_LOCAL);
    return;
  }
  GNIO_Result r = gnio_conn_write(t->conn, (const uint8_t *)out, (size_t)n);
  if (r != GNIO_OK) {
    // The replies are small, and a client of this program reads them: a
    // refusal here means the peer stopped reading.
    (void)gnio_conn_close(t->conn,
        r == GNIO_ERR_OOM ? GNIO_END_OOM : GNIO_END_LIMIT);
  }
}

static bool is_verb(const char * line, const char * verb) {
  size_t n = strlen(verb);
  return strncmp(line, verb, n) == 0 && (line[n] == '\0' || line[n] == ' ');
}

/* One command. Returns true when the connection is to start TLS once the
 * command's line has been taken. */
static bool command(Line * t, const char * line) {
  if (t->quit) {
    return false;
  }
  if (is_verb(line, "EHLO")) {
    if (t->upgrade && !t->in_tls) {
      reply(t, "250-toy");
      reply(t, "250 STARTTLS");
    } else {
      reply(t, "250 toy");
    }
  } else if (is_verb(line, "NOOP")) {
    reply(t, "250 ok");
  } else if (is_verb(line, "ECHO")) {
    char out[MAX_LINE + 8];
    (void)snprintf(out, sizeof out, "250 %s", line[4] ? line + 5 : "");
    reply(t, out);
  } else if (is_verb(line, "STARTTLS")) {
    if (!t->upgrade || t->in_tls) {
      reply(t, "454 TLS not available");
    } else {
      // The reply goes first, in the clear; the handshake follows it.
      reply(t, "220 ready");
      return true;
    }
  } else if (is_verb(line, "BIG")) {
    char * end = NULL;
    unsigned long n = line[3] ? strtoul(line + 4, &end, 10) : 0;
    if (n == 0 || n > BIG_MAX || !end || *end != '\0') {
      reply(t, "501 BIG takes 1 to 100000");
    } else {
      t->big = n;
    }
  } else if (is_verb(line, "QUIT")) {
    t->quit = true;
    reply(t, "221 bye");
    (void)gnio_conn_shutdown_write(t->conn);
  } else {
    reply(t, "500 unknown command");
  }
  return false;
}

static void on_open(GNIO_Conn * conn, void * ctx) {
  Line * t = ctx;
  t->conn = conn;
  reply(t, "220 toy ready");
}

static void feed(Line * t, const uint8_t * data, size_t len);

/* Write what the bound has room for of a BIG; when it is all written, read
 * what came after it. */
static void big_write(Line * t) {
  static const char line[] = "250-"
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n";
  const size_t n = sizeof line - 1;
  while (t->big > 0 && gnio_conn_output_room(t->conn) >= n) {
    if (gnio_conn_write(t->conn, (const uint8_t *)line, n) != GNIO_OK) {
      (void)gnio_conn_close(t->conn, GNIO_END_OOM);
      return;
    }
    t->big--;
  }
  if (t->big > 0) {
    return; // on_drain comes back here
  }
  reply(t, "250 big done");
  if (gnio_conn_end_reason(t->conn) != GNIO_END_OPEN) {
    return;
  }
  uint8_t * rest = t->rest;
  size_t rest_len = t->rest_len;
  t->rest = NULL;
  t->rest_len = 0;
  (void)gnio_conn_resume_read(t->conn);
  feed(t, rest, rest_len);
  free(rest);
}

static void on_drain(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  Line * t = ctx;
  if (t->big > 0) {
    big_write(t);
  }
}

static void on_data(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  (void)conn;
  feed(ctx, data, len);
}

static void feed(Line * t, const uint8_t * data, size_t len) {
  GNIO_Conn * conn = t->conn;
  for (size_t i = 0; i < len; i++) {
    char ch = (char)data[i];
    if (ch != '\n') {
      if (t->len == MAX_LINE - 1) {
        (void)gnio_conn_close(conn, GNIO_END_LIMIT);
        return;
      }
      t->buf[t->len++] = ch;
      continue;
    }
    if (t->len > 0 && t->buf[t->len - 1] == '\r') {
      t->len--;
    }
    t->buf[t->len] = '\0';
    t->len = 0;
    bool upgrade = command(t, t->buf);
    if (gnio_conn_end_reason(conn) != GNIO_END_OPEN) {
      return;
    }
    if (t->big > 0) {
      // What follows waits, unread, until the BIG is written: the rest of
      // this delivery is kept, and reading pauses.
      if (len - i - 1 > 0) {
        t->rest = malloc(len - i - 1);
        if (!t->rest) {
          (void)gnio_conn_close(conn, GNIO_END_OOM);
          return;
        }
        memcpy(t->rest, data + i + 1, len - i - 1);
        t->rest_len = len - i - 1;
      }
      (void)gnio_conn_pause_read(conn);
      big_write(t);
      return;
    }
    if (upgrade) {
      // Bytes after the command in this delivery arrived before the
      // handshake; the connection refuses them (RFC 3207 section 4.2).
      GNIO_TlsStart start;
      memset(&start, 0, sizeof start);
      start.trailing = len - i - 1;
      if (gnio_conn_start_tls(conn, t->upgrade, &start) != GNIO_OK
          && gnio_conn_end_reason(conn) == GNIO_END_OPEN) {
        (void)gnio_conn_close(conn, GNIO_END_LOCAL);
      }
      return;
    }
  }
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  Line * t = ctx;
  t->eof = true;
  (void)gnio_conn_shutdown_write(conn);
}

static void on_tls_ready(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  Line * t = ctx;
  t->in_tls = true;
}

// tls refuses the renegotiation and this protocol goes on; one that forbids it
// (HTTP/2) would close here.
static void on_tls_renegotiation(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  Line * t = ctx;
  if (t->log) {
    printf("renegotiation\n");
    fflush(stdout);
  }
}

static void on_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  Line * t = ctx;
  if (t->log) {
    // One loop thread serves every connection, so the lines never mix.
    printf("end %s eof=%d version=%x alert=%u\n", gnio_end_reason_string(reason),
        t->eof ? 1 : 0, (unsigned)gnio_conn_tls_version(conn),
        gnio_conn_tls_alert(conn));
    fflush(stdout);
  }
  free(t->rest);
  free(t);
}

static GNIO_Result on_accept(void * ctx, const GNIO_ConnInfo * info,
    GNIO_ConnHandler * out_handler, void ** out_conn_ctx) {
  (void)info;
  Server * s = ctx;
  Line * t = calloc(1, sizeof *t);
  if (!t) {
    return GNIO_ERR_OOM;
  }
  t->upgrade = s->starttls ? s->endpoint : NULL;
  t->log = s->log;
  memset(out_handler, 0, sizeof *out_handler);
  out_handler->on_open = on_open;
  out_handler->on_data = on_data;
  out_handler->on_read_eof = on_read_eof;
  out_handler->on_drain = on_drain;
  out_handler->on_tls_ready = on_tls_ready;
  out_handler->on_tls_renegotiation = on_tls_renegotiation;
  out_handler->on_end = on_end;
  *out_conn_ctx = t;
  return GNIO_OK;
}

typedef struct Material {
  unsigned char * der[IDENTITIES];
  size_t der_len[IDENTITIES];
  GCERT_Key * key[IDENTITIES];
} Material;

static unsigned char * slurp(const char * dir, const char * name,
    const char * ext, size_t * out_len) {
  char path[4096];
  int n = snprintf(path, sizeof path, "%s/%s.%s", dir, name, ext);
  if (n < 0 || (size_t)n >= sizeof path) {
    return NULL;
  }
  FILE * f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "toyline: cannot open %s\n", path);
    return NULL;
  }
  unsigned char * buf = NULL;
  size_t len = 0;
  size_t cap = 0;
  for (;;) {
    if (len == cap) {
      size_t next = cap ? cap * 2 : 4096;
      unsigned char * grown = realloc(buf, next);
      if (!grown) {
        free(buf);
        fclose(f);
        return NULL;
      }
      buf = grown;
      cap = next;
    }
    size_t got = fread(buf + len, 1, cap - len, f);
    len += got;
    if (got == 0) {
      break;
    }
  }
  bool failed = ferror(f) != 0;
  fclose(f);
  if (failed || len == 0) {
    fprintf(stderr, "toyline: cannot read %s\n", path);
    free(buf);
    return NULL;
  }
  *out_len = len;
  return buf;
}

static void material_free(Material * m) {
  for (size_t i = 0; i < IDENTITIES; i++) {
    free(m->der[i]);
    gcert_key_free(m->key[i]);
  }
}

static bool material_load(Material * m, const char * dir) {
  static const char * const names[IDENTITIES] = {"toy", "other", "plain"};
  for (size_t i = 0; i < IDENTITIES; i++) {
    m->der[i] = slurp(dir, names[i], "der", &m->der_len[i]);
    size_t key_len = 0;
    unsigned char * key = slurp(dir, names[i], "pkcs8", &key_len);
    if (!m->der[i] || !key) {
      free(key);
      return false;
    }
    GCERT_Result r = gcert_key_from_pkcs8(NULL, key, key_len, &m->key[i]);
    free(key);
    if (r != GCERT_OK) {
      fprintf(stderr, "toyline: %s.pkcs8 is not a key this build reads\n",
          names[i]);
      return false;
    }
  }
  return true;
}

static int usage(void) {
  fprintf(stderr,
      "usage: toyline --pki DIR [--starttls] [--nist] [--tls12] [--tickets]\n"
      "               [--log] [--alpn NAME]...\n");
  return 2;
}

static int parse(int argc, char ** argv, Options * o) {
  memset(o, 0, sizeof *o);
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--pki") == 0 && i + 1 < argc) {
      o->pki = argv[++i];
    } else if (strcmp(argv[i], "--starttls") == 0) {
      o->starttls = true;
    } else if (strcmp(argv[i], "--nist") == 0) {
      o->nist = true;
    } else if (strcmp(argv[i], "--tls12") == 0) {
      o->tls12 = true;
    } else if (strcmp(argv[i], "--tickets") == 0) {
      o->tickets = true;
    } else if (strcmp(argv[i], "--log") == 0) {
      o->log = true;
    } else if (strcmp(argv[i], "--alpn") == 0 && i + 1 < argc) {
      if (o->alpn_count == MAX_ALPN) {
        return usage();
      }
      o->alpn[o->alpn_count++] = argv[++i];
    } else {
      return usage();
    }
  }
  return o->pki ? 0 : usage();
}

int main(int argc, char ** argv) {
  Options o;
  int bad = parse(argc, argv, &o);
  if (bad) {
    return bad;
  }
  Material m;
  memset(&m, 0, sizeof m);
  if (!material_load(&m, o.pki)) {
    material_free(&m);
    return 1;
  }

  static const char * const toy_names[] = {"toy.test", "*.toy.test"};
  static const char * const other_names[] = {"other.test"};
  const void * chains[IDENTITIES][1];
  size_t lens[IDENTITIES][1];
  GTLS_Identity ids[IDENTITIES];
  memset(ids, 0, sizeof ids);
  for (size_t i = 0; i < IDENTITIES; i++) {
    chains[i][0] = m.der[i];
    lens[i][0] = m.der_len[i];
    ids[i].chain = chains[i];
    ids[i].chain_lens = lens[i];
    ids[i].chain_count = 1;
    ids[i].key = m.key[i];
  }
  ids[0].names = toy_names;
  ids[0].name_count = 2;
  ids[1].names = other_names;
  ids[1].name_count = 1;

  GTLS_ContextConfig config;
  gtls_context_config_default(&config);
  config.role = GTLS_ROLE_SERVER;
  config.identities = ids;
  config.identity_count = IDENTITIES;
  if (o.tls12) {
    config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  }
  if (o.nist) {
    gnio_tls_nist_preset(&config);
  }

  GNIO_TlsSettings settings;
  gnio_tls_settings_default(&settings);
  settings.config = &config;
  settings.alpn = o.alpn_count ? o.alpn : NULL;
  settings.alpn_count = o.alpn_count;

  int status = 1;
  GNIO_Server * server = NULL;
  GNIO_TlsEndpoint * endpoint = NULL;
  GNIO_ServerConfig sc;
  gnio_server_config_default(&sc);
  if (gnio_server_create(&sc, &server) != GNIO_OK) {
    fprintf(stderr, "toyline: cannot create the server\n");
    goto done;
  }

  GNIO_TlsEndpointConfig ec;
  memset(&ec, 0, sizeof ec);
  ec.role = GTLS_ROLE_SERVER;
  ec.settings = &settings;
  ec.allocator = gnio_budget_allocator(gnio_server_budget(server));
  if (gnio_tls_endpoint_create(&ec, &endpoint) != GNIO_OK) {
    const char * why = gnio_tls_settings_problem(&settings, GTLS_ROLE_SERVER);
    fprintf(stderr, "toyline: TLS settings refused: %s\n",
        why ? why : "out of memory");
    goto done;
  }

  if (o.tickets) {
    // A key from the kernel generator, sealing from now for a day.
    GTLS_TicketKey key;
    int64_t now = (int64_t)time(NULL);
    key.not_before = now;
    key.not_after = now + 86400;
    bool made = gsec_random_bytes(key.name, sizeof key.name, NULL) == GSEC_OK
        && gsec_random_bytes(key.key, sizeof key.key, NULL) == GSEC_OK
        && gnio_tls_endpoint_rotate_ticket_key(endpoint, &key, now) == GNIO_OK;
    (void)gsec_wipe(&key, sizeof key);
    if (!made) {
      fprintf(stderr, "toyline: cannot make a ticket key\n");
      goto done;
    }
  }

  Server state = {endpoint, o.starttls, o.log};
  GNIO_ListenerConfig lc;
  memset(&lc, 0, sizeof lc);
  lc.name = "toyline";
  lc.on_accept = on_accept;
  lc.ctx = &state;
  lc.tls = o.starttls ? NULL : endpoint;
  // A listener needs a loop to accept on.
  if (gnio_server_run_threads(server, 1) != GNIO_OK) {
    fprintf(stderr, "toyline: cannot start the loop\n");
    goto stop;
  }
  GCU_Socket_Address addr;
  GNIO_Listener * listener = NULL;
  if (gcu_socket_address_parse(&addr, "127.0.0.1", 0) != GCU_SOCKET_OK
      || gnio_server_listen(server, &addr, &lc, &listener) != GNIO_OK
      || gnio_listener_address(listener, &addr) != GNIO_OK) {
    fprintf(stderr, "toyline: cannot listen on 127.0.0.1\n");
    goto stop;
  }
  char text[64];
  if (gcu_socket_address_format(&addr, text, sizeof text) != GCU_SOCKET_OK) {
    fprintf(stderr, "toyline: cannot format the address\n");
    goto stop;
  }
  printf("listening %s\n", text);
  fflush(stdout);

  // Serve until standard input ends.
  while (getchar() != EOF) {
  }
  status = 0;

stop:
  (void)gnio_server_stop(server, 1000);
  (void)gnio_server_join(server);
done:
  // The endpoint first: its allocator is the server's budget's.
  if (endpoint && gnio_tls_endpoint_destroy(endpoint, NULL) != GNIO_OK) {
    fprintf(stderr, "toyline: the endpoint is still in use\n");
    status = 1;
  }
  if (server) {
    size_t left = 0;
    if (gnio_server_destroy(server, &left) != GNIO_OK) {
      fprintf(stderr, "toyline: the server still holds %zu\n", left);
      status = 1;
    }
  }
  material_free(&m);
  return status;
}
