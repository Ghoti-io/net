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
 *     dial HOST PORT [LINE]
 */

#include <ghoti.io/net/net.h>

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
  (void)gnio_conn_write(conn, (const uint8_t *)s->line, strlen(s->line));
  (void)gnio_conn_write(conn, (const uint8_t *)"\n", 1);
}

static void receive(GNIO_Conn * conn, void * ctx, const uint8_t * data,
    size_t len) {
  State * s = ctx;
  fwrite(data, 1, len, stdout);
  if (memchr(data, '\n', len)) {
    s->status = EXIT_SUCCESS;
    (void)gnio_conn_close(conn, GNIO_END_LOCAL);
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

int main(int argc, char ** argv) {
  if (argc < 3 || argc > 4) {
    fprintf(stderr, "usage: %s HOST PORT [LINE]\n", argv[0]);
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
  return s.status;
}
