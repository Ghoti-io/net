/**
 * @file
 *
 * The toy line protocol: this library's own test subject.
 *
 * A protocol small enough to read in one sitting, driven over a connection
 * the way a real one is, so that every mechanism of a connection is tested
 * through a protocol rather than only through calls a protocol would never
 * make in that order. Its replies borrow SMTP's shape (RFC 5321, section
 * 4.2: a three-digit code, a space, text, CRLF), so that an SMTP-speaking
 * client can drive it once TLS wrapping exists.
 *
 * Lines end with LF; a CR before it is dropped. A line longer than
 * max_line bytes ends the connection (GNIO_END_LIMIT) rather than being
 * truncated. The commands:
 *
 *   on start        220 toy ready
 *   EHLO <name>     250 toy
 *   NOOP            250 ok
 *   ECHO <text>     250 <text>
 *   BIG <n>         250 followed by n bytes of 'x' (n up to 1,000,000), to
 *                   push output past the output bound
 *   STARTTLS        454 TLS not available: reserved for TLS wrapping, which
 *                   will answer 220 and then refuse any plaintext the client
 *                   sent after the command (RFC 3207, section 4.2)
 *   QUIT            221 bye, then a half-close: input is still read, and
 *                   ignored
 *   anything else   500 unknown command
 *
 * Backpressure, both ways: a reply that the output bound refuses is kept,
 * reading is paused until on_drain, and the reply is written then. When the
 * peer closes its side, the protocol finishes its replies and closes its own.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GNIO_TESTS_TOY_LINE_H
#define GHOTI_IO_GNIO_TESTS_TOY_LINE_H

#include <ghoti.io/net/net.h>

#include <cstdint>
#include <cstdlib>
#include <deque>
#include <string>
#include <vector>

struct ToyLine {
  GNIO_Conn * conn = nullptr;
  size_t max_line = 256;

  // What the protocol saw, for tests to read.
  std::vector<std::string> commands;
  size_t hangups = 0;
  size_t last_hangup_held = 0;
  bool read_eof = false;
  bool ended = false;
  GNIO_EndReason end_reason = GNIO_END_OPEN;
  size_t callbacks_after_end = 0;

  // TLS: the endpoint STARTTLS upgrades under (EHLO advertises it when
  // set), and the per-loop count the upgrade's handshake is under.
  GNIO_TlsEndpoint * tls = nullptr;
  GNIO_HandshakeCounter * counter = nullptr;
  bool in_tls = false;
  bool want_upgrade = false;
  GNIO_Result upgrade_result = GNIO_OK;
  size_t tls_ready_calls = 0;

  std::string line;
  std::deque<std::string> pending; // replies the output bound refused
  bool paused_for_output = false;
  bool quit = false;

  static GNIO_ConnHandler handler() {
    GNIO_ConnHandler h{};
    h.on_open = on_open;
    h.on_data = on_data;
    h.on_read_eof = on_read_eof;
    h.on_hangup = on_hangup;
    h.on_drain = on_drain;
    h.on_end = on_end;
    h.on_tls_ready = on_tls_ready;
    return h;
  }

  // For the fuzz harness: destroy the connection from inside the next
  // callback, whichever it is (on_end included), as a protocol may.
  bool destroy_in_next_callback = false;
  bool destroyed = false;

  void note_callback() {
    if (ended) {
      callbacks_after_end++;
    }
    if (destroy_in_next_callback && !destroyed) {
      destroy_in_next_callback = false;
      destroyed = true;
      gnio_conn_destroy(conn);
    }
  }

  void reply(std::string text) {
    text += "\r\n";
    pending.push_back(std::move(text));
    flush();
  }

  // Write the pending replies in order; on the output bound, pause reading
  // until on_drain says the peer has taken what was written.
  void flush() {
    while (!pending.empty()) {
      const std::string & r = pending.front();
      GNIO_Result res = gnio_conn_write(conn,
          reinterpret_cast<const uint8_t *>(r.data()), r.size());
      if (res == GNIO_ERR_LIMIT) {
        if (gnio_conn_output_buffered(conn) == 0) {
          // A reply larger than the whole bound can never be written.
          gnio_conn_close(conn, GNIO_END_LIMIT);
          return;
        }
        if (!paused_for_output) {
          paused_for_output = true;
          gnio_conn_pause_read(conn);
        }
        return;
      }
      if (res != GNIO_OK) {
        gnio_conn_close(conn, res == GNIO_ERR_OOM ? GNIO_END_OOM
                                                  : GNIO_END_LOCAL);
        return;
      }
      pending.pop_front();
    }
    if (paused_for_output) {
      paused_for_output = false;
      gnio_conn_resume_read(conn);
    }
    if (quit || read_eof) {
      gnio_conn_shutdown_write(conn);
    }
  }

  void command(const std::string & l) {
    commands.push_back(l);
    if (quit) {
      return;
    }
    std::string verb = l.substr(0, l.find(' '));
    std::string arg = l.find(' ') == std::string::npos ? "" : l.substr(l.find(' ') + 1);
    if (verb == "EHLO") {
      if (tls && !in_tls) {
        reply("250-toy");
        reply("250 STARTTLS");
      } else {
        reply("250 toy");
      }
    } else if (verb == "NOOP") {
      reply("250 ok");
    } else if (verb == "ECHO") {
      reply("250 " + arg);
    } else if (verb == "BIG") {
      long n = std::strtol(arg.c_str(), nullptr, 10);
      if (n < 0 || n > 1000000) {
        reply("501 bad size");
      } else {
        reply("250 " + std::string(static_cast<size_t>(n), 'x'));
      }
    } else if (verb == "STARTTLS") {
      if (!tls || in_tls) {
        reply("454 TLS not available");
      } else {
        // The reply goes first, in the clear; the upgrade follows it as soon
        // as the command's line has been taken (on_data).
        reply("220 ready");
        want_upgrade = pending.empty();
      }
    } else if (verb == "QUIT") {
      quit = true;
      reply("221 bye");
    } else {
      reply("500 unknown command");
    }
  }

  static ToyLine * self(void * ctx) {
    return static_cast<ToyLine *>(ctx);
  }

  static void on_open(GNIO_Conn *, void * ctx) {
    self(ctx)->note_callback();
    self(ctx)->reply("220 toy ready");
  }

  static void on_data(GNIO_Conn *, void * ctx, const uint8_t * data,
      size_t len) {
    ToyLine * t = self(ctx);
    t->note_callback();
    for (size_t i = 0; i < len && !t->ended; i++) {
      char ch = static_cast<char>(data[i]);
      if (ch == '\n') {
        if (!t->line.empty() && t->line.back() == '\r') {
          t->line.pop_back();
        }
        std::string l;
        l.swap(t->line);
        t->command(l);
        if (gnio_conn_end_reason(t->conn) != GNIO_END_OPEN) {
          return;
        }
        if (t->want_upgrade) {
          // Whatever followed the command in this delivery came before the
          // handshake, and is refused (RFC 3207 section 4.2).
          t->want_upgrade = false;
          GNIO_TlsStart st{};
          st.trailing = len - i - 1;
          st.counter = t->counter;
          t->upgrade_result = gnio_conn_start_tls(t->conn, t->tls, &st);
          return;
        }
      } else if (t->line.size() >= t->max_line) {
        gnio_conn_close(t->conn, GNIO_END_LIMIT);
        return;
      } else {
        t->line.push_back(ch);
      }
    }
  }

  static void on_read_eof(GNIO_Conn *, void * ctx) {
    ToyLine * t = self(ctx);
    t->note_callback();
    t->read_eof = true;
    if (t->pending.empty()) {
      gnio_conn_shutdown_write(t->conn);
    }
  }

  static void on_hangup(GNIO_Conn *, void * ctx, size_t held) {
    ToyLine * t = self(ctx);
    t->note_callback();
    t->hangups++;
    t->last_hangup_held = held;
  }

  static void on_tls_ready(GNIO_Conn *, void * ctx) {
    ToyLine * t = self(ctx);
    t->note_callback();
    t->in_tls = true;
    t->tls_ready_calls++;
  }

  static void on_drain(GNIO_Conn *, void * ctx) {
    ToyLine * t = self(ctx);
    t->note_callback();
    t->flush();
  }

  static void on_end(GNIO_Conn *, void * ctx, GNIO_EndReason reason) {
    ToyLine * t = self(ctx);
    t->note_callback();
    t->ended = true;
    t->end_reason = reason;
  }
};

#endif // GHOTI_IO_GNIO_TESTS_TOY_LINE_H
