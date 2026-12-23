/**
 * @file
 *
 * A proxy on a loop, for the tests of a dial's route: SOCKS5 (RFC 1928, RFC 1929) and an
 * HTTP CONNECT that knows no more of HTTP than that. It is made of this library's server
 * and dialer, and of nothing of its client's half.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GNIO_TESTS_PROXY_FIXTURE_H
#define GHOTI_IO_GNIO_TESTS_PROXY_FIXTURE_H

#include "../src/conn/conn_internal.h"
#include "loop_fixture.h"

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace proxyfx {

using loopfx::Loop;
using loopfx::address;

inline std::string hex(const std::string & s) {
  static const char * digits = "0123456789abcdef";
  std::string out;
  for (unsigned char c : s) {
    out += digits[c >> 4];
    out += digits[c & 15];
  }
  return out;
}

inline std::string bytes(const std::string & text) {
  std::string out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out += static_cast<char>(std::stoi(text.substr(i, 2), nullptr, 16));
  }
  return out;
}

// A listener whose connections are given to `on_data` and so on by a function.
struct Service {
  Loop & loop;
  GNIO_Server * server = nullptr;
  GNIO_Loop * attached = nullptr;
  uint16_t port = 0;
  size_t accepted = 0;
  std::vector<GNIO_EndReason> ends;
  std::vector<unsigned> alerts; // what the other side's TLS said at each of those

  // One accepted connection, and what is said to it.
  struct Peer {
    Service * service;
    GNIO_Conn * conn = nullptr;
    std::string read;
    bool eof = false;
    virtual ~Peer() = default;
    virtual void opened() {}
    virtual void data(const std::string & s) = 0;
    virtual void finished() {}
    virtual void drained() {}
    virtual void ended(GNIO_EndReason) {}
    void say(const std::string & s) {
      EXPECT_EQ(gnio_conn_write(conn, reinterpret_cast<const uint8_t *>(s.data()), s.size()),
          GNIO_OK);
    }
  };

  explicit Service(Loop & l) : loop(l) {
    EXPECT_EQ(gnio_server_create(nullptr, &server), GNIO_OK);
    EXPECT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
  }
  virtual ~Service() {
    shut();
  }
  virtual std::unique_ptr<Peer> make() = 0;

  void listen(GNIO_TlsEndpoint * tls = nullptr, const char * ip = "127.0.0.1") {
    GNIO_ListenerConfig c;
    std::memset(&c, 0, sizeof c);
    c.ctx = this;
    c.tls = tls;
    c.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h, void ** out) {
      Service * s = static_cast<Service *>(ctx);
      s->accepted++;
      std::unique_ptr<Peer> p = s->make();
      p->service = s;
      *out = p.release();
      h->on_open = [](GNIO_Conn * conn, void * x) {
        static_cast<Peer *>(x)->conn = conn;
        static_cast<Peer *>(x)->opened();
      };
      h->on_data = [](GNIO_Conn * conn, void * x, const uint8_t * d, size_t n) {
        Peer * q = static_cast<Peer *>(x);
        q->conn = conn;
        q->data(std::string(reinterpret_cast<const char *>(d), n));
      };
      h->on_read_eof = [](GNIO_Conn *, void * x) {
        static_cast<Peer *>(x)->eof = true;
        static_cast<Peer *>(x)->finished();
      };
      h->on_drain = [](GNIO_Conn *, void * x) { static_cast<Peer *>(x)->drained(); };
      h->on_end = [](GNIO_Conn * conn, void * x, GNIO_EndReason r) {
        Peer * q = static_cast<Peer *>(x);
        q->service->ends.push_back(r);
        q->service->alerts.push_back(gnio_conn_tls_peer_alert(conn));
        q->conn = nullptr;
        q->ended(r);
        delete q;
        gnio_conn_destroy(conn);
      };
      return GNIO_OK;
    };
    GCU_Socket_Address a = address(ip);
    GNIO_Listener * listener = nullptr;
    ASSERT_EQ(gnio_server_listen(server, &a, &c, &listener), GNIO_OK);
    GCU_Socket_Address bound;
    ASSERT_EQ(gnio_listener_address(listener, &bound), GNIO_OK);
    port = bound.port;
  }
  void shut() {
    if (!server) {
      return;
    }
    EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
    EXPECT_TRUE(loop.until([this] { return gnio_server_outstanding(server) <= 1; }));
    EXPECT_TRUE(loop.until([this] { return gnio_server_detach_loop(attached) == GNIO_OK; }));
    EXPECT_TRUE(loop.until([this] { return gnio_server_destroy(server, nullptr) == GNIO_OK; }));
    server = nullptr;
  }
};

// What a place at the end of a route says: `hello` when it is connected to, then an echo
// of what it reads, `goodbye` when the other side has finished, and its own end.
struct Place : Service {
  std::string hello, goodbye;
  bool reset_on_data = false;
  bool finish_first = false; // it ends its side at once
  std::string once;          // said to the first it reads, in place of the echo
  std::string read;          // over every connection
  using Service::Service;
  ~Place() override {
    shut();
  }
  struct Echo : Peer {
    size_t left = 0; // of `goodbye`
    Place & place() {
      return *static_cast<Place *>(service);
    }
    void opened() override {
      if (!place().hello.empty()) {
        say(place().hello);
      }
      if (place().finish_first) {
        EXPECT_EQ(gnio_conn_shutdown_write(conn), GNIO_OK);
      }
    }
    void data(const std::string & s) override {
      place().read += s;
      if (place().reset_on_data) {
        (void)gnio_conn_close(conn, GNIO_END_RESET);
        return;
      }
      if (!place().once.empty()) {
        if (place().read.size() == s.size()) {
          say(place().once);
        }
        return;
      }
      if (place().finish_first || !place().goodbye.empty()) {
        return;
      }
      say(s);
      if (gnio_conn_output_buffered(conn) > 16384) {
        (void)gnio_conn_pause_read(conn);
      }
    }
    void finished() override {
      left = place().goodbye.size();
      go_on();
    }
    void drained() override {
      if (eof) {
        go_on();
      } else {
        (void)gnio_conn_resume_read(conn);
      }
    }
    void go_on() {
      if (left > 0) {
        const std::string & all = place().goodbye;
        const size_t n = left < 16384 ? left : 16384;
        const size_t at = all.size() - left;
        left -= n;
        say(all.substr(at, n));
      } else if (!place().finish_first) {
        (void)gnio_conn_shutdown_write(conn);
      }
    }
  };
  std::unique_ptr<Peer> make() override {
    return std::make_unique<Echo>();
  }
};

// A proxy that connects onward to the port `places` gives for a host, or to the port
// asked for on this machine.
struct Proxy : Service {
  enum Kind { SOCKS, CONNECT };
  Kind kind;
  std::map<std::string, uint16_t> places;
  std::string user, password; // asked for when set
  std::vector<std::string> asked;
  size_t onward = 0; // connections
  bool wait_for_place = false; // its answer goes with the place's first octets
  bool spoil = false;          // one octet of what the place says next
  loopfx::Dialer dialer;

  Proxy(Loop & l, Kind k) : Service(l), kind(k), dialer(l) {}
  ~Proxy() override {
    shut();
    EXPECT_TRUE(loop.until([this] { return onward == 0; }));
  }

  struct Relay : Peer {
    // The connection onward, which may outlive this one.
    struct Onward {
      Relay * near;
      size_t & count;
      GNIO_Conn * conn = nullptr;
      Onward(Relay * n, size_t & c) : near(n), count(c) {
        count++;
      }
      ~Onward() {
        count--;
      }
    };
    enum { GREETING, WHO, REQUEST, OPENING, OPEN } state = GREETING;
    std::string in;    // not yet understood, or not yet sent on
    std::string answer;
    Onward * far = nullptr;

    Proxy & proxy() {
      return *static_cast<Proxy *>(service);
    }
    void refuse(const std::string & s) {
      say(s);
      (void)gnio_conn_close_staged(conn, 1000, 65536);
    }
    void data(const std::string & s) override {
      if (state == OPEN) {
        send(far->conn, s);
        if (gnio_conn_output_buffered(far->conn) > 16384) {
          (void)gnio_conn_pause_read(conn);
        }
        return;
      }
      in += s;
      if (proxy().kind == CONNECT) {
        connect_request();
      } else {
        while (conn && state < OPENING && socks()) {
        }
      }
    }
    static void send(GNIO_Conn * c, const std::string & s) {
      EXPECT_EQ(gnio_conn_write(c, reinterpret_cast<const uint8_t *>(s.data()), s.size()),
          GNIO_OK);
    }
    bool socks() {
      auto u8 = [this](size_t i) { return static_cast<uint8_t>(in[i]); };
      const bool secret = !proxy().user.empty();
      if (state == GREETING) {
        if (in.size() < 2 || in.size() < 2u + u8(1)) {
          return false;
        }
        const std::string methods = in.substr(2, u8(1));
        in.erase(0, 2u + u8(1));
        const char want = secret ? 2 : 0;
        if (methods.find(want) == std::string::npos) {
          refuse(std::string("\x05\xff", 2));
          return false;
        }
        say(std::string("\x05", 1) + want);
        state = secret ? WHO : REQUEST;
        return true;
      }
      if (state == WHO) {
        if (in.size() < 2 || in.size() < 3u + u8(1) || in.size() < 3u + u8(1) + u8(2u + u8(1))) {
          return false;
        }
        const size_t n = u8(1), m = u8(2 + n);
        const bool ok =
            in.substr(2, n) == proxy().user && in.substr(3 + n, m) == proxy().password;
        in.erase(0, 3 + n + m);
        if (!ok) {
          refuse(std::string("\x01\x01", 2));
          return false;
        }
        say(std::string("\x01\x00", 2));
        state = REQUEST;
        return true;
      }
      if (in.size() < 5) {
        return false;
      }
      EXPECT_EQ(hex(in.substr(0, 3)), "050100");
      std::string host;
      size_t at = 0;
      if (in[3] == 3) {
        at = 5u + u8(4);
        if (in.size() < at + 2) {
          return false;
        }
        host = in.substr(5, u8(4));
      } else {
        const size_t n = in[3] == 1 ? 4 : 16;
        at = 4 + n;
        if (in.size() < at + 2) {
          return false;
        }
        host = (n == 4 ? "v4 " : "v6 ") + hex(in.substr(4, n));
      }
      const uint16_t port = static_cast<uint16_t>(u8(at) << 8 | u8(at + 1));
      in.erase(0, at + 2);
      answer = bytes("05000001000000000000");
      go(host, port);
      return false;
    }
    void connect_request() {
      if (state != GREETING) {
        return;
      }
      const size_t end = in.find("\r\n\r\n");
      if (end == std::string::npos) {
        return;
      }
      const std::string head = in.substr(0, end + 2);
      in.erase(0, end + 4);
      EXPECT_EQ(head.compare(0, 8, "CONNECT "), 0) << head;
      const std::string target = head.substr(8, head.find(' ', 8) - 8);
      const size_t colon = target.rfind(':');
      if (!proxy().user.empty()
          && head.find("Proxy-Authorization: " + proxy().user + "\r\n") == std::string::npos) {
        say("HTTP/1.1 407 Who\r\n\r\n");
        return; // and it may ask again
      }
      answer = "HTTP/1.1 200 Yes\r\n\r\n";
      go(target.substr(0, colon), static_cast<uint16_t>(std::stoi(target.substr(colon + 1))));
    }
    void go(const std::string & host, uint16_t port) {
      proxy().asked.push_back(host + " " + std::to_string(port));
      state = OPENING;
      auto known = proxy().places.find(host);
      if (known != proxy().places.end()) {
        port = known->second;
      }
      far = new Onward(this, proxy().onward);
      GNIO_DialOptions o;
      std::memset(&o, 0, sizeof o);
      o.ctx = far;
      o.user = far;
      o.handler.on_data = [](GNIO_Conn * c, void * x, const uint8_t * d, size_t n) {
        Onward * f = static_cast<Onward *>(x);
        if (!f->near) {
          return;
        }
        std::string s(reinterpret_cast<const char *>(d), n);
        if (f->near->proxy().spoil) {
          f->near->proxy().spoil = false;
          s.back() = static_cast<char>(s.back() ^ 1);
        }
        s = f->near->answer + s;
        f->near->answer.clear();
        f->near->say(s);
        if (gnio_conn_output_buffered(f->near->conn) > 16384) {
          (void)gnio_conn_pause_read(c);
        }
      };
      o.handler.on_drain = [](GNIO_Conn *, void * x) {
        Onward * f = static_cast<Onward *>(x);
        if (f->near) {
          (void)gnio_conn_resume_read(f->near->conn);
        }
      };
      o.handler.on_read_eof = [](GNIO_Conn *, void * x) {
        Onward * f = static_cast<Onward *>(x);
        if (f->near) {
          (void)gnio_conn_shutdown_write(f->near->conn);
        }
      };
      o.handler.on_end = [](GNIO_Conn * c, void * x, GNIO_EndReason r) {
        Onward * f = static_cast<Onward *>(x);
        if (f->near) {
          f->near->far = nullptr;
          if (r != GNIO_END_CLOSED) {
            (void)gnio_conn_close(f->near->conn, GNIO_END_RESET);
          }
        }
        delete f;
        gnio_conn_destroy(c);
      };
      o.on_dialed = [](void * x, GNIO_Dial *, GNIO_Result r, GNIO_Conn * c,
                        const GNIO_DialReport *) {
        Onward * f = static_cast<Onward *>(x);
        if (r != GNIO_OK) {
          if (f->near) {
            f->near->far = nullptr;
            f->near->refuse(f->near->proxy().kind == CONNECT ? "HTTP/1.1 502 No\r\n\r\n"
                                                             : bytes("05050001000000000000"));
          }
          delete f;
          return;
        }
        if (!f->near) {
          gnio_conn_destroy(c);
          return;
        }
        f->conn = c;
        // What one side still holds when both have closed is the other's.
        gnio_conn_set_keeps(c);
        gnio_conn_set_keeps(f->near->conn);
        f->near->opened_onward();
      };
      GCU_Socket_Address a = address("127.0.0.1", port);
      ASSERT_EQ(gnio_dial_address(proxy().dialer.d, proxy().loop.gcu, &a, 1, &o, nullptr),
          GNIO_OK);
    }
    void opened_onward() {
      state = OPEN;
      if (!proxy().wait_for_place) {
        say(answer);
        answer.clear();
      }
      if (!in.empty()) {
        send(far->conn, in);
        in.clear();
      }
      if (eof) {
        (void)gnio_conn_shutdown_write(far->conn);
      }
    }
    void finished() override {
      if (far && far->conn) {
        (void)gnio_conn_shutdown_write(far->conn);
      } else if (!far) {
        (void)gnio_conn_shutdown_write(conn);
      }
    }
    void drained() override {
      if (far && far->conn) {
        (void)gnio_conn_resume_read(far->conn);
      }
    }
    void ended(GNIO_EndReason r) override {
      if (!far) {
        return;
      }
      Onward * f = far;
      far = nullptr;
      f->near = nullptr;
      if (f->conn && r != GNIO_END_CLOSED) {
        (void)gnio_conn_close(f->conn, GNIO_END_RESET);
      }
    }
  };
  std::unique_ptr<Peer> make() override {
    return std::make_unique<Relay>();
  }
};

// A proxy that says what it is told to: one of `lines` for each time it hears something,
// and with none left it ends its side, or says nothing more.
struct Parrot : Service {
  std::vector<std::string> lines;
  bool silent = false;
  std::string read;
  using Service::Service;
  ~Parrot() override {
    shut();
  }
  struct Bird : Peer {
    size_t at = 0;
    void data(const std::string & s) override {
      Parrot & p = *static_cast<Parrot *>(service);
      p.read += s;
      if (at < p.lines.size()) {
        say(p.lines[at++]);
      } else if (!p.silent) {
        (void)gnio_conn_shutdown_write(conn);
      }
    }
    void finished() override {
      if (!static_cast<Parrot *>(service)->silent) {
        (void)gnio_conn_shutdown_write(conn);
      }
    }
  };
  std::unique_ptr<Peer> make() override {
    return std::make_unique<Bird>();
  }
};

} // namespace proxyfx

#endif // GHOTI_IO_GNIO_TESTS_PROXY_FIXTURE_H
