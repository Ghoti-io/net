# Ghoti.io Net

Write a network server or client without writing the hard parts. You give the
library a few functions to call: a connection opened, some bytes arrived, it
ended. The library opens and accepts the connections, encrypts them with TLS if
you want, and enforces time limits and memory limits.

It knows nothing about any particular protocol, so it suits one you design
yourself. It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite).

> If you want a web server, use
> [Ghoti.io HTTP Server](https://github.com/Ghoti-io/http-server), which is built
> on this library.

**Net is not finished.** It cannot yet use UDP. The rest of this page works today.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What's in the box](#whats-in-the-box) · [A client](#a-client) · [TLS](#tls) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on Net](#working-on-net)

## A first look

This program, `lines.c`, is a server. It greets each client, then sends back
whatever the client sends.

```c
#include <ghoti.io/net/net.h>
#include <stdio.h>
#include <string.h>

static void opened(GNIO_Conn * conn, void * ctx) {
  (void)ctx;
  gnio_conn_write(conn, (const uint8_t *)"Hello!\n", 7);
}

// Send back whatever arrives. If the client is not reading its answers, hang up.
static void data(GNIO_Conn * conn, void * ctx, const uint8_t * bytes, size_t length) {
  (void)ctx;
  if (gnio_conn_write(conn, bytes, length) != GNIO_OK) {
    gnio_conn_close(conn, GNIO_END_LIMIT);
  }
}

// The client has finished sending. Finish too, once everything has been sent.
static void finished(GNIO_Conn * conn, void * ctx) {
  (void)ctx;
  gnio_conn_shutdown_write(conn);
}

static void ended(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  (void)ctx;
  printf("%llu bytes in, %llu out, %s\n",
      (unsigned long long)gnio_conn_bytes_in(conn),
      (unsigned long long)gnio_conn_bytes_out(conn),
      gnio_end_reason_string(reason));
}

// Called for each new connection: choose the functions that will handle it.
static GNIO_Result accepted(void * ctx, const GNIO_ConnInfo * info,
    GNIO_ConnHandler * handler, void ** conn_ctx) {
  (void)ctx;
  (void)info;
  *handler = (GNIO_ConnHandler){
      .on_open = opened, .on_data = data, .on_read_eof = finished, .on_end = ended};
  *conn_ctx = NULL; // Passed to those functions as ctx.
  return GNIO_OK;
}

int main(void) {
  GNIO_ServerConfig config;
  gnio_server_config_default(&config);
  GNIO_ListenerConfig listener = {.on_accept = accepted};

  GCU_Socket_Address address;
  gcu_socket_address_loopback(&address, GCU_SOCKET_IPV4, 7000);

  GNIO_Server * server = NULL;
  GNIO_Result r = gnio_server_create(&config, &server);
  if (r == GNIO_OK) {
    r = gnio_server_run_threads(server, 1);
  }
  if (r == GNIO_OK) {
    r = gnio_server_listen(server, &address, &listener, NULL);
  }
  if (r == GNIO_OK) {
    printf("Listening on 127.0.0.1:7000 - press Enter to stop\n");
    getchar();
  }
  else {
    fprintf(stderr, "failed: %s\n", gnio_result_string(r));
  }

  if (server) {
    gnio_server_stop(server, 5000); // Give connections up to 5 seconds to finish.
    gnio_server_join(server);
    gnio_server_destroy(server, NULL);
  }
  return r == GNIO_OK ? 0 : 1;
}
```

Run it, and from another terminal type something to it with `nc 127.0.0.1 7000`,
or run the [client below](#a-client). For that client, the server prints:

```
Listening on 127.0.0.1:7000 - press Enter to stop
13 bytes in, 20 out, closed
```

## Get it

Net comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o lines lines.c $(pkg-config --cflags --libs ghoti.io-net-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What's in the box

`#include <ghoti.io/net/net.h>` brings in everything. You can also include only
the header you need.

| I want to... | Header | Start with |
| --- | --- | --- |
| Accept connections | [`server.h`](include/ghoti.io/net/server.h) | `gnio_server_create()`, `gnio_server_listen()` |
| Connect by name or address | [`dial.h`](include/ghoti.io/net/dial.h) | `gnio_dial_name()`, `gnio_dial_address()` |
| Keep connections and use them again | [`pool.h`](include/ghoti.io/net/pool.h) | `gnio_pool_create()`, `gnio_pool_acquire()` |
| Send, pause, or close a connection | [`conn.h`](include/ghoti.io/net/conn.h) | `gnio_conn_write()`, `gnio_conn_pause_read()`, `gnio_conn_close_staged()` |
| Give up on a slow or silent peer | [`conn.h`](include/ghoti.io/net/conn.h) | `gnio_conn_set_deadline()`, `gnio_conn_set_read_progress()` |
| Use TLS, from the start or later | [`tls.h`](include/ghoti.io/net/tls.h), [`conn.h`](include/ghoti.io/net/conn.h) | `gnio_tls_endpoint_create()`, `gnio_conn_start_tls()` |
| Write straight-line code instead of callbacks | [`fiber.h`](include/ghoti.io/net/fiber.h) | `gnio_fiber_conn_read()`, `gnio_fiber_park()` |
| Change the limits and timeouts | [`core.h`](include/ghoti.io/net/core.h) | `gnio_limits_default()`, `gnio_timeouts_default()` |
| Change them while the server runs | [`server.h`](include/ghoti.io/net/server.h) | `gnio_server_reconfigure()` |
| Stop listening on one address and keep the rest | [`server.h`](include/ghoti.io/net/server.h) | `gnio_listener_close()` |
| Learn the real client's address behind a load balancer | [`server.h`](include/ghoti.io/net/server.h), [`proxy.h`](include/ghoti.io/net/proxy.h) | `proxy_protocol` in `GNIO_ListenerConfig` |
| Take over sockets from systemd | [`inherit.h`](include/ghoti.io/net/inherit.h) | `gnio_inherited_from_environment()` |
| Count and log connections | [`server.h`](include/ghoti.io/net/server.h), [`observe.h`](include/ghoti.io/net/observe.h) | `gnio_server_stats()`, `GNIO_EndHook` |
| Choose which addresses a dial may reach | [`address.h`](include/ghoti.io/net/address.h), [`resolve.h`](include/ghoti.io/net/resolve.h) | `gnio_address_allowed()`, `gnio_resolver_judged()` |
| Connect through SOCKS5 proxies, or ones I ask in my own way | [`route.h`](include/ghoti.io/net/route.h) | `gnio_route_create()`, `route` in `GNIO_DialOptions` |
| Look names up my own way | [`resolve.h`](include/ghoti.io/net/resolve.h) | `GNIO_Resolver` |
| Test my protocol with no network and no waiting | [`script.h`](include/ghoti.io/net/script.h), [`clock.h`](include/ghoti.io/net/clock.h) | `GNIO_Script`, `GNIO_VirtualClock` |

## A client

This program, `dial.c`, connects to the server above. It uses the same kind of
functions as the server. A client also needs an event loop, which comes from
[CUtil](https://github.com/Ghoti-io/cutil).

```c
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/net.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

typedef struct Client {
  GNIO_Conn * conn;
  bool done;
} Client;

static void opened(GNIO_Conn * conn, void * ctx) {
  (void)ctx;
  gnio_conn_write(conn, (const uint8_t *)"How are you?\n", 13);
  gnio_conn_shutdown_write(conn); // That is all this program has to say.
}

static void data(GNIO_Conn * conn, void * ctx, const uint8_t * bytes, size_t length) {
  (void)conn;
  (void)ctx;
  fwrite(bytes, 1, length, stdout);
}

static void ended(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  (void)conn;
  Client * client = ctx;
  printf("%s\n", gnio_end_reason_string(reason));
  client->done = true;
}

// Called once, when the connection is made or could not be.
static void dialed(void * user, GNIO_Dial * dial, GNIO_Result result, GNIO_Conn * conn,
    const GNIO_DialReport * report) {
  (void)dial;
  Client * client = user;
  client->conn = conn;
  if (result != GNIO_OK) {
    fprintf(stderr, "cannot connect: %s\n", gnio_dial_failure_string(report->failure));
    client->done = true;
  }
}

int main(void) {
  Client client = {0};
  GCU_Loop * loop = NULL;
  if (gcu_loop_create(&loop, NULL) != GCU_LOOP_OK) {
    return 1;
  }
  GNIO_DialerConfig config;
  gnio_dialer_config_default(&config);
  GNIO_Dialer * dialer = NULL;
  GNIO_Result r = gnio_dialer_create(&config, &dialer);

  GNIO_DialOptions options = {
      .handler = {.on_open = opened, .on_data = data, .on_end = ended},
      .ctx = &client,
      .on_dialed = dialed,
      .user = &client};
  if (r == GNIO_OK) {
    r = gnio_dial_name(dialer, loop, "localhost", strlen("localhost"), 7000,
        &options, NULL);
  }
  while (r == GNIO_OK && !client.done && gcu_loop_run_once(loop, -1) == GCU_LOOP_OK) {
  }

  gnio_conn_destroy(client.conn);
  // Let the loop finish what the dial left behind, then clean up.
  while (gnio_dialer_outstanding(dialer)
      && gcu_loop_run_once(loop, -1) == GCU_LOOP_OK) {
  }
  gnio_dialer_destroy(dialer, NULL);
  gcu_loop_destroy(loop);
  return r == GNIO_OK && client.conn ? 0 : 1;
}
```

It prints:

```
Hello!
How are you?
closed
```

If a name has several addresses, the dialer tries them for you. When one is slow
to answer it starts on the next, and it uses the first that connects.

## TLS

The functions that handle a connection stay the same with TLS. They still see
plain text.

- **A server:** make an endpoint with `gnio_tls_endpoint_create()` and put it in
  the `tls` field of the `GNIO_ListenerConfig`.
- **A client:** make an endpoint with the client role and put it in the `tls`
  field of the `GNIO_DialOptions`.
- **An upgrade in mid-conversation**, such as STARTTLS: call
  `gnio_conn_start_tls()`.

Two example programs show the whole of it, including loading certificates:
[`toyline.c`](examples/toyline.c) is a server and [`dial.c`](examples/dial.c) is
a client. `make examples` builds both.

## Good to know

- **Do not block in a callback.** Many connections share one thread, and all of
  them wait while your function runs. A connection stays on one thread, so its
  callbacks never run at the same time as each other.
- **`gnio_conn_write()` takes all of the data or none of it.** A connection holds
  at most 64 KiB that the peer has not taken. A write that would pass that returns
  `GNIO_ERR_LIMIT`. To send a lot, write what `gnio_conn_output_room()` allows,
  and continue from the `on_drain` callback.
- **Data arrives in pieces of any size.** One message from the peer may come in
  several calls, or several messages in one. Copy what you need: the bytes are
  only valid during the call.
- **`gnio_conn_close()` throws away what has not been sent.** To finish politely,
  use `gnio_conn_shutdown_write()` or `gnio_conn_close_staged()`.
- **`on_end` is called once for each connection**, whatever ended it. A
  connection that fails its TLS handshake gets `on_end` without `on_open`. It is the place to free your own data. On a server, the connection itself is
  freed for you. On a client, call `gnio_conn_destroy()`.
- **A server never waits forever to stop.** `gnio_server_stop()` gives
  connections the time you choose, then ends those that remain. Call
  `gnio_server_join()` next, and `gnio_server_destroy()` last.
- **Every limit has a default.** A server allows 10,000 connections, 256 from one
  client address, and 512 MiB of memory for everything it holds. A TLS handshake
  has 10 seconds, and connecting has 30.
- **There is no idle timeout by default**, because only your protocol knows what
  is too long. Set one with `gnio_conn_set_deadline()`.
- **The operating system holds data too.** On Linux, `max_unread_bytes` bounds
  what it stores for you while you are not reading (2 MiB for each connection),
  and `max_unsent_bytes` bounds what it holds that has not been sent (128 KiB).
  On other systems these two settings do nothing.
- **A peer that fails the TLS handshake is told why** before the connection
  closes. This can keep the socket open for up to two more seconds.

## Learn more

- [Design](documentation/design.md): how each part behaves, every default and the
  reason for it, and the rules TLS follows.

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

Net has not had its first release, so its API can still change. Its TLS is tested
against OpenSSL and GnuTLS, as a server and as a client.

Not included: UDP.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Cross-built and tested under Wine; not tested on a real Windows machine |
| macOS | Does not work yet: CUtil's event loop does not support it |

## Working on Net

Net needs [CUtil](https://github.com/Ghoti-io/cutil) (sockets and the event loop),
[TLS](https://github.com/Ghoti-io/tls) and
[Security](https://github.com/Ghoti-io/security) (wiping keys from memory). The
suite installs them for you. The tests also need
[GoogleTest](https://github.com/google/googletest) and Python 3.

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/net test PREFIX="$PWD/.local"
```

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests, builds the examples, and checks that the tests catch planted bugs |
| `make test-asan` | Runs the tests with memory and undefined-behavior checks |
| `make test-valgrind` | Runs the tests under Valgrind |
| `make test-tsan` | Looks for data races. Every Ghoti.io library in the prefix must be built the same way |
| `make check-alloc-sweep` | Checks what happens when each memory allocation fails |
| `make check-interop` | Runs the examples against OpenSSL and GnuTLS (needs Podman or Docker) |
| `make coverage` | Reports how much of the code the tests reach |
| `make fuzz` | Builds and runs the fuzzers (needs Clang) |
| `make help` | Lists everything else |

The [design page](documentation/design.md) describes these checks.

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
