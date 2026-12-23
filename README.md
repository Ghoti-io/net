# Ghoti.io Net

The connection layer of the Ghoti.io network libraries (`GNIO`). It joins the
operating-system primitives in [cutil](https://github.com/Ghoti-io/cutil) -
sockets, the event loop, the system resolver - to the protocol libraries above
it, so that every protocol runtime gets dialing, listening, byte streams,
deadlines, memory accounting and TLS without writing them again. It holds
nothing specific to one protocol. It is part of the [Ghoti.io
suite](https://github.com/Ghoti-io/suite).

## Status

**In progress.** Implemented: the limits, the memory budget, the clocks,
connections with their streams, the scripted transport a protocol is tested on,
listening, dialing by name or address, TLS in both roles, and fibers.
Connection pooling and dialing through a proxy are not implemented. No
interface is stable until the suite's first release.

## Scope

What the library does:

- **Listening.** Listeners and accept, with each connection handed to the
  least-loaded event loop; caps on connections in total and per address, and on
  handshakes in progress; adopting a listening socket inherited from a parent
  process; the PROXY protocol, versions 1 and 2, from listed sources only;
  backoff on accept errors.
- **Streams.** A connection is a byte stream with backpressure in both
  directions and a half-close. While the protocol has paused reading, one
  bounded read stays posted, so that a peer's close or reset is still seen.
- **Deadlines.** One deadline per connection on the event loop's monotonic
  clock, and progress rates for reads and writes.
- **Memory.** A counting wrapper around the caller's allocator, and a budget
  shared by everything a server holds.
- **TLS wrapping**, through [tls](https://github.com/Ghoti-io/tls): from the
  first byte, or mid-stream (STARTTLS). A mid-stream upgrade is refused when
  plaintext past the upgrade point has already been read (RFC 3207, section
  4.2). The negotiated ALPN protocol is reported to the protocol above, and a
  handshake suspended while the TLS library waits for revocation evidence, and
  a replacement of the TLS configuration, are carried through to it. TLS 1.3
  early data, when the configuration accepts it, reaches a protocol apart from
  ordinary data and ahead of it, because it may have been replayed; a protocol
  that does not ask for it apart gets it only once the handshake is done.
- **Dialing**, through a resolver interface: asynchronous, cancelable, and
  delivering answers per address family as they arrive. The default resolver is
  cutil's system resolver; [dns-client](https://github.com/Ghoti-io/dns-client)
  can take its place without a change here. Connection attempts follow Happy
  Eyeballs (RFC 8305). A dial-by-address entry never calls a resolver, so a
  resolver can use these sockets without recursing.
- **A test seam for protocols.** A scripted transport and a virtual clock (a
  monotonic millisecond and a Unix second), so that a protocol library can test
  against a scripted peer without a network.
- **Fibers.** Parking a fiber until a connection is readable or writable or a
  deadline passes, under a scheduler the caller supplies.

What a protocol decides stays with the protocol: dispatch on the negotiated
ALPN protocol, message formats and status codes, per-protocol timeout values,
and early-data policy. SOCKS5 and HTTP CONNECT proxies, connection pooling and
datagram endpoints are not implemented; each waits for a library that needs it.

## Where it sits

The Ghoti.io network libraries are built in four layers:

1. **Operating-system primitives** in `cutil`: sockets, the event loop, and the
   system resolver.
2. **Codecs**, one library per protocol family, with no I/O: bytes in and bytes
   out, testable and fuzzable without a network.
   [http](https://github.com/Ghoti-io/http), `tls` and
   [dns](https://github.com/Ghoti-io/dns) are codecs.
3. **The connection layer**, `net`: dialing, listening, byte streams,
   deadlines, memory accounting and TLS wrapping. It holds nothing specific to
   one protocol.
4. **Runtimes**, one per protocol and role, each a codec joined to `net`:
   [http-server](https://github.com/Ghoti-io/http-server),
   [http-client](https://github.com/Ghoti-io/http-client) and `dns-client`.

A codec takes the bare protocol name, its runtimes take `<protocol>-server` and
`<protocol>-client`, and the connection layer has the one neutral name.

This library is layer 3. Every runtime depends on it; it depends on no runtime
and no codec except `tls`, whose connections it wraps around a socket.

## Dependencies

It depends on [cutil](https://github.com/Ghoti-io/cutil), for the allocator,
the event loop, sockets and threads; [tls](https://github.com/Ghoti-io/tls),
for TLS wrapping; and [security](https://github.com/Ghoti-io/security), for
wiping ticket keys. A library is declared as a dependency only once code here
calls into it. `certificate` is not among them: nothing here calls one of its
functions, and its types (keys, trust stores) reach a caller through `tls`'s
interface.

pkg-config is the only way the library finds another; a dependency it cannot
find is a hard error naming the fix.

## Example

```c
#include <ghoti.io/net/net.h>

#include <stdio.h>

int main(void) {
  printf("Ghoti.io Net %s (0x%06x)\n", gnio_version_string(),
      gnio_version_number());
  return 0;
}
```

`examples/version.c` is this program; `make examples` builds it.
`examples/toyline.c` is a fuller one: a line protocol served by a listener over
TLS, from the first byte or upgraded by an SMTP-shaped STARTTLS, which `openssl
s_client -starttls smtp` and `gnutls-cli --starttls-proto=smtp` can drive.
`examples/dial.c` is a client: it dials a host by name, with TLS when given a
certificate file to trust, sends a line and prints the answer.

## The API

- `core.h`: `GNIO_Result`, the result vocabulary every Ghoti.io library shares
  plus the optional pair `GNIO_ERR_REFUSED` and `GNIO_ERR_CANCELLED`, and
  `gnio_result_string`; `GNIO_Limits` and `GNIO_Timeouts` with their
  `_default()` initializers; the version of the linked library
  (`gnio_version_string`, `gnio_version_number`) beside the `GNIO_VERSION_*`
  macros of the headers.
- `allocator.h`: `GNIO_Allocator`, which is cutil's `GCU_Allocator`, and
  `gnio_allocator_default`.
- `budget.h`: `GNIO_Budget`, a memory budget whose counting allocator wraps
  the caller's, refuses an allocation that would pass its limit, and reports
  the bytes held and the peak; safe to allocate through from any thread.
- `clock.h`: `GNIO_Clock`, the monotonic millisecond and the Unix second a
  connection reads; `gnio_clock_system`, the operating system's, whose
  millisecond is the one cutil's event loop times by; and `GNIO_VirtualClock`,
  a clock a test moves by hand.
- `conn.h`: `GNIO_Conn`, a connection between a protocol's callbacks and a
  `GNIO_Transport`: bytes in order, pause and resume, a bounded holding read
  that still sees the peer's close while paused, output refused whole past its
  bound, the half-close in both directions, the staged (lingering) close with
  its time and byte bounds from the protocol, the truncated close, and one
  `on_end` with the reason; a deadline and read and write progress rules
  (`GNIO_Progress`) on the monotonic clock, with `gnio_conn_next_wakeup` and
  `gnio_conn_tick` for the driver; and the bytes moved and the connection's
  age.
- `tls.h`: TLS under a connection, in the server or the client role.
  `GNIO_TlsSettings` (the `tls` configuration, the protocol's ALPN list, strict
  server names - on by default whenever an identity has a name - and whether a
  client that names nothing is served); `GNIO_TlsEndpoint`, whose context is
  swapped for new connections while old ones finish on theirs, with ticket-key
  rotation; `GNIO_TlsRef`, a borrowed object released once at its last use;
  `GNIO_TlsFetcher`, the interface a handshake suspended for revocation
  evidence is answered through; and `gnio_tls_nist_preset`, NIST SP 800-52 Rev.
  2's suites and groups. In `conn.h`, `gnio_conn_start_tls` starts TLS from the
  first byte or as an upgrade, refusing plaintext read past the upgrade command
  (RFC 3207, section 4.2); a stream that ends without `close_notify` is
  reported as truncated, never as a clean end; the handshake has its own
  deadline and per-loop count; early data comes to its own callback;
  `gnio_conn_tls_request_client_auth` asks a client for its certificate after
  the handshake; a peer's request to renegotiate is refused and reported; and
  the `gnio_conn_tls_*` accessors report what was negotiated.
- `script.h`: `GNIO_Script`, the scripted transport: a peer that sends bytes in
  chosen cuts, reads output, lets virtual time pass, closes and resets, so that
  a protocol is tested without sockets or real time; and a scripted revocation
  fetcher, resolver and connector.
- `proxy.h`: `gnio_proxy_parse`, the PROXY protocol header, versions 1 and
  2, read from the first bytes of a connection: bounded, checked field by
  field (the checksum included), and never guessed at.
- `server.h`: `GNIO_Server`, listening. Event loops attached by the caller or
  run on threads of the server's own; listeners bound here or adopted from a
  parent process (on Windows, `gnio_server_adopt_shared_listener`), and one
  closed by itself while the rest go on (`gnio_listener_close`); each connection
  handed to the least-loaded loop; caps in
  total, per client (an IPv4-mapped address counted as its IPv4 address, IPv6
  per /64) and per forwarding proxy; a pause on accept errors that mean a
  resource ran out, 10 ms doubling to 1 s; PROXY listeners that take the header
  from listed sources only and report the client it names; listeners that serve
  TLS from the first byte; limits and timeouts changed while it runs
  (`gnio_server_reconfigure`); work posted to one of its loops
  (`gnio_server_post`); the address-prefix rule its lists use
  (`gnio_prefix_match`) and the reader of a prefix's text
  (`gnio_prefix_parse`); and a stop that always finishes, with a drain time.
- `observe.h`: the end hook, called once as each connection ends with why, what
  TLS said, how many bytes moved and how long it lasted, and never a byte of
  what moved, for a server's connections and a dialer's; `gnio_server_stats`
  answers the counts beside it.
- `dial.h` and `resolve.h`: `GNIO_Dialer`, connecting by name or address
  with Happy Eyeballs (RFC 8305) and RFC 6724's ordering, over a resolver and
  a connector: by default the system's resolver (`gnio_resolver_system`) and
  sockets on the event loop, or the scripted ones of `script.h`; with TLS from
  the first byte on request. `examples/dial.c` shows it.
- `fiber.h`: `GNIO_FiberConn`, a connection used from a fiber that parks
  until it is readable or writable or a deadline passes, under the caller's
  scheduler or the one over a cutil loop.
- `inherit.h`: `gnio_inherited_from_environment`, the listening sockets a
  service manager passed (`LISTEN_FDS`, `LISTEN_FDNAMES`), taken only when
  `LISTEN_PID` (and, on Linux, `LISTEN_PIDFDID`) names this process.
- `net.h` includes everything.

The design, and the conventions the code follows, are in
[documentation/design.md](documentation/design.md).

## Building

```bash
export PKG_CONFIG_PATH="<prefix>/share/pkgconfig"
make test PREFIX=<prefix>
```

`<prefix>` holds the dependencies, installed by the suite's `install.sh` or by
each library's `make install PREFIX=<prefix>`. Pass `PREFIX` on every make: it
is also what gives the built programs their run path. Once installed, a program
links with `pkg-config --cflags --libs ghoti.io-net-0`.

`make test` runs the unit tests and these gates:

- `check-symbols`: every exported symbol carries the version namespace;
- `check-aliasing`: strict-aliasing warnings are armed;
- `check-stamps`: every compile rule records its flags;
- `check-harden`: no hardening flag was lost on the way to the objects, and the shared library binds its calls at load (Linux);
- `check-counters`: a count is changed and read only atomically;
- `check-edges`: the library includes and links nothing but its declared
  dependencies;
- `examples`: the examples build;
- `check-sanitizer-build`: the ASan+UBSan and ThreadSanitizer test programs
  build;
- `fuzz-replay`: each fuzz harness replays its corpus;
- `check-gate-tools`: what the heavier gates below are made of tells a fault
  from none, and each fault planted for them has its place;
- `check-fuzz-ub`: undefined behavior ends a fuzzing campaign (skipped, with a
  message, where there is no clang);
- `check-interop-anchors`: each defect planted for the interoperability check
  still applies to the source (no container is run);
- `check-defects`: each planted defect turns the tests red
  (`GHOTI_PLANT_WORKERS` sets how many run at once);
- `check-defects-selftest`: the script behind `check-defects` fails when one
  does not.

These run the same tests under an instrument, or look for what no test asks.
They take longer, so `make test` leaves them out:

| Target | What it does |
| --- | --- |
| `test-asan` | the tests under AddressSanitizer and UndefinedBehaviorSanitizer |
| `test-valgrind` | the tests under Valgrind |
| `test-tsan` | the tests under ThreadSanitizer; every Ghoti.io library in the prefix has to be built with it too, and the target names one that is not |
| `check-alloc-sweep` | each fuzz corpus file once for every allocation made during it, with that one refused, and again with every later one refused too (glibc only) |
| `fuzz` | each fuzz harness as a campaign of `FUZZ_TIME` seconds (it needs clang) |
| `coverage` | the lines the tests run, and a list of those they do not |
| `check-gate-plants` | for each gate above but `coverage`, planted faults it has to report (`GATE` names one gate) |

Each runs every program to its end and names what failed; `TEST_ONLY` (or
`SWEEP_ONLY`) then runs only that again, and `TEST_FILTER` is a googletest
filter.

`make check-interop` runs `examples/toyline`
against `openssl s_client` and `gnutls-cli`, and `examples/dial` against
`openssl s_server` and `gnutls-serv`, in containers (it needs podman, or the
engine `$GHOTI_CONTAINER_ENGINE` names, and the pinned images), and `make
interop-plants` shows that it catches the defects planted for it. `make help`
lists the main targets.

## License

LGPL-3.0-only. `COPYING` holds the GPL-3.0 and `COPYING.LESSER` the LGPL-3.0
that is written as additional permissions on top of it. Contributions are not
being accepted at this time; `CONTRIBUTING.md` says why. `SECURITY.md` says how
to report a vulnerability.
