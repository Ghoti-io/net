# Net: design

**Status:** design. The library is a scaffold: apart from *What exists*, this
document describes what is planned, and none of it is implemented yet.

## Purpose

The connection layer of the Ghoti.io network libraries (`GNIO`). It joins the
operating-system primitives in [cutil](https://github.com/Ghoti-io/cutil) -
sockets, the event loop, the system resolver - to the protocol libraries above
it, so that every protocol runtime gets dialing, listening, byte streams,
deadlines, memory accounting and TLS without writing them again. It holds
nothing specific to one protocol.

## Layering

The Ghoti.io network libraries are built in four layers:

1. **Operating-system primitives** in `cutil`: sockets, the event loop, and the
   system resolver.
2. **Codecs**, one library per protocol family, with no I/O: bytes in and bytes
   out, testable and fuzzable without a network.
   [http](https://github.com/Ghoti-io/http),
   [tls](https://github.com/Ghoti-io/tls) and
   [dns](https://github.com/Ghoti-io/dns) are codecs.
3. **The connection layer**, `net`: dialing, listening, byte streams,
   deadlines, memory accounting and TLS wrapping. It holds nothing specific to
   one protocol.
4. **Runtimes**, one per protocol and role, each a codec joined to `net`:
   [http-server](https://github.com/Ghoti-io/http-server),
   [http-client](https://github.com/Ghoti-io/http-client) and
   [dns-client](https://github.com/Ghoti-io/dns-client).

A codec takes the bare protocol name, its runtimes take `<protocol>-server` and
`<protocol>-client`, and the connection layer has the one neutral name.

This library is layer 3. Every runtime depends on it; it depends on no runtime
and no codec except `tls`, whose connections it wraps around a socket.

The layering fixes what may depend on what. A codec never depends on `net` or
on a runtime, so it stays testable without a network. `net` never depends on a
runtime, so a resolver such as `dns-client`, which needs `net`'s sockets, plugs
into `net`'s resolver interface instead of being called by it. A runtime
depends on its codec and on `net`, and never on another protocol's runtime
except where its design says why.

## Scope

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
- **TLS wrapping**, through `tls`: from the first byte, or mid-stream
  (STARTTLS). A mid-stream upgrade is refused when plaintext past the upgrade
  point has already been read (RFC 3207, section 4.2). The negotiated ALPN
  protocol is reported to the protocol above, and a handshake suspended while
  the TLS library waits for revocation evidence, and a replacement of the TLS
  configuration, are carried through to it.
- **Dialing**, through a resolver interface: asynchronous, cancelable, and
  delivering answers per address family as they arrive. The default resolver is
  cutil's system resolver; `dns-client` can take its place without a change
  here. Connection attempts follow Happy Eyeballs (RFC 8305). A dial-by-address
  entry never calls a resolver, so a resolver can use these sockets without
  recursing.
- **A test seam for protocols.** A scripted transport and a virtual clock (a
  monotonic millisecond and a Unix second), so that a protocol library can test
  against a scripted peer without a network.
- **Fibers.** Parking a fiber until a connection is readable or writable or a
  deadline passes, under a scheduler the caller supplies.

## Outside this library

What a protocol decides stays with the protocol: dispatch on the negotiated
ALPN protocol, message formats and status codes, per-protocol timeout values,
and early-data policy. SOCKS5 and HTTP CONNECT proxies, connection pooling and
datagram endpoints are planned for when the first client library needs them.

## Dependencies

It depends on `cutil` today, for the allocator. A library is declared as a
dependency only once code here calls into it, so each of these is added by the
commit that first does:

- `tls`, for TLS wrapping, implicit and mid-stream.

`certificate` is not among them: nothing here calls one of its functions;
certificates reach `net` only inside `tls`.

`make check-edges` enforces the declared list: an `#include` of another
Ghoti.io library, or a `NEEDED` entry for one, that is not declared fails the
build.

## What exists

- The result vocabulary, `GNIO_Result`, with `gnio_result_string`. It is the
  one every Ghoti.io library shares, in the same order; nothing returns a
  result yet, and a code this library comes to need is added before
  `GNIO_RESULT_COUNT`.
- The version: `GNIO_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `_STRING` and
  `_NUMBER` for the headers, and `gnio_version_string` and
  `gnio_version_number` for the linked library. The version and the symbol
  namespace token are generated from the Makefile, so the token in every
  exported symbol is the one that names the shared library, the pkg-config file
  and the install directory.
- `GNIO_Allocator`, cutil's `GCU_Allocator` under this library's name, and
  `gnio_allocator_default`.
- Unit tests of all of the above; a fuzz harness, `tests/fuzz/fuzz_core.cpp`,
  that drives the same entry points until the first function that reads input
  brings a harness for its format; and the gates `make test` runs.

## Conventions the code will follow

- **Results.** A function that can fail returns `GNIO_Result`; zero is success.
  Output parameters come last and are written only on success, and on failure
  nothing is left allocated for the caller to free.
- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `gnio_allocator_default()`, and is freed by the
  matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded gets a cap
  in a `GNIO_Limits` structure with a `gnio_limits_default()` initializer,
  added with the first code that meets such a quantity. Exceeding a cap is
  `GNIO_ERR_LIMIT`, never a silent truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GNIO_` or
  `gnio_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.
