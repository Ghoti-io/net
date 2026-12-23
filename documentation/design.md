# Net: design

**Status:** in progress. Streams, memory, deadlines, the test seam, the server
(listening, the hand-off to event loops, the caps, the PROXY protocol, stop and
destroy), TLS in both roles, dialing by name or address, connection pools, and
fibers are built; *What exists* lists them. Dialing through a proxy is not built.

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
and early-data policy. SOCKS5 and HTTP CONNECT proxies and datagram endpoints are
not built; each waits for a library that needs it.

## Dependencies

It depends on:

- `cutil`, for the allocator, the event loop, sockets, threads and the
  monotonic clock;
- `tls`, for TLS wrapping, from the first byte and mid-stream;
- `security`, for wiping ticket keys dropped from the keyring (`gsec_wipe`).

A library is declared as a dependency only once code here calls into it.
`certificate` is not among them: nothing here calls one of its functions. Its
types reach a caller through `tls`'s interface (a `GTLS_Identity` holds a
`GCERT_Key`), so a program that loads keys or builds a trust store uses it
through `tls`, as `examples/toyline.c` does.

`make check-edges` enforces the declared list: an `#include` of another
Ghoti.io library, or a `NEEDED` entry for one, that is not declared fails the
build.

## What exists

- The result vocabulary, `GNIO_Result`, with `gnio_result_string`: the nine
  codes every Ghoti.io library shares, in the same order, then the optional
  pair `GNIO_ERR_REFUSED` and `GNIO_ERR_CANCELLED` (see *Results*).
- `GNIO_Limits` and `GNIO_Timeouts` with `gnio_limits_default` and
  `gnio_timeouts_default` (see *Limits and timeouts*).
- The version: `GNIO_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `_STRING` and
  `_NUMBER` for the headers, and `gnio_version_string` and
  `gnio_version_number` for the linked library. The version and the symbol
  namespace token are generated from the Makefile, so the token in every
  exported symbol is the one that names the shared library, the pkg-config file
  and the install directory.
- `GNIO_Allocator`, cutil's `GCU_Allocator` under this library's name, and
  `gnio_allocator_default`.
- The memory budget, `GNIO_Budget` (see *Memory*).
- The clock interface, `GNIO_Clock`, the operating system's clocks,
  `gnio_clock_system`, and the virtual clock, `GNIO_VirtualClock` (see
  *Clocks*).
- Connections, `GNIO_Conn`, over the transport interface `GNIO_Transport`:
  backpressure both ways, the half-close, the holding read, the output bound,
  the staged close and the end report (see *Streams*), and the deadline and
  progress rates (see *Deadlines and progress*).
- The scripted transport, `GNIO_Script` (see *The test seam*), and the toy line
  protocol the tests drive through it; the scripted resolver and connector a
  dial is tested on (see *Dialing*).
- The PROXY protocol header parser, `gnio_proxy_parse` (see *The PROXY
  protocol*).
- The server, `GNIO_Server`: event loops attached or run on threads of its own,
  listeners (bound here or adopted), accept with its backoff, the hand-off to
  the least-loaded loop, the caps, PROXY listeners, the socket transport,
  limits, timeouts and an application's settings changed while it runs
  (`gnio_server_reconfigure`), work posted to one of its loops
  (`gnio_server_post`), stop and destroy (see *Listening*).
- Inherited listening sockets, `gnio_inherited_from_environment` (see
  *Listening*).
- TLS in both roles (see *TLS*): from the first byte, on a connection, a
  listener or a dial, and mid-stream; the handshake deadline and the per-loop
  count; early data, post-handshake client authentication, and a peer's request
  to renegotiate, refused and reported; suspension for revocation evidence and
  the fetcher interface, with a scripted fetcher for tests; strict server
  names, ALPN from the protocol and the NIST preset; endpoints whose contexts
  are swapped and counted, borrowed objects held by refs, and ticket-key
  rotation.
- Dialing, `GNIO_Dialer`, by name or by address, over the resolver interface
  `GNIO_Resolver` and a connector, with the system's resolver,
  `gnio_resolver_system` (see *Dialing*).
- What class an address is in, and a rule for where a connection may go,
  `gnio_address_allowed`, with a resolver that applies it to a name,
  `gnio_resolver_judged` (see *Where a connection may go*).
- Routes, `GNIO_Route`: the proxies a dial goes through (see *Through proxies*).
- Connection pools, `GNIO_Pool`: a client's connections kept for reuse, with caps and a
  queue (see *Connection pools*).
- Fibers, `GNIO_FiberConn`: a connection used from a fiber that parks (see
  *Fibers*).
- The server's counts and its end hook (see *Observability*).
- `examples/toyline`, the line protocol served over TLS by a listener, and
  `examples/dial`, which sends one line to a server and prints the answer; the
  interop both are checked by (see *TLS*).
- Unit tests of all of the above. The connection's mechanisms are tested
  through the scripted transport with a protocol that records each callback, so
  that a test can assert the exact order of events; the toy line protocol then
  runs whole sessions over the same mechanisms, the way a real protocol drives
  them. The fuzz harnesses `fuzz_net_stream`, `fuzz_net_proxy`,
  `fuzz_net_tls`, `fuzz_net_pool` and `fuzz_net_tunnel` (see *Fuzzing*); the gates `make test` runs, among them
  `check-defects` (see *Plants*) and `fuzz-replay`; and `tools/specs/fetch.sh`,
  which downloads the specification texts listed in *Sources* and checks them
  against their pins.

## Results

A function that can fail returns `GNIO_Result`. The first nine codes are the
suite's shared vocabulary in its order, so that a value means the same thing
whichever library returned it. After them come the shared vocabulary's
optional pair, in its order and with its numbers, so that the same name means
the same number in every Ghoti.io library that uses it:

- `GNIO_ERR_REFUSED` (9): well-formed work the library declines to do in the
  state it is in, with nothing started. Folding it into `GNIO_ERR_LIMIT` would
  lose that distinction (a limit is something the input passed; a refusal is
  the library's own state), and into `GNIO_ERR_IO` would report a fault where
  none happened. It is returned by:
  - a destroy of what is still in use: `gnio_server_destroy` while the server
    holds anything, `gnio_server_detach_loop` while the loop is in use,
    `gnio_budget_destroy` while a block is live, `gnio_dialer_destroy`,
    `gnio_tls_endpoint_destroy`, and `gnio_fiber_conn_destroy` with a fiber
    parked;
  - `gnio_dial_name` and `gnio_dial_address` with the memory budget nearly
    spent, before any lookup or attempt: the caller may try again later;
  - `gnio_server_post` when no loop took the operation;
  - `gnio_conn_write` during a TLS handshake (the write is well-formed and is
    taken once the handshake has completed; nothing is queued);
  - `gnio_conn_start_tls` when plaintext past the upgrade was already read.

  A connection the server turns away at accept - over a cap (`max_connections`,
  `max_connections_per_address`, `max_connections_per_proxy`), with the budget
  pressed, or while stopping - is refused in the same sense, but nobody called
  anything that could return a code: it is reset and counted by reason, apart
  from faults (see *Listening*).
- `GNIO_ERR_CANCELLED` (10): the operation was withdrawn before it finished, by
  its caller or because the object it was waiting on went away. Folding that
  into `GNIO_ERR_IO` would make a caller that canceled on purpose treat its own
  decision as a fault, and folding it into `GNIO_OK` would report work that
  never happened. It is returned by every connection function that can call the
  protocol back, when the protocol destroyed the connection inside that call
  (see *Streams*), and by a fiber's park under the scheduler over a cutil loop
  when that loop is being destroyed (see *Fibers*). What nobody waits on is not
  reported by a code. A hand-off withdrawn because its loop was destroyed has
  its socket reset and its cap given back (see *Listening*). A lookup or a
  connection attempt the dialer no longer needs (RFC 8305, sections 3 and 5) is
  withdrawn inside the dial, and a dial its caller canceled tells nothing (see
  *Dialing*).

Compare a result with its library's own constant all the same: a library
that does not use the pair, or that adds a code of its own, numbers
differently past the shared nine.

## Limits and timeouts

`GNIO_Limits` caps what a peer, or many peers, can make the library hold, and
`GNIO_Timeouts` bounds how long the library waits on a peer where no protocol
owns the wait. Each has a `_default()` that sets every field, and a test fills
the struct with two different byte patterns before calling it and requires the
same result, so that a field `_default()` forgets is found rather than left
holding whatever the caller's memory held. Every field is a `uint64_t`, so the
structs have no padding for that comparison to read, and a test's
`static_assert` on their size fails to compile when a field is added without
its expected value.

A protocol's own timeouts (a request head, an idle connection, a body's
progress) are the protocol's settings, built on the deadline and progress rates
of a connection (see *Deadlines and progress*).

| Field | Default | Read by | Why this number |
| --- | --- | --- | --- |
| `max_connections` | 10,000 | listeners | Tight enough that a slow-client attack costs the attacker connections it has to keep open, loose enough for the population one server process sees; with every connection holding a full holding buffer and output buffer (80 KiB) it is about 780 MiB of buffers, which the budget refuses before the cap is reached, so the budget and not this cap bounds memory |
| `max_connections_per_address` | 256 | listeners | One client opens a few connections (a browser six per origin, an HTTP/2 client one), but many users can share one address behind a NAT gateway; 256 lets such a population through while one address can hold at most 2.56% of the total. An IPv4-mapped IPv6 address counts as its IPv4 address, and IPv6 is keyed per /64, the smallest prefix one subscriber is usually given |
| `max_connections_per_proxy` | 10,000 | listeners | A trusted proxy whose clients are named only per request, inside the protocol, carries many clients on its own address; the per-address cap would starve them, so it is bounded by the total instead |
| `max_handshakes_per_loop` | 256 | TLS wrapping | A handshake does public-key work on the loop's thread; 256 in progress bounds what a flood of handshakes can queue on one loop while a reconnect burst still gets through |
| `hold_bytes` | 16 KiB | connections | The holding read (see *Streams*): 2^14 bytes is the largest TLS record's plaintext (RFC 8446, section 5.1), so a paused protocol never holds less than a whole record, and 10,000 paused connections hold about 156 MiB |
| `max_output_bytes` | 64 KiB | connections | The output a connection holds for a peer that has not taken it: a hard bound, since a write past it is refused whole. The protocols above write in units far smaller than a flow-control window: a TLS 1.3 record is at most 2^14 + 256 bytes after its 5-byte header (RFC 8446, section 5.2), and an HTTP/2 frame at most 16,384 bytes of payload by default (RFC 9113, section 4.2, `SETTINGS_MAX_FRAME_SIZE`) after its 9-byte header; an HTTP/2 sender writes its window as a series of frames, never at once. The bound must take one whole unit after a drain, about 16.3 KiB; 64 KiB takes three whole TLS records (3 x 16,645 bytes) with room to spare, so a protocol can queue the next record while the last is still being taken, without waiting on `on_drain` for each. Beyond that a larger buffer adds no throughput (the operating system's send buffer is behind it, as large as `max_unsent_bytes` lets it be) and only lets a peer that does not read pin more memory. `gnio_conn_output_room` tells a protocol how much the next write may hold |
| `max_unsent_bytes` | 128 KiB | listeners, the dialer | What the operating system may hold of a connection's output that it has not sent (see *What the system holds unsent* under *Streams*). Two of the largest segments Linux builds (64 KiB), so that one is ready while the next is on its way. It took no throughput from a client that reads, at any round trip measured; a client that does not read holds about 190 KiB of the system's memory with it and 2.5 MiB without |
| `max_unread_bytes` | 2 MiB | listeners, the dialer | The receive buffer the operating system may give a connection, and so the input it can hold that nobody has read (see *What the system holds unread* under *Streams*). The octets are about two thirds of it, 1.4 MiB, and a connection takes at most that in a round trip: 100 Mbit/s over 100 ms, a gigabit over 10 ms. The system starts at 128 KiB and gives more only to a connection that reads fast, so this is what one costs that did and then stopped; unbounded it was up to 32 MiB. Below 64 KiB uploads can crawl |
| `budget_bytes` | 512 MiB | the budget | Bounds everything a server holds (see *Memory*): room for the holding buffers of 10,000 paused connections (about 156 MiB) beside the read and write buffers their socket transports keep (`hold_bytes` each at the defaults, about 312 MiB together). Together that is past the pressed share (448 MiB), and TLS state and queued output come on top, so with every connection paused on a full buffer the budget and not `max_connections` is what stops new ones. It stays well inside a small host's memory |
| `budget_pressure_permille` | 875 | listeners | The share of the budget at which the server is pressed and refuses new connections (see *Memory*): seven-eighths leaves 64 MiB of the default budget for the connections already admitted to finish their work, which is what frees memory. A share rather than a fixed reserve, so that it scales with any budget: a fixed 64 MiB reserve would leave a budget of 64 MiB or less pressed from the start. 1 to 1000, 0 selecting 875; 1000 is pressed only when full |
| `max_dial_lookups` | 256 | the dialer | Lookups in flight at once on one dialer. A lookup of the system resolver is two of cutil's, so the resolver the dialer makes has its `max_queued` raised to twice this, and every one can wait; it is where a resolver that dials by name from its own completions ends (see *Dialing*) |
| `first_address_family_count` | 1 | the dialer | RFC 8305, section 4: how many addresses of the first family are tried before the families alternate. 1 gets the other family tried as early as the recommendation allows; section 8 lets an implementation that favors one family set more |

| Field | Default | Read by | Why this number |
| --- | --- | --- | --- |
| `handshake_ms` | 10 s | TLS wrapping | Accept to the end of the handshake, a revocation suspension included: several round trips and retransmissions over a slow, lossy link, plus a revocation fetch, fit; an attacker holding a handshake open costs a connection for at most this long |
| `proxy_header_ms` | 10 s | PROXY listeners | Accept to the end of a PROXY header. A proxy sends the header at once, in the connection's first segment, so on a working path it takes one round trip; 10 s is the bound a handshake gets, enough for retransmissions on a lossy path between a proxy and this server, and a connection that sends no header holds a cap for no longer than one that stalls a handshake |
| `dial_ms` | 30 s | the dialer | One dial, from the call to the outcome, never reset per attempt: it covers a system lookup's own retries, which take several seconds each, and the stagger across a dozen addresses, and stays well under the operating system's own connect timeout, which runs to minutes |
| `hop_ms` | 10 s | the dialer | Each proxy of a route, from its connection to the word that the next place is reached, its TLS included: the bound a handshake gets, with a connection the proxy has to make in it. A proxy whose own connect hangs is given up in time for the dial to say which one it was |
| `resolution_delay_ms` | 50 ms | the dialer | RFC 8305, sections 3 and 8: the recommended Resolution Delay |
| `connection_attempt_delay_ms` | 250 ms | the dialer | RFC 8305, sections 5 and 8: the recommended Connection Attempt Delay. It is held to 10 ms, the section's MUST, and 2 s, its recommended maximum, because a longer stagger turns the race into a sequence |

The staged (lingering) close is not among these. After a connection closes
its sending side it may go on reading and discarding what the peer still
sends, for a while and up to a number of bytes, so that a request already in
flight does not reach a closed socket whose reset could destroy the response
before the client reads it. How long and how much are the protocol's values,
not this library's: RFC 9112, section 9.6, describes the staged close for
HTTP/1.1 and leaves when to stop reading to the server, so an HTTP server
chooses them, and another protocol has its own. So the staged close
(`gnio_conn_close_staged`, see *Streams*) takes both bounds from its caller,
for each connection, and this library supplies the mechanism without a
default for either.

## Memory

A server's memory is bounded by one budget, `GNIO_Budget`: a limit, a count of
the bytes held under it, and a counting allocator that wraps the caller's.
Every connection allocates through it (its own state, its holding buffer, its
output, its socket transport's buffers), and so can every TLS context and the
stores its caller builds, when the caller gives them the same wrapper
(`gnio_budget_allocator()`), so that TLS state is counted server-wide rather
than per connection: a connection allocates through its context's allocator, so
a context built with the counting wrapper is what makes its connections
counted.

- **What is counted.** Each block's requested size plus a header in front of it
  that records the size (`gnio_budget_overhead()`, a whole number of the
  strictest alignment). The header is memory the process holds, so it is
  counted; a free subtracts the block's size and header, and a reallocation
  counts the difference between the old and new sizes.
- **The limit.** An allocation that would take the count past the limit
  returns NULL without asking the allocator underneath, and is counted in
  `gnio_budget_refused()`, as is a request too large to count at all (a size
  near `SIZE_MAX`, an overflowing `calloc`). The bytes are reserved before the
  underlying allocator is called, with a compare-and-swap on a reservation
  count, so that several threads allocating at once cannot together pass a
  limit that each checked alone; if the underlying allocator then fails, the
  reservation is given back. A growing reallocation reserves the difference
  the same way; a shrinking one is counted only once it has happened, because
  a failed shrink leaves the block where it was.
- **Held, and the peak.** Bytes count as held (`gnio_budget_in_use()`) and can
  raise the peak only once the underlying allocator has handed them out. A
  reservation the allocator refused was never memory the process held, and a
  peak that counted it would overstate what the process needed.
- **A limit that changes.** `gnio_budget_set_limit()` changes the limit from
  any thread, for the next allocation. A server shedding load lowers it below
  what is held: nothing is freed, and new allocations are refused until frees
  bring the bytes held under it, which is the behavior a caller lowering a
  budget wants (the connections already admitted keep their memory; nothing
  new is admitted).
- **Pressure.** A budget is pressed (`gnio_budget_pressed()`) once the bytes
  it holds reach a share of its limit, in thousandths
  (`gnio_budget_set_pressure()`, 875 unless set; a server sets it from
  `budget_pressure_permille`, where 0 selects 875). The share is rounded up to a whole byte and
  computed without the product of the limit and the share, which would wrap
  for a large limit. A server's listeners refuse new connections while it is
  pressed (counted as `refused_pressure`, apart from `refused_memory`, which
  counts an allocation that failed): the memory left goes to the connections
  already admitted, whose finishing is what frees it, and a protocol above can
  read the same predicate to decline new work on a connection it already has.
  The answer reads two counts other threads may be changing, so it is a
  snapshot, a guide for the next decision and not a promise about the next
  allocation; the limit itself is the promise.
- **Destroying.** `gnio_budget_destroy()` refuses (`GNIO_ERR_REFUSED`) while
  a block allocated through the budget is live, and leaves the budget as it
  was. Destroying it anyway would leave the block's holder to free it through
  a destroyed budget later, a use after free in someone else's code; refusing
  reports the leak to the one caller able to find it.
- **Threads.** The counting allocator and `gnio_budget_set_limit()` may be used
  from any thread; the counts and the limit are cutil atomics. The reservation
  being one compare-and-swap, not a check and then an add, is what keeps
  concurrent allocations under the limit. The stress test of many threads
  pressing on the limit sees a split reservation only when two threads happen
  to interleave between the check and the add, so it is not a gate for that
  defect, and no test here makes the interleaving happen on demand. A race
  detector does not see it either, since both halves would be atomic
  operations: it is a logic race, not a data race. That defect is therefore
  untested.

## Clocks

A connection reads time through a `GNIO_Clock`, never from the operating
system, so that a test can drive it. A clock gives two times, because they
answer different questions:

- **The monotonic millisecond**, for every deadline, timeout and progress
  window. It never goes backwards and never jumps, so an interval measured on
  it is the interval that passed.
- **The Unix second**, for what must name a calendar time: a TLS ticket's age,
  the times a TLS library checks a certificate against, a protocol's date
  header. It can jump either way when the system's time is set, so nothing is
  ever timed by it; a deadline on it would fire an hour early, or an hour late,
  when the clock is corrected.

`GNIO_VirtualClock` moves only when the test tells it to:
`gnio_virtual_clock_advance` and `_advance_to` move both clocks (the Unix
second by every whole second of the accumulated milliseconds, so that many
small steps move it as one large step does), and `gnio_virtual_clock_set_unix`
moves only the wall time, as setting a system clock does. A test that jumps
the wall time and sees no deadline fire is how a deadline on the wrong clock is
caught.

`gnio_clock_system` is the operating system's pair: the monotonic millisecond
is cutil's monotonic clock, the clock cutil's event loop runs its timers on,
so that a deadline read from it and a loop timer started for the time left
until it agree; the Unix second is the C library's calendar time
(`timespec_get` with `TIME_UTC`, C17 section 7.27.2.5). It is one object for
the whole process and may be read from any thread.

## Streams

A connection (`GNIO_Conn`, `conn.h`) joins a protocol to a transport. The
protocol is a set of callbacks; the transport (`GNIO_Transport`) is four
non-blocking functions - read, write, close the sending side, release - over a
socket or, in a test, a scripted peer, and two optional ones: `unsent`, the
bytes it has taken and not yet passed on, and `unacked`, the bytes (and the
FIN) it has passed on that the peer has not acknowledged. A driver (the event
loop, or a script) tells the connection when the transport is readable or
writable and when its wakeup time has come; the connection does the rest and
calls the protocol back from inside those calls. Nothing in it reads a clock or
a socket by itself, which is what lets every behavior below be tested byte for
byte.

- **Small writes are sent at once.** Every socket, accepted or dialed, has
  `TCP_NODELAY` set. A connection gathers what its protocol writes during a
  callback, so what reaches the socket is not a run of fragments, and a response
  written in two steps does not wait for the peer to acknowledge the first,
  which a peer may put off for tens of milliseconds.
- **What the system holds unsent is bounded.** A TCP socket takes what its owner
  writes into its send buffer, which Linux grows to `tcp_wmem`'s third figure (4
  MiB as it comes). A peer that stops reading leaves that full, in memory that
  no allocator of the process sees and the budget cannot count: 443 clients that
  asked for a large body and read none of it held 1.1 GiB of it under a budget
  of 128 MiB. So every socket, accepted or dialed, has `TCP_NOTSENT_LOWAT` set
  to `max_unsent_bytes`. The loop writes with a non-blocking `send` that takes
  what fits and waits for room for the rest, and Linux applies the option to
  both, so what does not fit stays with the connection, where
  `max_output_bytes` and the budget bound it. A segment is begun while less than
  the bound is unsent, so it can be passed by one, at most 64 KiB.

  `SO_SNDBUF` bounds the buffer too and was not taken. It ends the system's own
  sizing of the buffer and counts what was sent and not yet acknowledged, which
  is what a long path's throughput is made of; `TCP_NOTSENT_LOWAT` leaves that to
  the peer's receive window and the congestion window. Measured with one HTTP
  response on Linux 6 through a device that delays each packet (9,000 octets,
  none lost, `tcp_wmem` as it comes), in megabytes a second, the median of three,
  and the system's memory for each client that reads nothing. Without a delay
  the differences are noise:

  | | none | 16 KiB | 64 KiB | 128 KiB | 1 MiB | `SO_SNDBUF` 128 KiB | `SO_SNDBUF` 1 MiB |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | no delay | 514 | 531 | 579 | 573 | 544 | 540 | 618 |
  | 10 ms round trip | 320 | 319 | 323 | 322 | 321 | 25 | 173 |
  | 50 ms round trip | 72 | 72 | 72 | 72 | 72 | 5 | 38 |
  | memory for each | 2.5 MiB | 20 KiB | 92 KiB | 188 KiB | 1.5 MiB | 260 KiB | 2.0 MiB |

  Windows has no such option, and there nothing is set: what a write leaves with
  the system is one overlapped send of at most `hold_bytes`, whose memory is the
  connection's until it completes, and what Winsock keeps behind that was not
  measured. On macOS the option exists but decides only when a socket is
  reported writable, not how much a write takes, and cutil has no event loop
  there to run a listener or a dialer on.

- **What the system holds unread is bounded.** What a peer sends to a connection
  that is not reading waits in the socket's receive buffer, which no allocator
  of the process sees. Linux starts it at 128 KiB, and a peer that is never read
  gets no more. But it sizes the buffer by what its owner reads in a round trip,
  up to `tcp_rmem`'s third figure (6 MiB, or 32 MiB on newer kernels), and keeps
  the size when the reading stops: a client that uploads fast, then asks for
  something and does not read the answer, has 12 to 32 MiB held for it. On
  loopback too, where bursts 50 ms apart are taken for a long path.

  So the buffer's size is looked at after each read. Under half of
  `max_unread_bytes` the system goes on sizing it. Past half it is kept as it is
  (`SO_BUF_LOCK`, Linux 5.14), and a size that has jumped past the bound is set
  to it with `SO_RCVBUF`, which also ends the system's sizing. A window already
  offered is not taken back: what arrives of it beyond the new size is dropped
  and sent again, once in the connection's life. `SO_RCVBUF` gives no more than
  twice `net.core.rmem_max`, which many systems have at 208 KiB, so there a
  buffer that jumped is left with 416 KiB.

  A buffer that nobody reads can grow as well. A peer that sends an octet at a
  time has each charged as a whole segment, and the system enlarges the buffer
  for it: on loopback, a connection never read was charged 2.6 MiB for 112 KiB
  of input after 20 seconds, and one that had read 64 MiB first, 32 MiB. So the
  size is also kept from when a read ends with no other begun until the
  connection reads again, which held the two to 137 and 365 KiB. A system
  without `SO_BUF_LOCK` does not have this part.

  An adopted listener may come with buffer sizes of its own, set with
  `SO_RCVBUF` and `SO_SNDBUF`, which its connections inherit and which the
  system then does not change. Those stay: only the receive buffer's mark is
  ever set or cleared here, and a connection whose receive buffer has one from
  the start is left alone, above the bound too.

  A bound below 64 KiB is legal and can make uploads crawl. The window offered
  is then less than one of the peer's largest segments, and its system holds
  such a segment back until a timer lets it send a part. On loopback, whose
  segments are up to 64 KiB, a bound of 48 KiB gave 131 KB/s and one of 64 KiB
  full speed; with segments of 1,460 octets 48 KiB is fine, and 4 to 16 KiB slow.

  The other ways were measured with one upload on Linux 7 through a device that
  delays each packet (9,000 octets, none lost), in megabytes a second, the median
  of three, and the most the system then held for the paused connection:

  | | none | from the start, 2 MiB | past 512 KiB | past 1 MiB | past 2 MiB | past 4 MiB | at each pause, 128 KiB |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | 10 ms round trip | 319 | 8.5 | 31 | 64 | 125 | 214 | 323 |
  | 50 ms round trip | 76 | 1.8 | 7.2 | 15 | 29 | 58 | 75 |
  | held | 29 MiB | 2 MiB | 512 KiB | 1 MiB | 2 MiB | 4 MiB | 130 to 600 KiB |

  `SO_RCVBUF` from the start gives every connection the whole bound, read or
  not, and set on an accepted socket it leaves the window at what the handshake
  offered. Set at each pause and undone after it, it costs a steady upload
  nothing, but what is dropped then is found again by the peer's retransmission
  timer: reading came back 1.5 to 9 seconds late, and it does not free what was
  already waiting. `TCP_WINDOW_CLAMP` bounded nothing: the system moves the clamp
  when it next sizes the buffer, and set again after each read the buffer still
  grew to 7 MiB and more. A size kept rather than set can be as low as half the
  bound, and so can the throughput.

  Windows sizes its receive window too, does not tell its size, and takes a size
  only as `SO_RCVBUF`, the way that costs most here; nothing is set there, and
  what it holds was not measured.
- **Callbacks are never nested.** Callbacks run only from the outermost call
  into the connection; a protocol that writes, pauses, resumes or closes from
  inside one changes state, and the connection acts on it after the callback
  returns. A close from inside a callback reports `on_end` after that callback
  returns, and the buffers are freed only then, because the callback may still
  be reading the bytes it was given. Destroying from inside a callback is
  deferred the same way, and the outermost call, which freed the connection,
  returns `GNIO_ERR_CANCELLED`, so that its caller (the driver) knows not to
  touch the pointer again. That is the result vocabulary's meaning for the
  code: the object the call acted on went away during it. An out-flag on every
  driver call would say the same at the price of a parameter nobody else
  needs. After `on_end` nothing is called, and every call returns
  `GNIO_ERR_INVALID`.
- **Never started.** A connection created and never started has told its
  protocol nothing, so closing or destroying it only releases it: the
  transport is closed, and `on_end` is not called. It holds no buffers until
  it starts; started, it holds its read buffer (`hold_bytes`) until it ends,
  because the start reads at once.
- **Input.** Bytes are delivered in order, and the protocol takes all it is
  given. Its backpressure is `gnio_conn_pause_read`; it resumes with
  `gnio_conn_resume_read`, which delivers what was held first, then an end of
  stream held behind it, then whatever the transport has.
- **The holding read** (`hold_bytes`, 16 KiB). While the protocol has paused
  reading, one bounded read stays posted into a holding buffer, so that the
  peer's close or reset is still seen: RFC 9293, section 3.6, has the peer's
  close signaled "even if no RECEIVEs are outstanding", and a server computing
  a response for a client that has gone away should be able to know it. A
  close is reported at once by `on_hangup` (with the bytes still held), and in
  order, as `on_read_eof` after the held bytes, when the protocol resumes; a
  reset ends the connection at once. When the holding buffer is full, the peer
  has sent that much more than was asked for, nothing more is read, and its
  close is seen when reading resumes; the protocol's own write-progress and
  request deadlines bound that wait. The buffer is allocated at the first
  read, through the connection's allocator, so it is counted in the budget,
  and it is the same buffer an unpaused read lands in.
- **Output** is queued and sent as the transport takes it. The peer's
  backpressure is the bound, `max_output_bytes` (64 KiB): a write that would
  take the bytes held past it is refused whole with `GNIO_ERR_LIMIT`, nothing
  queued and nothing truncated, and the protocol waits for `on_drain`, which
  reports that every byte written has been taken. The buffer grows by doubling
  from 1 KiB and never past the bound, so a connection that writes little holds
  little; a growth the budget refuses is `GNIO_ERR_OOM` to the protocol, which
  decides.
- **The half-close.** `gnio_conn_shutdown_write` closes the sending side once
  every queued byte is sent, and reading goes on (RFC 9293, section 3.6: "The
  user who CLOSEs may continue to RECEIVE until the TCP receiver is told that
  the remote peer has CLOSED also"). The other way, a peer's close is
  `on_read_eof`, after which the protocol may go on writing, a half-closed
  connection (section 3.6.1). The connection ends cleanly (`GNIO_END_CLOSED`)
  when both sides have closed their sending side and every byte has gone.
  While the protocol has paused reading, the peer's close counts once it has
  been seen (`on_hangup`): a protocol that then closes its own sending side,
  or has already, ends the connection there, and the bytes still held are
  discarded. It could answer none of them, and the alternative - waiting for
  it to resume reading bytes it cannot answer - leaves the connection open
  until some deadline, holding its buffers.
- **Bytes a transport still holds.** A transport whose writes complete
  later (a socket under a completion-shaped event loop, which owns the buffer
  of a write until the write completes) takes bytes into a buffer of its own
  and reports them through `unsent` until they are gone. While any are held
  the connection does not count its output as sent: `on_drain` waits, the FIN
  waits, so that it always follows the last byte rather than overtaking one in
  flight, and the write rule goes on measuring, since a peer that does not read
  is what keeps them held. The driver calls `gnio_conn_writable` when the
  count falls. A transport without the function passes every byte on at once.
- **The staged close** (`gnio_conn_close_staged`, the lingering close). A
  protocol that closes while the peer may still be sending (a request in
  flight behind the one just answered) would otherwise close with bytes
  unread, and a socket closed so resets the connection; the reset can reach
  the peer before it has read the answer, which is then lost (RFC 9293,
  section 3.6.1, has a close with data pending send a reset). The staged close
  sends what is queued, then the FIN, then reads and discards what the peer
  still sends, and ends at the first of three things: the peer's own close
  (`GNIO_END_CLOSED`, orderly); its time bound, counted from the moment the
  peer has acknowledged everything sent, the FIN included
  (`GNIO_END_LINGER_TIMEOUT`, orderly, since the stream the peer was given is
  complete); its byte bound, counted from the call
  (`GNIO_END_LINGER_LIMIT`, abortive, since bytes the peer sent are left
  unread). From the call on the protocol is told of no more bytes and no end
  of stream, and the read rule stops; its deadline and write rule still bound
  the sending of what was queued, up to the FIN. From the FIN on the protocol
  has closed, and nothing calls its `on_timeout` again: its deadline and
  rules no longer wake the connection, and only the staged close's own
  bounds end it.

  The time is counted from the acknowledgment, not the call or the FIN,
  because the wait is for what the peer sends after reading the answer: an
  answer still crossing a slow path (the FIN goes out once the last byte is
  in the socket, long before the peer has it) would otherwise use up the
  time the peer has to read it, and the close that follows would reset a
  connection whose peer had not finished. Nothing reports an
  acknowledgment, so the connection asks the transport (`unacked`) every 10
  ms while it waits; an answer seen late only starts the bound later. The
  wait for the acknowledgment is itself bounded by the same time, counted
  from the FIN, so a peer that never acknowledges (gone, or with a receive
  window held at zero) cannot hold the connection: a staged close reads on
  for at most twice its time bound after its FIN. Which transports can tell:
  the socket transport on Linux, from the socket's send queue (`SIOCOUTQ`,
  which holds every byte, and the FIN, until the peer acknowledges it); on
  every other platform it cannot, and the time bound runs from the FIN. A
  BSD or macOS socket's send queue (`FIONWRITE`, `SO_NWRITE`) could answer
  the same question, and is not used until a host of that kind runs the
  tests; Windows reports it only through its TCP statistics. The scripted
  transport can tell when a test asks it to (`gnio_script_track_acks`).

  The bytes are counted from the call, because every byte read after it is
  discarded. The bounds are the protocol's (see *Limits and timeouts*): there
  is no default for either. A connection already half-closed may still be
  closed in stages; its FIN is out, so its bounds run from the call (the time
  bound from the call, or from the acknowledgment if one is still awaited).
  A second staged close is refused, as its bounds would otherwise be ignored
  without a word.
- **The truncated close** (`gnio_conn_close_truncated`). A protocol whose
  message ends at the close, and which cannot finish it, must send what it
  has written and not claim the message is whole. `gnio_conn_close` discards
  what is not yet sent and resets; the other two closes send `close_notify`,
  after which a TLS peer takes the stream for complete. The truncated close
  is the staged close without the `close_notify`: over TLS the FIN follows
  the last record, and the peer sees a truncation (RFC 8446, section 6.1). In
  clear there is no such mark, and the peer sees the bytes and a FIN, as for
  a complete stream; a reset there would be a mark, but one that can destroy
  bytes the peer has not yet read, so it is not sent. The sending has a bound
  of its own, `send_ms` from the call, because this close is made where
  something has already gone wrong and the protocol may have no deadline or
  write rule armed: past it the connection ends with `GNIO_END_DEADLINE`,
  abortively. It is a bound on the whole sending, not a stall rule, which the
  protocol's write rule already is. After `gnio_conn_shutdown_write` it is
  refused: that call declared the stream complete.
- **How it ended** is reported once, by `on_end`, with a reason
  (`GNIO_EndReason`): closed cleanly, closed locally, reset by the peer, a
  transport failure, a buffer the budget refused, a limit (one the protocol
  enforced, or the cap on handshakes), the deadline, a stall or a rate of the
  read or the write rule, a staged close's time or byte bound, a server's stop,
  or TLS: a failure, a stream cut short of its `close_notify`, plaintext past
  an upgrade, or the handshake's deadline. A transport that reports more bytes
  than it was asked for is treated as failed. The reason is what the
  connection-end hook carries; never a payload byte.

## Deadlines and progress

A connection has one deadline and two progress rules, all on the monotonic
clock, and one wakeup time for its driver: `gnio_conn_next_wakeup` is the
earliest of them and of the bounds the connection keeps itself (the handshake's
deadline, a staged or truncated close's time), and `gnio_conn_tick` fires what
is due. Timers are also checked at the end of every outermost call into the
connection, so a driver that ticks late fires them late, never not at all. Each
timer fires at most once in one call: a protocol that re-arms one from
`on_timeout` for a time already passed is told again at the next call, never
again within the same one, where a protocol that always re-arms would keep the
call from returning. A connection not yet started wants no wakeup
(`GNIO_NEVER`), as `tick` refuses it.

- **The deadline** (`gnio_conn_set_deadline`) is an absolute monotonic time.
  It is never compared with the wall clock: setting the system clock forward
  an hour neither fires it nor, set back, delays it. Calendar times (a
  certificate's validity, an HTTP date) are read from the wall clock and kept
  apart; the clock interface carries both so that neither stands in for the
  other.
- **A progress rule** (`GNIO_Progress`: grace, window, minimum bytes, stall)
  bounds how slowly a peer may send (the read rule) or take (the write rule)
  bytes. The rate is measured in fixed windows: the first starts when the
  grace ends and each later one where the last ended. A window is never
  restarted by a byte. A rule that measured "time since the last byte" against
  a window would let a peer that sends one byte just before each window closes
  hold the connection indefinitely at almost no rate, which is the slow-read
  and slow-send attack the rule exists to stop. A window that ends with fewer
  than `min_bytes` fires the rate timeout at its end. A window must ask for at
  least one byte: a rule with a window and no minimum is refused
  (`GNIO_ERR_INVALID`) rather than accepted and left out of the wakeup, since
  it can never fire and so is a mistake in the caller's settings, and
  accepting it would wake the driver every window for nothing. The stall, separately,
  fires when `stall_ms` passes with no byte at all, measured from the last
  byte (or from the start of measuring).
- **What each rule measures.** The read rule measures the peer, so it runs only
  while the connection reads: it is suspended while the protocol has paused
  reading (the protocol's own backpressure is not the peer's fault) and after
  the peer's end of stream, and a new window starts on resume. The write rule
  measures bytes the transport takes, and runs only while output is waiting:
  it is suspended the moment the last byte is taken, so the next write starts
  a new window even when `on_drain` writes it within the same call. Bytes
  arriving during the grace are not counted toward the first window. The
  grace runs once, from when the rule is set. Bytes moved within the call that
  starts a rule running (waiting at start, read on resume, taken by the write
  that queued them) count in its first window: the rule starts at the first
  such byte. Bytes held while reading was paused are not counted when they are
  delivered: they arrived while the rule was suspended.
- **Firing.** A timer fires once and is disarmed; the protocol's `on_timeout`
  decides (close with a response of its own, set it again, or go on). With no
  `on_timeout` the connection ends at once with the matching reason
  (`GNIO_END_DEADLINE`, `_READ_STALL`, `_READ_RATE`, `_WRITE_STALL`,
  `_WRITE_RATE`). Due timers fire in the order deadline, read stall, read rate,
  write stall, write rate, one at a time, with bytes moved between them.
- **The scripted transport honors every wakeup on the way**: advancing ten
  seconds past a deadline due at three fires it at three, so a test of a
  timer asserts the time it fired, not just that it did.

## The PROXY protocol

A proxy in front of a server (a load balancer, a TLS terminator) connects to
the server itself, so the server sees the proxy's address as the peer. The
PROXY protocol (HAProxy's `proxy-protocol.txt`) has the proxy send, before
anything else on each connection, a header naming the original client and the
address it connected to. Version 1 is one line of text, version 2 a binary
block. `gnio_proxy_parse` reads either from the bytes a connection has
received so far and answers one of three ways: a complete header and its
length (the bytes after it are the connection's own), a refusal, or "not yet".

- **Never a guess.** The specification forbids a receiver to guess whether a
  header is present, because a client that could send its own would then
  choose its address. Bytes that do not begin a header are refused, never
  taken for a connection without one; whether a listener expects the header
  at all is its configuration, and from whom, a list of sources (see
  *Listening*).
- **Decided as early as the bytes allow.** The specification asks a
  receiver to abort "as soon as possible", so input is refused at the first
  byte no valid header could have there, and waits only while it could
  still be valid. In version 1 that is checked byte by byte: the protocol
  name must be a beginning of `TCP4`, `TCP6` or `UNKNOWN`, and each address
  and port a beginning of one (so `PROXY Q` and `PROXY TCP4 \x01` are
  refused at their last byte, not when a CRLF or the 107th byte arrives);
  each field is checked whole at the space or CR that ends it. In version
  2, the signature, the version and command, the family and transport,
  and a length too short for the addresses are each refused at their byte,
  before the addresses arrive; the fields are decided when the whole header
  is in. More bytes never change an answer already given, which the fuzz
  harness checks over every prefix.
- **Bounded.** A version 1 line must end, in CRLF, within 107 bytes (the
  specification's longest line); a CR or LF alone ends nothing. A version 2
  header is its 16-byte fixed part and the length that part states, at most
  65,535 more bytes.
- **Version 1 fields** are exactly the specification's: `TCP4` or `TCP6`, two
  addresses of that family, two ports, one space between each. IPv4 is a
  dotted quad, IPv6 any text form of RFC 4291 section 2.2 (the compressed
  `::`, and the trailing dotted quad a sender's formatter writes for an
  IPv4-mapped address); no zone, no brackets. Numbers have no leading zeros,
  which the specification forbids so that none is read as octal, and ports
  are 0 to 65535. `UNKNOWN` keeps the connection's own addresses and ignores
  the rest of its line, as the specification says.
- **Version 2 fields.** The version must be 2 and the command `LOCAL` or
  `PROXY`; any other is refused, as the specification requires. `LOCAL` (a
  proxy's own health check) keeps the connection's own addresses and skips
  the block, its family included. Under `PROXY`, a family or transport nibble
  the specification does not define is refused, whatever the length after
  it. TCP over IPv4 or IPv6 gives the addresses; the defined combinations
  this library does not carry (the unspecified family or transport, UDP,
  Unix sockets) keep the connection's own, which the specification allows
  ("falls back to the UNSPEC mode").
- **Where the type-length-value fields are.** They follow the family's
  address block: 12 bytes for IPv4, 36 for IPv6, 216 for Unix sockets, and
  none for the `UNSPEC` family, whose fields start right after the 16-byte
  fixed part. Under `PROXY` with a defined family and transport they are the
  header's, and each must fit or the header is refused. Under `PROXY` with
  the `UNSPEC` family the same holds: there is no address block, so the
  bytes after the fixed part can only be fields, and a header whose bytes
  are not is refused (the specification leaves an `UNSPEC` header to the
  receiver to take or refuse). That is also what keeps a family byte changed
  to `UNSPEC` from hiding a checksum. Under `LOCAL`, whose block is
  discarded "including the family which is ignored", and under `PROXY` with
  an `UNSPEC` transport, whose address block's form the specification does
  not give, fields are looked for where the family's block ends; found,
  they are checked like any other header's, and bytes there that are not
  fields are discarded with the block, because a `LOCAL` header must be
  accepted.
- **Which fields are checked.** Wherever fields are found, two are checked,
  and every other is skipped: a checksum field (`PP2_TYPE_CRC32C`) must be
  four bytes, appear once, and hold the CRC32c (RFC 4960, appendix B) of the
  header with the field's value zeroed, or the header is `GNIO_ERR_CORRUPT`.
  The specification says a receiver that supports the checksum MUST verify
  one that is provided, with no exception for `LOCAL` or `UNSPEC`, so a
  wrong checksum refuses those too. A unique ID (`PP2_TYPE_UNIQUE_ID`) is at
  most 128 bytes, the specification's bound. The rest (ALPN, authority, the
  TLS details, a namespace) are skipped, as nothing here uses them.
- **The checksum's byte order.** The specification calls the value "a 32-bit
  number" and points at RFC 4960 for the computation; every other number in
  the header is in network byte order. Run as a black box, HAProxy 3.0.11
  writes it in network byte order too (the most significant byte first), and
  that is what is checked. The headers it wrote, with and without a checksum
  and a unique ID, are unit tests and seeds of the fuzz corpus.

## Caps on connections

A listener counts every connection it accepts against a total
(`max_connections`) and against its client: one client must not hold the
server's connections. Who the client is takes a decision.

- **An IPv4-mapped IPv6 address is its IPv4 address.** A dual-stack listener
  sees an IPv4 client as `::ffff:a.b.c.d` (RFC 4291, section 2.5.5.2); keyed
  apart, one client reaching the server both ways would get the cap twice.
- **IPv6 is keyed per /64.** One subscriber is usually given a /64 or
  more, and can choose any of its 2^64 addresses for each connection; keyed
  per address, the cap would bound nothing. A zone is not part of a key.
  A shorter prefix would lump unrelated subscribers of one provider
  together, which is why the cap's default (256) leaves room for a
  population behind one key. A server test shows it end to end: a loopback
  has one IPv6 address, so the addresses come in version 1 `TCP6` headers,
  two in one /64 sharing a cap of one and a third in the next /64 taken,
  while each connection is told its whole address.
- **The key of a proxied connection** is the client the PROXY header names,
  on a listener that takes the header; a listed proxy whose clients are named
  only inside the protocol (a forwarding HTTP proxy) is keyed by its own
  address, under `max_connections_per_proxy`. (Both are the listener's,
  below.)
- **A header that names no client is counted against the proxy.** `LOCAL`,
  `UNKNOWN`, and the addresses this library does not carry (an `UNSPEC`
  family or transport, UDP, Unix sockets) leave the connection with the
  proxy's own address. One proxy sends every such connection, for any
  number of its clients, from that address: keyed under the per-address cap,
  a proxy fronting a Unix-socket service would be refused after 256. So they
  are keyed by the proxy's address under `max_connections_per_proxy`, as a
  forwarding proxy's are, and refused past it as `refused_proxy`.

The counts live in a balanced search tree (an AA tree) keyed by the 17-byte
key (a family byte and the address, or the /64, in 16), with one node per
key that has a connection, so it holds at most one node per open connection
and frees a node when its count returns to zero. A tree rather than a hash
table, because the keys are chosen by clients: a hash table stays fast only
under a secret hash key, which needs an entropy source this library would
have to reach the operating system for, while a tree's O(log n) holds for
any keys. A cap of 0 refuses every connection; a cap lowered while
connections are open refuses new ones until the count is below it and closes
none (see *Listening*).

What "refuses" means for a lowered cap was decided between two readings
that conflict. One stops accepting until the count is back under the cap;
the other goes on accepting and closes each connection over it at once. Net
does the second, for every cap: a connection over a cap is accepted and
reset at once, and counted, and the listener stays armed. Stopping instead
would leave clients in the kernel's backlog with no answer until their own
connect timeout, and would apply only to the total: the per-address and
per-proxy caps cannot be checked without accepting, since the address is
known only then, so one rule serves them all.

## Listening

A server (`GNIO_Server`) holds a memory budget, the event loops its
connections run on, its listeners and the caps. Everything it allocates (its
listeners, the per-connection state, each connection and its buffers, the
sockets it accepts) comes from the budget, so `budget_bytes` bounds it all.

**Loops.** A loop is a cutil event loop, run by one thread. The caller
attaches loops it runs itself (`gnio_server_attach_loop`), or has the server
run them (`gnio_server_run_threads`: each thread creates its loop with the
budget's allocator, runs it until the server's stop has drained it, destroys
it and detaches it; `gnio_server_join` waits for them). The first loop
attached that is not being destroyed also accepts, for each listener started
then; each connection it accepts is
handed to the loop with the fewest connections (open or on their way there),
the lowest in order of attaching on a tie, by posting a record to that loop
(`gcu_loop_post`, the one call any thread may make). The accepting loop never
uses the socket: a cutil socket is bound to the first loop that starts an
operation on it, so the loop it is handed to must be the first.

**A loop's life.** A loop is attached on its own thread, and the server starts
one timer of its own there that never fires in practice (its delay is past what
cutil keeps, about 73 years). cutil gives no notice that a loop is being
destroyed, and a post to a loop already freed is a use after free; but a
destroy cancels every operation and delivers each completion before it frees
the loop, and it refuses posts from the moment it starts. So the timer's
cancellation is the notice: its completion marks the loop gone under the
server's lock, and every post to a loop (a hand-off, a listener's start, a
stop) is made under that lock and skips a loop that is gone. A loop destroyed
while attached is therefore never chosen again, what was queued to it is
cancelled with it, and the other loops go on; the gone loop counts as drained
once its destroy has delivered everything. A loop's destroy ends every
connection on it, with `GNIO_END_IO` unless what was cancelled first says more
(see *The connection*, below). A loop is detached on its thread or after its
destroy: after, it is freed at once; before, the timer is cancelled and the
loop freed when that completion arrives (its next iteration, or its destroy),
and until then `gnio_server_destroy` counts it. A detach from inside
`on_closed` is refused, on whatever thread and for whatever loop: the call can
come from the middle of the server's work on a loop that is being destroyed,
which a detach would free at once. `on_stopped` may detach, so the server does
not look at a loop after reporting it drained. Attach starts the timer itself,
so a loop the server could not watch (a call from another thread, no memory for
the timer) is refused rather than attached unwatched. `gnio_server_run_threads`
holds a lock of its own for the whole call, so two calls at once each start
their threads in turn. `gnio_conn_loop` gives the cutil loop a
connection runs on, an accepted one or a dialed one, so a protocol or a fetcher
can post work to run on that connection's thread. An accepted connection also
has its server's handle (`GNIO_ConnInfo.loop`), whose cutil loop is
`gnio_loop_cutil`'s; a dialed one belongs to no server and has none. Work that any of the loops may run is posted with
`gnio_server_post`, from any thread: it takes the first loop that is not being
destroyed, under the same lock as the server's own posts, which is what makes
it safe where naming a loop would not be. It does not look for an idle one:
what is posted stays in order, and waits while that loop is held up.

**The last use.** Whatever holds the server (a count its destroy refuses on)
is given back after the last use of what it holds, since another thread may
destroy the server the moment nothing is counted: a detached loop is freed
and then uncounted, a listener's count goes after its `on_closed` has
returned, and a stop that finds no loop to wait for reads what it reports
with before it lets go of the lock.

**Ownership of a hand-off.** From the accept to the posted record's callback
the socket belongs to that record, and every path out of it closes the socket
and returns what it was counted against: the record runs and the loop takes
the socket (it is a connection of that loop's from then on); the record runs
but the server is stopping (the socket is closed, counted as refused while
stopping); the loop is destroyed first, which completes the record as
cancelled (the socket is closed on the destroying thread); or the post itself
fails (closed on the accepting loop, counted as refused while stopping, since
only a loop being destroyed refuses a post). In each case the total count,
the per-client count and the loop's load are given back under the server's
lock. The link is made and posted under that lock, and the counts taken only
once the post is in; with every loop gone there is nothing to hand it to, and
the connection is closed and counted as refused while stopping.

**A listener that is finished with.** A caller's data for a listener
(`GNIO_ListenerConfig.ctx`, the TLS endpoint) is in use until the last
connection the listener accepted is gone, which can be long after it closed:
a server that drains keeps serving them, and a connection handed to another
loop may not yet have been offered to `on_accept`. `on_closed` says when:
once, after the listener closed and the last of those connections was freed.
The listener counts what keeps it waiting: itself while open, each link from
the accept to its freeing, and each connection until its own memory is freed,
which outlasts its link when a loop is destroyed from inside a callback of
the connection. The connections' count is what keeps the telling out of
their own callbacks. The call is made with no lock held, on the loop
thread that gave up the last of them, so it may listen or stop, though not
detach a loop. A failed
listener is told after its `GNIO_SERVER_EVENT_LISTENER_FAILED`. The server
counts a listener as outstanding until the call has returned, so
`gnio_server_destroy` is refused from inside it and, once it succeeds, every
listener has been told. A listen that returned an error made no listener, and
nothing is told.

**Caps at accept.** Under the server's lock, in order: a server that is
stopping, or that has no loop to take the connection, refuses; a PROXY listener
refuses a source not on its list; a pressed budget refuses
(`refused_pressure`); the total cap; then the per-client cap
(`max_connections_per_address`, or `max_connections_per_proxy` for a source on
the listener's list of forwarding proxies), keyed as *Caps on connections*
says. A refused connection is closed at once with a reset (`SO_LINGER` 0), so
the client is told nothing will be served and no `TIME_WAIT` is left here, and
it is counted by reason in `GNIO_ServerStats`. The listener accepts again
whatever happened: a cap never stops a listener. `gnio_server_set_limits`
changes the caps for connections accepted from then on; open ones are not
closed.

**Changing a running server.** `gnio_server_reconfigure` takes new limits, new
timeouts, an application's own settings, or any of the three (NULL leaves one
as it is), checks all and applies all or none under the lock an accept holds,
the budget's limit and pressure share with them. A connection keeps the handshake and PROXY header times it was
accepted with; only new ones take the new values. A lowered cap closes
nothing. `gnio_server_limits` and `gnio_server_timeouts` say what is in force,
so that a layer above has one place to read it from and keeps no copy that
could differ. The one rule among the timeouts a server reads is that
`proxy_header_ms` is at least 1, at creation as later: at 0 every PROXY
connection was refused the moment it was accepted. A `handshake_ms` of 0
selects the default.

The application's settings are there because a connection is not asked for its
protocol when it is accepted: the hand-off to its loop comes first, and on a
PROXY listener so does the header, whose delay the client chooses. A layer
above that read its own settings in `on_accept` would give a connection
accepted before a change this library's old times and its own new ones. So the
server keeps a pointer for it (`GNIO_SettingsData`), each accept takes a
reference with the limits and times it snapshots, and `on_accept` is told that
one in `GNIO_ConnInfo.settings`. The reference ends when `on_accept` returns or
the connection ends unasked; the pointer is NULL from then on, and the last
reference calls the application's release, outside the server's lock.

**Accept errors.** An accept that fails is sorted by what it means, from
POSIX `accept`, the Linux accept(2) page and Winsock's error codes:

- *A resource ran out* (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`; on Windows
  `WSAEMFILE`, `WSAENOBUFS` and the out-of-memory codes; or cutil could not
  allocate the socket): the next accept would fail the same way, so retrying
  at once would spin. The listener pauses 10 ms, doubling after each failure
  in a row up to 1 s, and starts again at 10 ms after a success. Each pause is
  counted (`backoffs`) and reported (`GNIO_SERVER_EVENT_ACCEPT_BACKOFF`, with
  the error and the pause). 10 ms is long enough that a full descriptor table
  costs a loop a hundred wakeups a second at most, and short enough that a
  descriptor freed is used almost at once; 1 s bounds how late a recovered
  server starts accepting again.

  When it is memory that cutil could not allocate, the pause alone would
  leave each waiting client unanswered for as long as memory stays short:
  cutil's accept takes the new socket's memory before it takes a connection,
  so a refusal leaves the connection in the kernel's backlog, its client
  connected (the kernel completed the handshake) and sent nothing, not even a
  FIN or a reset. So before pausing, net takes the waiting connections itself,
  by the listening socket's own handle (`gcu_socket_native`) and with no
  allocation, and resets each at once, counting it in `refused_memory` before
  the reset so an operator sees it no later than the client does. Up to 64
  accepts are made per refusal, which keeps the loop responsive; anything left,
  and any client arriving during the pause, is met at the next retry, at most
  1 s away. Once memory returns, the next retry accepts normally. A client
  that connects while an accept refused a moment earlier is still being
  handled is reset with the backlog, even if memory has just come back: it is
  told at once, like any refused connection, and its next try is accepted.

  The shed is the memory refusal, not an admission decision, and three
  things follow. It applies no listener policy: a PROXY header is not read,
  and `max_connections` and the per-address caps are not consulted, since
  nothing is admitted. Every connection it resets is counted in
  `refused_memory`, whatever a policy would have said of it. And it holds
  each descriptor only between its accept and its reset; on Linux it is
  accepted close-on-exec (`accept4` with `SOCK_CLOEXEC`), and on other POSIX
  systems `FD_CLOEXEC` is set on it at once, which leaves a moment in which a
  fork and exec in another thread could inherit it (no platform tested here
  takes that path). On Windows a socket is not inherited unless asked to be.

  The pause itself needs a timer, and cutil's loop refuses to start one when
  its timer queue cannot grow. That is memory again, not the loop going
  away, so after a memory refusal the listener is not closed: it accepts
  again at once instead of pausing. The backlog was just shed, so that
  accept waits for the next connection and sheds it in turn: it does not
  spin, and the listener is kept, since a listener given up would never
  accept again. Any other failure whose pause cannot be timed is different:
  a descriptor shortage (`EMFILE`, `ENFILE`) leaves its connection in the
  backlog, so an accept again at once would fail again at once, a spin; and
  an accept that could not even start would fail the same way synchronously,
  with nothing to wake the listener later. In both the listener fails,
  reported once as `GNIO_SERVER_EVENT_LISTENER_FAILED` with the accept's
  error, and closes, so its clients are refused by the system rather than
  left waiting. That is a decision, not a gap: net cannot time a retry
  without a timer, and a retry on every loop turn instead (`gcu_loop_post`
  allocates nothing) would be the same spin at the loop's rate. The caller,
  told by the event, recovers by listening again with `gnio_server_listen`
  once memory allows, which is the rearm.

  The other reading was that leaving the connection in the backlog is
  backpressure: the socket cannot be made without memory, so the connection
  cannot be taken. It was rejected because the refusal is in the socket
  object, not the connection: the descriptor can be taken without
  allocating, so the choice is between a client told at once and a client
  told nothing, and the rule for caps above (accept and reset at once,
  rather than leave clients in the backlog until their own connect timeout)
  applies unchanged.
- *The new connection's own error*: the client aborted it before it was
  accepted (`ECONNABORTED`; on Windows `WSAECONNRESET`, `WSAECONNABORTED`
  and `ERROR_NETNAME_DELETED`, and `WSAENOTCONN`, which is what wine reports), a
  firewall rule refused it (`EPERM`), or
  Linux passed on a network error pending on it (`ENETDOWN`, `EPROTO`,
  `ENOPROTOOPT`, `EHOSTDOWN`, `ENONET`, `EHOSTUNREACH`, `EOPNOTSUPP`,
  `ENETUNREACH`, which the Linux page says to treat like `EAGAIN`, and
  `ETIMEDOUT`); or a signal (`EINTR`). That connection is gone, and the next
  is accepted at once: a client that aborts its connections can neither pause
  the listener nor close it. Linux mostly does not report the abort here but
  hands the connection over, and its first read ends it.
- *The listening socket is unusable* (`EBADF`, `ENOTSOCK`, `EINVAL`,
  `EFAULT`; on Windows `WSAENOTSOCK`, `WSAEINVAL`, `WSAEBADF`, an invalid
  handle, and `ERROR_INVALID_PARAMETER`, which is a socket tied to another
  completion port): the listener is closed and `GNIO_SERVER_EVENT_LISTENER_FAILED`
  reported, since every accept would fail.
- *Anything else* pauses as a resource does: a pause is never a spin and
  never gives a listener up.

Every failed accept is counted (`accept_errors`). So is an accept that
could not start: cutil delivers every accept's own result through its
completion, even one decided at once, so a start refused with a system error
means the system would not watch the socket (or there was no memory for
it). It is classified by the same table, except that a connection's own
error means nothing there and pauses rather than retrying at once.

The pauses are tested against the clock: with the descriptors used up for
about 2.5 s, each failed accept comes at least the reported pause after the
one before, the pauses run 10, 20, ... 640, then 1000 and stay there, and
after a connection is taken the next spell starts at 10 again. The test
first serves one connection, so that the listener's next accept has already
started: an accept's attempt holds a descriptor for a moment, and one held
while the test used the rest up would be free afterwards and let a
connection through, which the test now refuses to read as a pass. Both
classification tables, POSIX and Winsock, are compiled on every platform and
tested row by row with their default; the fatal class is also shown live on
Linux, where a listening socket shut down under the server fails its accept
with `EINVAL` and the listener closes.

**Listeners.** `gnio_server_listen` binds and listens. It sets
`SO_REUSEADDR`, so that a restarted server can bind while connections of its
previous run linger in `TIME_WAIT`; on Windows the same option lets another
socket take a bound port over, and the guard there is `SO_EXCLUSIVEADDRUSE`,
which cutil does not offer yet, so neither is set on Windows for now.
`SO_REUSEPORT` is never set: it lets another process bind the same port and
take a share of its connections. A test reads both back from a listening
socket. An IPv6 listener takes IPv4 clients too only
when asked (`dual_stack`, `IPV6_V6ONLY` off). `gnio_server_adopt_listener`
takes a listening socket this process did not create (one inherited from a
service manager, or from a parent that passed it on across `exec`):
cutil's `gcu_socket_adopt` checks that it is a listening TCP socket, and the
family asked for is checked before anything is changed. On any failure the
handle is still the caller's, open and unchanged: the server adopts a copy of
it (`F_DUPFD_CLOEXEC`; on Windows `WSADuplicateSocketW` into this process),
since cutil cannot give an adopted socket back without closing it and the
post that starts the listener can still fail after the adoption (no loop
attached, a stop begun, every loop being destroyed). The start goes to the
first loop that takes it, since a loop being destroyed refuses it before the
server has learned that it is going. Only once the
listener has started is the caller's handle closed (before `on_closed` can
come, as `out_listener` is written before it can); the server holds the
socket through its copy. A listener is closed by the
stop, by a fatal accept error or by itself (below) once nothing of it is in
flight, and stays in the server's list until the server is destroyed or it has
been given back, so that a connection may keep its name.

**One listener closed by itself.** `gnio_listener_close` closes one listener of
a running server, from any thread: an address no longer wanted, or one to be
listened on with another configuration. All of a listener's work is its
accepting loop's, so the call posts to that loop and returns, and the event
`GNIO_SERVER_EVENT_LISTENER_CLOSED` says when the socket is closed, from when
the address can be bound again. An event and not `on_closed`, which waits for
the connections: they go on, as long as they like. An accept that had completed
when the close reached it is a connection like any other and is served, while
one the system had connected and nobody had accepted goes with the socket, as at
a stop. (To lose none of those either, keep the
socket: adopt a copy of it with the new configuration first and close the old
listener then. Not on Windows, where a second loop cannot take a socket; see
*A listener from another process on Windows*.)

The call also gives the listener back. A caller holds a pointer to it, so
otherwise a closed listener's record could go only with the server, and one that
opens and closes listeners for as long as it runs would grow. So the pointer is
the caller's until this call and not after, once for each listener, one that
closed by failing included, and the record is freed when its `on_closed` has
returned. Every such call gets its event: from the loop when it closes the
socket, whatever made it (a stop that came first, the loop's destroy), or, if it
had closed before, from inside the call, since there may be no loop left to tell
it on. A post that is still on its way holds the listener open, so that the loop
is not detached and the record not freed under it; a loop being destroyed
refuses the post, and closes the listener as it cancels what that has in flight.
Closing an adopted listener closes the server's handle; if another process has
one to the same socket, it goes on listening.

**Reading a prefix.** `gnio_prefix_parse` reads `10.0.0.0/8` and
`2001:db8::/32` for the lists above, in the notation of RFC 4291, section 2.3.
Such a list says whom to believe, so what can be read in two ways is refused and
not guessed at: an address with no length (one host, or a network whose length
was lost?), bits set beyond the length (`10.0.0.1/8`: that host, or its
network?), and a leading zero in a decimal number, which some readers take for
octal. A zone is refused because `gnio_prefix_match` compares none, and a prefix
of IPv4-mapped addresses alone (`::ffff:10.0.0.0/104`) because it can be read as
the clients of a dual-stack listener only, which nothing here can match. The text is read by the reader the PROXY
header's addresses are read with, not by the system's, which differs from one
system to the next in what it takes.

**Inherited sockets.** `gnio_inherited_from_environment` reads what a
service manager passed, as sd_listen_fds(3) describes it: `LISTEN_FDS`
descriptors from 3 on, named by `LISTEN_FDNAMES` (colon-separated, one per
descriptor; "unknown" for each when it is not set). The variables are this
process's only when `LISTEN_PID` is its process ID and, where the system gives
a process a pidfd (Linux), `LISTEN_PIDFDID`, if set, is the inode of its
pidfd; otherwise they were left for another process (a parent that did not
unset them), and nothing is taken or changed. Whose they are is settled
first, from `LISTEN_PID` and then `LISTEN_PIDFDID`, before anything else is
read: variables meant for another process are none of this process's
business, however malformed, and are no sockets and no error, as
sd_listen_fds(3) returns 0 for them. A `LISTEN_PID` that is not a number is
`GNIO_ERR_FORMAT`, since whose it is cannot be told. The pidfd's inode is
compared in all its 64 bits (the file is built with a 64-bit `st_ino`). Only
a system without pidfds (`pidfd_open` unknown, `ENOSYS`, or refusing its
arguments, `EINVAL`) falls back on the process ID alone; any other failure to
make one (out of descriptors, a policy refusing the call) is `GNIO_ERR_IO`,
never a match. Then `LISTEN_FDS` is read and bounded by the largest
descriptor the process may hold (`RLIMIT_NOFILE`'s hard limit), and every
descriptor is checked open before anything is allocated or any descriptor
changed; each is then set close-on-exec, so it is not passed on again, and
should that fail part way the ones already set are put back. With
`unset_environment` the four variables are removed whatever the result. In
this process's variables, one that is not a decimal number, a count running
past the largest descriptor, or names that are not one per descriptor are
`GNIO_ERR_FORMAT`: a broken environment is reported, not read as no sockets.
Nothing is checked here beyond that: each descriptor goes to
`gnio_server_adopt_listener`, whose checks are cutil's. A test runs the whole
path across `exec`: the parent places a listening socket at 3 with the
variables set, the program it starts takes it, adopts it and serves a
connection.

**A listener from another process on Windows.** There a service is not passed
sockets by number, no convention names them in the environment, and
`gnio_inherited_from_environment` is `GNIO_ERR_UNSUPPORTED`. A process passes a
socket by describing it for the process that is to have it (cutil's
`gcu_socket_share`) and sending the description over a pipe, a file or the like;
`gnio_server_adopt_shared_listener` takes it there. The contract is the
adoption's but for one thing: a description opens one socket once, so there is
no handle of the caller's to leave as it was, and a failure closes the one that
was opened. The process that gave it is not affected either way and goes on
listening until it closes its own. One thing descriptors can do is not possible:
Windows ties a socket to the first completion port it is used with, for as long
as any process has it open, so one server can take a listener, once. A process
that passes listeners on makes each and never serves it, and makes a new one
for the next server; one that comes too late fails with
`ERROR_INVALID_PARAMETER` when its loop first accepts.
`Inherited.AnotherProcessServesTheListenerItIsGiven` runs all of this between two
processes; it has been run under wine and not on Windows.
On every other platform it is `GNIO_ERR_UNSUPPORTED`, since there a descriptor
is passed as itself.

**PROXY listeners.** A listener with `proxy_protocol` takes a connection only
from a source on its list of prefixes. An IPv4-mapped IPv6 address is its IPv4
address, as it is for the caps: an IPv4 prefix matches it and an IPv6 one does
not, `::/0` included, so that a list of IPv6 proxies trusts no IPv4 client that
came to a dual-stack listener. A prefix of mapped addresses alone, which a
program can still build, is the IPv4 prefix it spells. The rule is public as `gnio_prefix_match`, so that a
protocol which decides for itself whether a peer is a trusted proxy applies the
one the caps and the PROXY sources do. The header is required: the first bytes
are read, under `proxy_header_ms`, into a buffer that grows to a version 2
header's stated length (at most 16 + 65,535 bytes), and bytes that are not a
valid header close the connection (`refused_header`). They are never taken for
a client that sent none, which would let any client on a listed source's path
name itself. The addresses a header carries become the connection's peer and
local addresses (`GNIO_ConnInfo.peer`, `.local`, with the socket's own kept as
`socket_peer` and `socket_local`); a `LOCAL` or `UNKNOWN` header keeps the
socket's. The per-address cap is taken once the header has named the client,
keyed by it, or, for a header that names none, `max_connections_per_proxy`
keyed by the proxy's address; until then the connection counts only against the
total. The bytes after the header are the protocol's first bytes.

**The connection.** On the loop it was handed to, the listener's
`on_accept` is asked for the protocol (`GNIO_ConnHandler`, with its
context); a refusal closes the connection with a reset. The `GNIO_Conn` is
made before `on_accept` is called, so that a protocol that has said yes is
never left with a connection that could not be made. The socket transport
under it keeps one read and one write in flight at most, each with a buffer
of `hold_bytes` (the write's no larger than `max_output_bytes`), reports the
write in flight as `unsent` so the FIN follows its last byte, and keeps one
timer in flight for as long as the connection runs: at the connection's next
wakeup (`gnio_conn_next_wakeup`), which the connection tells it of whenever
that may have moved, or at a time that never comes. A connection the server
made belongs to the server: `gnio_conn_destroy` on it closes it, and the
server frees it, with its socket, once nothing of the socket is in flight.
The transport's close cancels its read, write and timer, and the state is
freed from the last of their completions, never from inside a call into the
connection; one closed with nothing in flight frees itself from a timer of
its own. A connection whose timer cannot be started (no memory, or a loop
being destroyed) has no way to keep its deadlines: it is ended through the
connection, so its protocol has `on_end`, with `GNIO_END_OOM` or
`GNIO_END_IO`. That is also how a loop's destroy is learned of, and why the
timer is there with no deadline to keep: a connection can have no read or
write in flight (reading paused with the holding buffer full, or an end read
and nothing to write), the completion of the one it has can leave it nothing
to do (a write that held all the output), and the order completions are
delivered in differs between systems. The timer's cancellation does not
depend on any of them. It holds for a dialed connection as for a server's. `gnio_conn_info` reports who a connection is with.

**TLS handshakes in progress** are counted per loop, against
`max_handshakes_per_loop`; a connection asks before it starts one, and a
handshake over the cap is refused there (see *TLS*). A stop ends a connection
still in its handshake at once (`GNIO_END_STOPPED`): its protocol has not
opened, so there is nothing for it to finish.

**Stop.** `gnio_server_stop(drain_ms)`, from any thread, sets the server
stopping and posts its work to every loop. On each loop it closes the
listeners accepting there, closes the connections still reading a PROXY
header, and tells every other connection (`on_stop`, once) so that its
protocol can finish what it has in hand (an HTTP/1.1 server answers the
request in progress and closes; an HTTP/2 server sends GOAWAY). Hand-offs that
arrive after are closed. When the drain time has passed, every connection
still open is ended with `GNIO_END_STOPPED`, a reset, since whatever it was
doing was cut short. A loop is drained once it holds no connection, hand-off
or listener; when the last is, `on_stopped` is called and the server's own
threads finish. So a stop always finishes: within the drain time, plus the
time a loop takes to deliver what it has already started. A drain timer that
cannot start (no memory for it) would leave nothing to end what is open, so
then every connection on that loop is ended at once, as at the drain time's
end. A second call does nothing.

**Windows.** The same code runs over cutil's completion-port loop. The
library and its tests have been cross-compiled for 64-bit Windows and the
tests run under wine: the hand-off, the caps, PROXY listeners, adoption of a
socket made outside cutil, stop and destroy pass there. Not shown there: the
accept backoff (nothing in the test can run Winsock out of sockets), so the
Windows accept-error classes above are read from the documentation only (the
table itself is tested on every platform, its codes are not seen live); and
nothing has run on a Windows machine.

**Destroy** frees a server that holds nothing, and otherwise refuses,
reporting how many things it still holds (connections, each hand-off not yet
taken among them; listeners not yet closed; attached loops; detached loops
whose cutil loop has not yet let go of the server's timer; threads not
joined; and one more while memory from `gnio_server_budget()` is held
outside the server, an endpoint allocated from it for one): freeing a server
that a loop's callback can still reach would be a use after free, and
freeing its budget under a block someone else holds would leave that block
to be freed through a destroyed budget. Everything that can refuse is
decided before anything is freed, so a refused destroy leaves the server
whole (its listeners readable, its count unchanged) and a later destroy,
once the caller has freed what it held, succeeds. To tell its own memory
from anyone else's, the server takes its own blocks (listeners and their
names, loops, the thread list, the cap tables) through a thin allocator over
the budget that counts them as the budget does; what the budget holds beyond
that count is someone else's. `gnio_server_outstanding` reads the same count without
destroying anything, so a caller can wait for it to reach zero. A loop is detached (`gnio_server_detach_loop`) once nothing
runs on it; destroying a cutil loop cancels everything on it, which closes
its connections and its hand-offs and returns their caps, after which it can
be detached.

## TLS {#net-tls}

A connection runs TLS through `tls`: the record layer and the handshake are
`tls`'s, and this library moves bytes between it, the transport and the
protocol, keeps the handshake's time and count, and owns the contexts. An
endpoint has one role. A server's serves listeners and upgrades; a client's
is for dialing and for a protocol's upgrade mid-stream (*The client role*,
below). The headers are `tls.h` (settings, endpoints, refs,
the fetcher interface) and `conn.h` (starting TLS, resuming, the
accessors).

**The client role.** `gnio_conn_start_tls` with a client's endpoint takes the
server's name in `GNIO_TlsStart.host`, which `tls` verifies against the
certificate; a server's endpoint takes none. An upgrade mid-stream is refused
when the server's bytes run past its go-ahead, as a server refuses a client's
(RFC 3207, section 4.2), and nothing of them reaches `tls`. A client handshake
is not counted against a loop's handshake cap, which bounds what peers can make
this process do. A client's settings name no ticket keys and leave
`strict_server_name` AUTO, and it takes no `status_store`.

**Sessions.** A client hears of each session the server gives it through
`GNIO_ConnHandler.on_tls_session` and may offer it on a later connection
(`GNIO_DialOptions.session`, `GNIO_TlsStart.session`). There is no store here:
which session goes with which dial is the protocol's to say. What this library
does hold to is what `tls` leaves to its caller. A resumed handshake checks no
certificate, so a session is good only under the settings it was made under.
Every context an endpoint builds has a number no other has, a session carries
the number of its own, and one offered under another is passed over: after a
swap that drops a trusted root, no session made before it resumes. A TLS 1.3
session is offered by one connection only, however many are given it (RFC 9846,
appendix C.4). A session passed over costs a full handshake and is no error;
`gnio_conn_tls_resumed` says which happened. ALPN is the endpoint's: `tls` takes
the list with the context, so a client that offers different protocols to
different origins has an endpoint for each list.

**Starting it.** `gnio_conn_start_tls(conn, endpoint, start)` takes a
reference to the endpoint's current context and starts a `tls` connection
under it.

- *From the first byte*: on a connection not yet started. The handshake runs
  first and `on_open` comes when it completes. A connection whose handshake
  fails or runs out of time ends with `on_end` alone: the protocol was never
  opened. A listener with `GNIO_ListenerConfig.tls` set does this for every
  connection it accepts, with the handshake's time running from the accept.
- *As an upgrade*: on a started connection, from the protocol's upgrade
  command. Plaintext the protocol queued before the call goes out first, as
  it is; every byte after it is TLS. `on_tls_ready` reports the end of the
  handshake. The protocol may close or destroy the connection inside it; the
  call that ran it then returns `GNIO_ERR_CANCELLED` only when the
  connection was destroyed.
- A second start on a connection already in TLS is `GNIO_ERR_INVALID`.

**Plaintext never crosses the upgrade** (RFC 3207, section 4.2: bytes
received before the TLS negotiation completes must be discarded, since an
attacker could have injected them). The bytes of the delivery past the
command (`GNIO_TlsStart.trailing`), bytes held while the protocol had
paused reading, or bytes a `GNIO_FiberConn` holds unread, make the upgrade `GNIO_ERR_REFUSED`, and the connection ends
at once, abortively, with `GNIO_END_TLS_INJECTED`. No byte the connection
read before the upgrade is ever given to `tls`, and none is delivered after
it. What the connection can see is only what it has read: it reads at most
`hold_bytes` at a time, so bytes past the command that are still in the
transport (the system's receive buffer, or a read the link has made and
the connection not yet taken) when the upgrade starts are read after it, as
TLS. They are not a ClientHello, so the handshake fails
(`GNIO_END_TLS_FAILED`, not `GNIO_END_TLS_INJECTED`); nothing is delivered
as plaintext either way, so the difference is only in the end reason.

**Until the handshake completes** nothing is delivered, and
`gnio_conn_write` is `GNIO_ERR_REFUSED` (well-formed, and taken once the
handshake has completed; `on_drain` waits for it too, and comes once
after `on_tls_ready`). The peer's end of stream during the handshake ends
the connection with `GNIO_END_CLOSED`, abortively, and neither `on_open`
nor `on_tls_ready` is called: the handshake cannot complete without the
peer, and a FIN carries no `close_notify` to answer. A revocation
suspension begun after the handshake (a client certificate checked by a
post-handshake authentication) is not the handshake's: the connection is
connected, its peer's end of stream is the ordinary one, and the connection
ends in the ordinary way, with the `close_notify` it owes; what the peer sent
before its FIN waits in `tls` for the verdict, as it does for any suspension.

The transport is read and fed to
`tls` whatever the protocol's pause, so that a protocol paused before its
greeting cannot stall its own handshake; when `tls` takes fewer bytes than
offered, the rest is kept and the transport is not read again until `tls`
takes more. After the handshake the protocol's pause applies again: nothing
more is read out of `tls`, and feeding stops once `tls` holds its own
application-data bound.

**Early data.** A TLS 1.3 server whose configuration accepts early data
(0-RTT, RFC 9846 section 2.3) receives application bytes with the client's
first flight, which may be a replay of an earlier one. The connection hands
them over apart from ordinary data, through `on_early_data`, as they arrive:
during the handshake, before `on_open` or `on_tls_ready`, when writes are still
refused. A protocol without that member gets them through `on_data` after the
handshake, so that nothing is acted on until the peer has been shown to be live
(RFC 8470 section 3's delay). In both cases no ordinary byte is delivered while
`tls` still holds an early one. A pause holds them in `tls`, bounded by the
allowance the ticket carries, and the connection counts them as held: in
`gnio_conn_held` and `on_hangup`, against a staged close's byte bound, in
whether a close is orderly (RFC 9293: bytes thrown away unread make it an
abort; a handshake cut short is the exception, below), and in when a
truncated stream is over. Each call carries at most `hold_bytes`, so a
protocol that pauses or closes inside one gets no further one. The read
progress rule counts them as plaintext delivered, once; the transport's
byte counts are of ciphertext and saw them as they were read.
`gnio_conn_tls_early_status` says what became of the client's offer.

The exception: a handshake cut short, by its deadline or by a staged close
during it, closes with a FIN and no alert whether or not early bytes are
unread (*`close_notify`*, below). No plaintext of the protocol's has crossed
under TLS, so the peer cannot take anything for a complete answer. Its early
request is discarded unanswered, and it may send that again: it may only
have sent early what is safe to repeat (RFC 8470).

**Post-handshake authentication.** `gnio_conn_tls_request_client_auth`
passes a request for the client's certificate to `tls` and returns `tls`'s own
result in its out-parameter (`GNIO_ERR_INVALID` for a connection with no
completed TLS, a failed or lingering one). The outcome comes to
`on_tls_client_auth` once, after the answer is processed and before anything
the client sent after it is delivered: authenticated, declined, or refused.
A refusal is told before the connection's end. A connection that ends before
an answer tells nothing. While a request is outstanding and the protocol has
paused reading, the connection still moves the plaintext `tls` holds into
its own hold buffer (at most `hold_bytes`), because `tls` takes a following
record only while a record's worth of room is left in its application
buffer, and the client's answer may sit behind pipelined data. The figure
is the one a client can rely on: `tls` holds up to 48 KiB of its 64 KiB
application buffer ahead of a following record, and the connection 16 KiB
(`hold_bytes`, its default), so an answer is reached behind about 64 KiB of
application data the client sent first, with the protocol paused, and not
behind much more (the tests send 60,000 and 70,000 bytes ahead). Past that
the answer waits for the protocol to read, or for the clock the request was
made under, which ends a client that sends more than it can be answered
behind; a protocol that pipelines should keep reading. The outcome is told
before the held plaintext is delivered, so a protocol that parses what it
held after the outcome parses it under the new identity, though the client
sent it first: a request pipelined behind the one that asked takes the
identity of the answer, which is the same peer's. A gateway that carries
several users' requests on one connection must not use post-handshake
authentication, because the identity it establishes is the connection's.

**The output bound under TLS.** A write is admitted when what is buffered -
plaintext not yet sealed and ciphertext `tls` holds, together - plus the
write fits in `max_output_bytes`, and is refused whole otherwise, as on a
plain connection. `gnio_conn_output_buffered` reports that same sum, which
can pass the bound by what sealing adds: at most 256 bytes of expansion and
a 5-byte header per record of up to 2^14 bytes (RFC 8446, section 5.2), and
`tls`'s own messages (the handshake flight, session tickets). That overage is
`tls`'s, bounded by its limits; the bound on what a protocol may queue is
exact.

Plaintext is sealed only when `tls` holds no ciphertext the transport has
not taken. Sealing each write at once made every small write a record of
its own, and the bound counted each record's framing as if it were data:
with a bound of 1000 bytes and a peer that read nothing, writes of 8 bytes
were refused after 272 bytes, 34 records of about 30 bytes each. Now writes
made while the peer is slow wait as plaintext, counted byte for byte, and
are sealed together, up to 2^14 bytes a record, once the transport has
taken what was before them: the same case admits a little under 1000 bytes.
Sealing later costs no latency, since nothing sealed sooner could have gone
out sooner. The other choices were rejected: charging the record overhead
in the admission check (`output_room`) would refuse small writes for
framing that need not exist, and narrowing the documentation would leave a
bound that means less the smaller the writes. At small bounds the framing
is still a large share of the bound: up to 261 bytes over it per record.

**Renegotiation** (TLS 1.2). `tls` never renegotiates: it answers each
request with a warning `no_renegotiation` and carries on, up to
`GTLS_Limits.max_renegotiations`. Some protocols forbid even the request
(HTTP/2 makes it a connection error, RFC 9113, section 9.2.1), and only the
protocol can end its connection in its own terms, so the optional
`on_tls_renegotiation` tells it. It comes once after each read that raised
`gtls_conn_renegotiation_attempts`, whether or not application data came with
it, and while reading is paused. It comes before any byte of that read is
delivered, so a protocol that closes there has acted on nothing that arrived
with the request; and after `on_open` or `on_tls_ready` when the request came
in the same read as the peer's Finished. A read that also fails the
connection, the one past the cap included, ends it with no such call.

**The end of the peer's stream.** On transport EOF every plaintext byte
`tls` holds is read out and delivered first (counted as held, with
`on_hangup`, while the protocol is paused). A `close_notify` received
(`gtls_conn_peer_closed`) is then told to `tls` and becomes `on_read_eof`. A
stream that ended without one ends the connection with
`GNIO_END_TLS_TRUNCATED`, never `on_read_eof`: RFC 8446, section 6.1, has an
end of data indicated only by `close_notify`, so a truncated stream must not
reach the protocol as a complete one. The protocol has every byte by then,
so it loses nothing it could use. Nor does the peer: what the protocol
writes in answer to those bytes is still sealed and sent, and the connection
ends only once its output has gone, whether the protocol read the bytes
before the end was seen or after it resumed (the peer's FIN closes only its
own direction). So `tls` is not told of a truncated end at all, since it
would fail the connection and refuse to seal the reply; the connection ends
in its place. A write meanwhile is taken as on any open connection, and a
peer that never takes the reply is the write rule's (or the deadline's) to end.

**`close_notify`.** `gnio_conn_shutdown_write` and `gnio_conn_close_staged`
send it after every plaintext byte the protocol queued has been sealed, and
before the FIN; `gnio_conn_close_truncated` sends none. Should `tls` have no room for it (`GTLS_ERR_LIMIT`), it is
asked for again once the transport has taken output, never dropped; `tls`
keeps room for one after any application data, so this does not happen
today, and the retry is there because `tls`'s interface allows it: it is
kept, not removed, and no test reaches it. An abortive end
(`gnio_conn_close`, a reset, a deadline after the handshake) sends no alert.
The handshake deadline, a revocation suspension included, ends the
connection with a FIN and no alert, not a reset: no alert can be sent before
the handshake completes, and nothing of the protocol's is cut (an abort
only when plaintext queued before an upgrade is still unsent).

A staged close while the handshake is still running (a STARTTLS upgrade the
protocol gives up on, or a revocation suspension) cannot send a
`close_notify`: `tls` has none before the handshake completes, and offers no
other alert to send then. Nor has the protocol written anything under TLS,
since writes are refused until the handshake completes. So nothing is left to
linger for: the connection ends at once with `GNIO_END_LOCAL`, with a FIN
and no alert, as at the handshake deadline (an abort, if plaintext queued
before the upgrade is still unsent), and the handshake count comes back in
the call. Part of the server's flight may still be unsent; the peer sees its
stream end mid-handshake, which its handshake reports as a failure, and
nothing it could take for complete data was cut. A server's stop does the
same with `GNIO_END_STOPPED`.

**Failure.** A handshake or record failure ends the connection with
`GNIO_END_TLS_FAILED`, told at once; plaintext not yet sealed is dropped.
`gnio_conn_tls_failure` and `gnio_conn_tls_alert` say why.

The peer is told by the alert, which must outlive the connection. A socket
closed with octets of the peer's unread, or still to come, resets the
connection, and the reset discards what has not been sent or acknowledged; a
peer may also discard what it has received and not read (RFC 9293, sections
3.6.1 and 3.10.7.4). A client that sends its request behind its last handshake
message, and is refused for the certificate it did not send, would then see a
reset and not the reason. So the link, the socket's side of an accepted or a
dialed connection, goes on without the connection: it sends what `tls` had
queued, the alert last, then the FIN, and reads and discards what the peer
still sends. It closes when the peer does, and is bounded otherwise:

- by 2 s from the failure, in all, sending included. The alert is a few octets
  and the wait is for one round trip and, on a lossy path, a few
  retransmissions; a peer that has not closed by then may still have the
  alert, since a close with nothing unread takes nothing back.
- by `max_unread_bytes` octets discarded (its default, where the limit is one
  the system is left to choose). What was in flight when TLS failed is no more
  than the receive buffer had room for, which is what that limit bounds. Past
  it the socket is reset.

Neither is a setting: no protocol has a say in what follows its connection's
end. To the limits it is a connection still: it counts in `connections`, in its
address's cap and in its loop's load until the socket closes.

But it is never why anybody is refused. Many clients can share an address, and
one of them that fails ten times a second would keep twenty places taken, so a
cap of eight would shut all the others out. A connection that would be past a cap
takes the place of the oldest such socket (of its own address, for the
per-address and per-proxy caps) in the step that accepts it, and that socket's
loop closes it at once. When an accept fails for want of descriptors or memory
they are all closed. What they hold is in the budget and does not press it:
`gnio_budget_pressed` leaves it out, so neither a listener nor a protocol that
asks refuses for it. When the budget is pressed without them they end within 100
ms, and none begins. For the memory to be there when a connection needs it they
are bounded by themselves:

- at most half of what the budget has above its pressure share, and 4 MiB
  (`GNIO_BUDGET_LINGER_MOST`), which is some 120 sockets with the default
  buffers. A failure that finds no room is not told of, and the oldest socket
  goes to make some;
- at most 256 of a server's (`GNIO_LINGER_MOST`), the oldest making place.

A client that fails without end can so cost other failed clients their alert,
and nothing else. A dialed connection's is bounded in the same way by the
dialer's budget, and in a dialer without one by the caller's dials.

A stop ends it at once,
and so does its loop's destroy; none begins while the server stops. Nor does one
where the peer failed TLS itself and said so with an alert of its own, since
there is nothing to tell it; nor for want of memory, below, since it would hold
some; nor while plaintext queued before an upgrade is unsent, which has to be an
abort. A transport that is not this library's socket is given the alert if it
takes it at once, then the FIN, and is closed.

`tls` running out of memory is the connection's want of memory, and ends
it with `GNIO_END_OOM`, whichever call met it: a feed, a read, a write, a
close, or taking the output to send, where turning queued handshake
messages into records allocates. `tls` fails the connection in that call
and returns `GTLS_ERR_OOM`; every later call returns `GTLS_ERR_FAILED`, which
net reads as "already failed" and ends with the reason `tls` recorded
(`gtls_conn_failure`). One call's result cannot end the connection: the read
of the output's length behind `gnio_conn_output_buffered` and the bound's
admission check, which must not call the protocol back. A failure there is
found by the connection's next turn, which checks `gtls_conn_is_failed`
before it moves any byte, so it ends at once rather than at a deadline. The
two checks are layered (a failure met while flushing satisfies both), and
are planted together; no input was found that fails `tls` in the length
read alone, since by then its output buffer has the room.

**The accessors** - `gnio_conn_is_tls`, `gnio_conn_tls_alpn`, `_server_name`,
`_version`, `_suite`, `_identity`, `_local_certificate`, `_client_auth`,
`_peer_chain`, `_revocation`, `_early_status`, `_failure` and `_alert` - pass
through to `tls`'s own. A plaintext connection answers `GTLS_ERR_INVALID` (or
0); what they return is valid until `on_end` returns.

**A suspended handshake.** `tls` can pause a handshake to wait for revocation
evidence (when it checks the peer's certificate with `revocation_fetch` on).
While it waits:

- received bytes are still fed; `tls` holds them, bounded by its limits;
- nothing `tls` forbids while suspended is called: neither its end of
  stream nor its close. A peer EOF ends the connection with
  `GNIO_END_CLOSED` instead, and a protocol's shutdown or staged close is
  deferred to the resume;
- the fetcher (`GNIO_TlsFetcher`) is told: its `start` gets the connection
  and the `tls` connection, and it answers through `tls`
  (`gtls_conn_revocation_answer` or `_unavailable`) on the connection's loop
  thread, then calls `gnio_conn_tls_resume`, which resumes `tls` with the
  clock's Unix second. A resume with nothing suspended is
  `GNIO_ERR_INVALID`;
- a connection that ends while suspended calls the fetcher's `cancel`
  exactly once, on the loop thread, before `on_end`; after it returns the
  fetcher never touches either object again. What `start` was given is
  valid until `cancel` or the resume.

An answer `tls` cannot take for want of memory leaves the want open; the
fetcher's contract is then to call `_unavailable`, so a want never hangs. A
fetcher that does not is caught by the handshake deadline. Settings that turn
`revocation_fetch` on without a fetcher are refused. The HTTP fetcher is not
here: it belongs to the HTTP library, which can make the request. The scripted
fetcher in `script.h` answers, reports the evidence unavailable, or never
answers, for tests.

**Server names** (RFC 6066, section 3; RFC 9325, section 3.7).
`GNIO_TlsSettings.strict_server_name` is `GNIO_SNI_STRICT_AUTO` by default,
or `_ON` or `_OFF`. Strict, a client asking for a name no identity carries is
refused with a fatal `unrecognized_name` alert, as RFC 9325 asks of a server
(it updates RFC 6066, which allowed going on), so that a connection meant for
one virtual server is never answered by another. AUTO means on when at least
one identity has a name and off otherwise, resolved when a context is built
(`gnio_tls_strict_in_effect`): a server with one certificate and no names
then serves every client, rather than refusing them all. ON with no named
identity is refused when the endpoint is made; give the identity its names,
or use AUTO or OFF. `serve_absent_name` (true by default) serves a client
that sends no name with the default identity, as a client reaching the
server by its address does; false refuses it (`missing_extension` under TLS
1.3, `handshake_failure` under TLS 1.2, which has no such alert). These are
the listener's decisions, so a `GTLS_ContextConfig` that sets `tls`'s own
`strict_server_name` or `require_server_name` is refused.

**ALPN** (RFC 7301, section 3.2; RFC 9325, section 3.8). The protocol's
list comes through `GNIO_TlsSettings.alpn`; a server selects the first of its
own protocols the client offered and refuses a client that offers none of
them (`no_application_protocol`). A `GTLS_ContextConfig` that sets `alpn`
itself is refused, since the choice is the protocol's. A client that offers
no list is served with none selected: RFC 7301 lets a server go on without
ALPN, `tls` has no setting to refuse such a client in the handshake, and net
adds none, since it cannot send the alert itself. A protocol that requires
ALPN (HTTP/2 over TLS, for one) reads `gnio_conn_tls_alpn` in `on_open` or
`on_tls_ready`, finds nothing selected, and closes.

**The NIST preset.** `gnio_tls_nist_preset` sets a configuration's suites
and groups to NIST SP 800-52 Rev. 2's and changes nothing else: for TLS 1.3,
`TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` (section 3.3.1.2); for
TLS 1.2, the four ECDHE suites with AES-GCM (section 3.3.1.1), set only when
the configuration enables TLS 1.2, because `tls` refuses a TLS 1.2 list on a
context without it; groups P-256 and P-384 (section 3.4.2.2). No
ChaCha20-Poly1305 and no X25519, which the guideline does not list. The lists
are static, so nothing is allocated. Because the TLS 1.2 list depends on the
versions, the preset is also recognized where a context is built, by its own
TLS 1.3 list: a configuration that enabled TLS 1.2 after the preset gets the
NIST TLS 1.2 list there (otherwise `tls`'s default, ChaCha20-Poly1305 among
it, would be served), one that disabled TLS 1.2 after it loses the list, and
a TLS 1.2 list of the caller's own naming a suite the preset excludes is
refused as a settings problem. A narrower list of NIST suites is the
caller's to choose.

**The handshake deadline** is `GNIO_Timeouts.handshake_ms`, 10 s by default
(see *Limits and timeouts*), from `GNIO_TlsStart.start_ms`: the accept, for
a listener's connection, and the call otherwise. It runs until the handshake
completes, a suspension included, since an attacker could otherwise hold a
handshake open by never letting a fetch finish. When it fires, the
connection ends with `GNIO_END_HANDSHAKE_DEADLINE`: queued TLS output is
discarded and no alert is sent, as there is no reliable record to send it in,
and the close is orderly, because nothing the peer could take for complete
data was cut short. It is a timer of the connection's own, folded into
`gnio_conn_next_wakeup` and independent of the protocol's deadline. One armed
for a time already past fires at the next call, never inside the call that
armed it, so a loop driving the connection always gets control back.

**The per-loop count.** A handshake is counted against
`GNIO_Limits.max_handshakes_per_loop` (256) on its loop, through
`GNIO_TlsStart.counter` (the loop's own, for a listener's connection).
A handshake past the count is never started: the connection ends at once
with `GNIO_END_LIMIT`, abortively, and the server counts it in
`GNIO_ServerStats.refused_handshakes`. The count is returned on every path a
handshake can end: completed, failed, out of time, the peer's close, a reset,
the protocol's close, a stop, and memory running out. It is taken only once
nothing else refuses the start, so a refused upgrade never holds one. A
lowered limit applies to handshakes not yet started.

**Endpoints.** `GNIO_TlsEndpoint` holds the current context, the settings it
was built from, the server's stores and the ticket keyring. Each connection
takes a reference to the context current at its start and releases it at its
end. `gnio_tls_endpoint_swap` builds a new context from new settings and makes
it current for new connections; the old one is freed when its last connection
ends, never before. `gnio_tls_endpoint_destroy` is refused
(`GNIO_ERR_REFUSED`, with the count of what is outstanding) while any context
it built is held, and while a listener serves it. A context's last release
unlinks it under the endpoint's lock and frees it outside the lock (its
refs' release callbacks may take time, and must not run under it); it is
counted as outstanding until that free has returned, since the free reads
the endpoint and a destroy on another thread could otherwise free it
first. Contexts and `tls`
connections are allocated with the endpoint's allocator; given the server's
budget allocator (`gnio_budget_allocator(gnio_server_budget(server))`), TLS
state is counted with everything else the server holds.

A listener holds its endpoint while it can accept, and each connection it
accepts holds it from the accept, before it has a context. The listener lets
go when it closes, so the endpoint of a server that has stopped can be
destroyed before the server is - which an endpoint allocated from the
server's budget must be, since the server's destroy is refused while its
budget holds anything. The order is: stop, join (or detach the loops),
destroy the endpoint, destroy the server.

**Borrowed objects.** What a configuration borrows - the trust store, the
locally trusted responders, the status store, the revocation store, and the
user data of its callbacks - is wrapped in a `GNIO_TlsRef` with a release
callback. Each context built holds a reference to each ref it uses. The
callback runs exactly once, at the last release, on the thread that made it:
the thread the last connection holding the context ended on, which can be a
loop thread; it must not call into the endpoint. Releasing the owner's
reference twice is `GNIO_ERR_INVALID` and changes nothing.

**The status and revocation stores** are given to the endpoint once, as refs,
and passed into every context it builds, so that no swap can lose or replace
one. The status store, which only a server's endpoint takes, goes into every
context. The revocation store goes into those that check a peer's certificate -
every client's context, and a server's with `client_auth` or
`post_handshake_auth` set: it is evidence only for that check, and `tls`
refuses revocation settings on a server that checks no client. Settings for a
swap that name a store of their own are refused. The trust store and the
responders belong to the settings, and may change at a swap. A configuration
that sets a trust store, responders or a store itself, rather than through a
ref, is refused, since the endpoint could not then hold it.

**Ticket keys** (RFC 9325, section 3.4: ticket keys changed regularly, and
old ones destroyed at the end of their validity).
`gnio_tls_endpoint_rotate_ticket_key(endpoint, key, now_unix)` builds a
new keyring and swaps a context in with it, leaving the rest of the settings
as they are. The new keyring is the new key, and every old key with
`not_after > now_unix`, its `not_after` cut to `min(not_after, s +
ticket_lifetime)`, where `s` is the second the new key starts sealing,
`max(key->not_before, now_unix)`. `tls` seals with the newest valid key and
opens with every unexpired one, and refuses a ticket whose age has reached its
lifetime; so a ticket sealed under an old key just before `s` opens for its
whole lifetime, and no longer, and the cut needs no second added. Keys
dropped are wiped (`gsec_wipe`) in the endpoint's keyring; `tls` wipes its
own copy when a context is freed. The new keyring is built in a block from
the endpoint's allocator rather than on the stack, and wiped before it is
freed, so that the wipe is something a caller's allocator can see (a stack
copy's wipe is not observable from outside, and a test could not tell it
from none); a rotation whose block cannot be had is `GNIO_ERR_OOM` and
changes nothing. A context built before the rotation keeps
its keyring, the dropped key among it, until it is freed, which is when the
last connection started under it ends: the endpoint cannot reach into a
context a connection holds. So a dropped key's bytes stay in memory as long
as the longest-lived connection from before the rotation; a deployment that
needs a key gone at once ends those connections (or stops the listener). A keyring past `GTLS_TICKET_KEYS_MAX` (8) is refused
(`GNIO_ERR_LIMIT`) and nothing changes; a key whose name is already in it is
`GNIO_ERR_INVALID`, since `tls` picks the key to open a ticket by its name. Until a key is given, no tickets are sealed: the key material is the
caller's to make and keep.

**Defaults, and why:**

| Setting | Default | Why |
| --- | --- | --- |
| `strict_server_name` | `GNIO_SNI_STRICT_AUTO` | RFC 9325, section 3.7, asks a server to refuse a name it does not recognize; AUTO does that whenever names exist to recognize, and serves everyone when none do, so the simplest server still starts |
| `serve_absent_name` | true | A client that reaches the server by its address sends no name; refusing it is a choice a deployment makes, not a safe default |
| `handshake_ms` | 10 s | See *Limits and timeouts* |
| `max_handshakes_per_loop` | 256 | See *Limits and timeouts* |
| the ticket keyring | empty | No tickets until a key is given: key material is the caller's |
| the NIST preset | not applied | It drops ChaCha20-Poly1305 and X25519, which a client without AES hardware or with X25519 alone wants; it is for deployments held to the guideline |

**Decisions this library took where its sources left a choice:**

- `tls` running out of memory ends the connection with `GNIO_END_OOM`, the
  reason every other want of memory gives, not `GNIO_END_TLS_FAILED`.
- The output bound admits writes against plaintext and ciphertext together,
  and the overage sealing adds is reported, not hidden (see above).
- The call that ran `on_tls_ready` returns `GNIO_ERR_CANCELLED` only when the
  connection was destroyed inside it; a close inside it is an ordinary end.
- In the server role the revocation store goes only into contexts that check a
  client, since `tls` refuses it elsewhere.
- The NIST preset sets the TLS 1.2 list only when TLS 1.2 is enabled, since
  `tls` refuses it otherwise, and the endpoint completes or drops it when it
  builds a context, so that the order of the preset and the versions does
  not matter.
- The ticket cut is `s + ticket_lifetime`, because `tls` already refuses a
  ticket whose age equals its lifetime.
- A connection accepted for an endpoint holds it from the accept, and a
  listener only until it closes, so that the endpoint can be destroyed before
  the server whose budget it was allocated from.

**Interop.** `make check-interop` runs `examples/toyline` - the line
protocol served by a listener, with TLS from the first byte or upgraded by an
SMTP-shaped STARTTLS - against `openssl s_client` (OpenSSL 3.5.7) and
`gnutls-cli` (GnuTLS 3.8.9), each in a container from the image
`tools/oracle/containers/IMAGES` pins, both with TLS from the start and with
`-starttls smtp` (`--starttls-proto=smtp`). toyline runs with TLS 1.2
enabled beside 1.3, a ticket key, and `--log`, which prints each
connection's end. Each of the four cases makes ten checks, and each of
`s_client`'s two one more:

- the protocol chosen by ALPN, with a line echoed after the handshake;
- an unknown name refused with `unrecognized_name` (112);
- a client sending no name served;
- the NIST preset refusing a client that offers ChaCha20-Poly1305 alone
  with `handshake_failure` (40), and serving one that offers AES-GCM, the
  control;
- a client offering only TLS 1.2 served in TLS 1.2;
- `BIG 4000`, about 300 KB of reply past the 64 KiB output bound, written as
  `on_drain` makes room, arriving whole and followed by the next reply;
- a client offering only a protocol the server does not list refused with
  `no_application_protocol` (120);
- resumption in TLS 1.3 and in TLS 1.2, judged by the client's own report:
  s_client saves the session with `-sess_out` and offers it with
  `-sess_in`, and gnutls-cli reconnects with `--resume`.

The eleventh is renegotiation: over TLS 1.2, `s_client` is given the line `R`
after an echoed line. toyline's `--log` must print `renegotiation` exactly
once, the client must receive the `no_renegotiation` warning, and the fatal
`handshake_failure` with which `s_client` then gives the connection up must
end it at the server.

Every served check also requires that the client logged the server's
close_notify (s_client's `-msg` trace; gnutls-cli's `--debug=5` record log,
since its "Peer has closed" line is printed for a bare end of stream too),
that the server negotiated the version the check asks for, and that the
server's end of each connection matches what the client's own log says it
sent: after a close_notify and a FIN, `closed` with the end of stream seen;
after a bare FIN, `TLS stream truncated`. gnutls-cli sends a bare FIN now and
then, when the server's close_notify reaches it before it has read the end of
its input. The first connection of `gnutls-cli --resume` closes its socket
right after its own close_notify and FIN, without waiting for the server's,
so that close_notify meets a reset; that connection alone may end
`transport error`. A refusal requires the alert at the client and the
server's end as `TLS failed` with that alert.

The other direction is `examples/dial` against `openssl s_server` (`-rev`,
so a line comes back reversed) and `gnutls-serv --echo` from the same images,
with TLS from the first byte over the loopback interface, under a root and a
leaf for `localhost`, 127.0.0.1 and ::1 that the driver makes at each run
with the pinned `openssl`. Each peer is dialed five times, each time a server
of its own: `localhost`, `localhost.`, 127.0.0.1, [::1] and 127.0.0.2. The
first four require the line echoed, TLS 1.3 and the protocol `toy` as the
client reports them, and the `server_name` the server received: `localhost`
for both names, without the dot, and none for the literals. The certificate
does not name 127.0.0.2, so the last requires the handshake to fail and
nothing of the server's to be printed. A client's upgrade mid-stream has no
case, since neither server speaks a protocol with STARTTLS as a server; it is
tested on the scripted transport.

The driver runs each client's container with `--log-driver=passthrough`, so the
client's stdout and stderr are the driver's own pipes and podman keeps no copy
of what it prints, and reads them itself, keeping at most 8 MiB of each and
counting the rest behind a marker. A client that outlives its 40 s is killed
and its container removed by name, and a container still there afterwards stops
the run. Three checks of the driver itself run first, against a client that
prints without end for five seconds: its output is capped, it reaches the
driver with no log driver in between, and its container is gone after the
timeout; and every container the run created must be gone at its end. (Under
podman's default log driver, a client left running can fill the disk with the
log of its debug output. `--log-driver=none` keeps no log either, but relays
the output and now and then loses its end as the client exits: 3 of 940 refused
gnutls-cli connections reached the driver cut short, where the default driver
and passthrough each lost none of 900.)

Before each case the client's own version string is read and compared with
the pin, and the image's local ID with the one recorded beside it: a
difference in either, or a missing image, fails the case, and nothing is
skipped (an image rebuilt from the same pins has another ID, and is recorded
again deliberately). `make interop-plants` plants nineteen defects, one at a
time, in a scratch copy; each must fail exactly the checks it names, each
for the reason it names, and every other check must still pass.

A container belongs to the engine, not to the driver that asked for it, so
one that is killed or crashes would leave its containers running (the flood
loop among them). Each therefore runs with `--init`, its command under
`timeout --signal=KILL` for 600 s, which holds even when the driver gets
SIGKILL; and `tools/oracle/lifetime.py` removes, by name, the ones the driver
registered when it exits, fails or gets SIGTERM or SIGINT. A control starts a
second driver holding the flood's container, kills it each of those ways and
requires the container to go (with a 20 s bound for the SIGKILL case). `make
test` checks, without an engine, that the plants of both safeguards apply.

The engine is podman, or docker (`$GHOTI_CONTAINER_ENGINE`). Docker has no
`passthrough` driver and the driver uses `none` there, which under docker
keeps no log and loses no output; `interop-client-output-dropped` is a defect
only podman can have, and its run says it was not run under docker.

The interop gates start containers, so they run where a container engine does;
`make test` does not run them, and a result from them is that of the compiler
that built the two programs.

| Plant | The defect | Caught by |
| --- | --- | --- |
| `interop-starttls-plaintext` | the 220 reply to STARTTLS is sent after the switch, under TLS | every check of each client's STARTTLS case |
| `interop-no-alpn` | the endpoint's protocols never reach the context | the ALPN and ALPN-mismatch checks, every case, and every dialing check that is served |
| `interop-sni-not-strict` | strict SNI resolves to off | the unknown-name check, every case |
| `interop-nist-chacha` | the preset lists ChaCha20-Poly1305 | the NIST check, every case |
| `interop-no-close-notify` | a shutdown sends its FIN without the close_notify | every served check, every case |
| `interop-client-close-unseen` | the peer's close_notify is not seen, on either path it arrives by, so its clean end is taken for a failure or a truncation | every served check of `s_client`, and both resumption checks of `gnutls-cli`; its other served checks only when it sends a close_notify, which depends on its timing |
| `interop-tls12-dropped` | the endpoint drops TLS 1.2 from the configuration | both TLS 1.2 checks, every case, and the renegotiation checks |
| `interop-renegotiation-only-with-data` | a renegotiation request is reported only when its read carried data | the renegotiation check of both `s_client` cases |
| `interop-tls-drain-lost` | `on_drain` never comes over TLS | the BIG check, every case |
| `interop-no-ticket-keys` | the endpoint's ticket keys never reach the context | both resumption checks, every case |
| `interop-client-output-uncapped` | the driver keeps every byte a client prints | the flood's cap |
| `interop-client-output-logged` | client containers run with podman's default log driver | the flood's log driver |
| `interop-client-output-dropped` | client containers run with the `none` log driver, which loses the end of a client's output now and then | the flood's log driver |
| `interop-timeout-leaves-container` | a client that times out leaves its container running | the flood's removal, and the end-of-run sweep |
| `interop-container-unbounded` | a container has no lifetime bound | the control's SIGKILL check |
| `interop-signal-leaves-container` | the driver handles no signal | the control's SIGTERM check |
| `interop-dial-sni-with-dot` | the dialed name's trailing dot is left on the name TLS is given, which takes none, so the dial is refused | the `localhost.` check, both peers |
| `interop-dial-alpn-dropped` | a client offers no protocol | every dialing check that is served |
| `interop-dial-sni-for-an-address` | a dial to an address verifies the name `localhost` in its place | the server name of the literals, and the refusal of 127.0.0.2 |

## Dialing

`GNIO_Dialer` (`dial.h`) connects by name or by address and hands over a
started `GNIO_Conn`. A dial that cannot start says why at once; one that
starts has one outcome, told to its `on_dialed` on the loop's thread and never
from inside the call that made it, unless the dial is canceled first. A
cancel before `on_dialed` is final wherever it is made from, the connection's
own `on_open` included, which for a dial without TLS comes first: the
connection is destroyed. After the outcome there is nothing to cancel: from
inside `on_dialed` a cancel is `GNIO_ERR_INVALID`, and once `on_dialed` has
returned, or a cancel has succeeded, the `GNIO_Dial` is dead and no call may
be given it. A dial is not counted or kept past its end, so a late call has
nothing to be answered from.

**Seams.** The dialer reaches the network through two interfaces: a
`GNIO_Resolver` (`resolve.h`), which answers one address family at a time, and
a `GNIO_Connector` (`script.h`), which makes one connection attempt. Both
complete exactly once or are canceled, and both may complete from inside their
own start: the dialer only records a completion there and acts on it on its
next turn, so neither can recurse into it. A connector may also say which
source address the system would use for each destination; without that the
addresses are ordered by their destinations alone. With a `GNIO_VirtualClock`,
a scripted resolver and a scripted connector, `gnio_script_dial_run` drives a
dialer with no network and no real time.

**The system's resolver and sockets.** Given no resolver, the dialer makes
`gnio_resolver_system`, cutil's `getaddrinfo` on threads of the resolver's own:
IPv6 is asked first and then IPv4 (RFC 8305, section 3), and a family with no
address is an empty answer. Canceling never waits for the system's call, which
runs on and is dropped. Given no connector, an attempt is a socket and one
`gcu_loop_connect` on the dial's loop, so such a dial needs a loop. A canceled
attempt's socket is closed only once its connect has completed, since the loop
holds the operation until then. A connected socket is the transport the
listeners' connections use, but the connection over it is the caller's:
`gnio_conn_destroy` frees it, and its socket is released on a later turn of the
loop, or once the peer has been told of a TLS failure (*Failure*, above). A
dialer may allocate from a server's budget; that server then cannot be
destroyed until the dialer is, every dialed connection has been destroyed and
its socket released.

**Names.** A name is 1 to 253 bytes after one trailing dot is dropped, with no
empty label, every byte visible ASCII (the name given to TLS is held to the
same, and is the form a pool key keeps): an internationalized name is dialed as its A-labels
(RFC 5890, section 2.3.2.1), and converting it is the caller's. An IPv4
literal, or an IPv6 literal in brackets, is dialed without asking the
resolver; an IPv6 literal without brackets is invalid, since a port could not
be told from it.

**Where a connection may go** (`address.h`). A program that connects to a name
or an address somebody else chose can be sent to its own machine, its private
network, or the service that hands out its cloud credentials. Neither the text
of the name nor a lookup made beforehand decides that: the name resolves to
whatever the resolver says when it is dialed. So the decision is made on the
address, after resolution and before the connection. An address is in one class
(unspecified, loopback, link-local, private, cloud metadata, multicast and
broadcast, reserved) or in none, which is a public address. One that carries
another (IPv4-mapped, IPv4-translated and IPv4-compatible IPv6 addresses, NAT64,
6to4) is in the class of the one it carries, so `::ffff:127.0.0.1` is loopback.
The metadata services (169.254.169.254 and its kin) are a class of their own,
which allowing link-local or private addresses does not allow. The blocks are
IANA's two registries of special-purpose addresses, written into
`src/address/special.inc` by `tools/make-address-table.py`, which holds the
class of each: one that the registry does not call globally reachable is
reserved unless it has a class of its own, and the narrowest block that holds
an address decides. Against the registry, the anycast addresses for port
mapping, TURN and service registration are reserved too, since what answers
them is a server of the caller's own network. `make check-address-table`
compares the table with a fresh copy of the registries. IANA changes those in
place, so it is not part of `make test`, where the unit tests name every block.
A network's own NAT64 prefix cannot be recognized, and an address under one is
judged as the IPv6 address it is. A `GNIO_AddressRule` is the set of classes allowed besides public addresses, and
its zero value allows none.

`gnio_resolver_judged` puts a rule in front of any resolver. It holds a lookup's
answers until the last is in and judges every address of both families; one
that is refused refuses the name. Passing on the addresses that are allowed
would be wrong: a name that answers a public address and a private one is not
an ordinary name, and dialed often enough it would get what it is after. The
cost is that IPv6 gets no head start over a slow IPv4 answer (RFC 8305, section
3). The dialer connects to the addresses it is given and does not look the name
up again, so what was judged is what is connected to. A dial to an IP literal or
by address asks no resolver, so its caller asks `gnio_address_allowed`. A dial
may instead carry a rule of its own (`GNIO_DialOptions.address_rule`), for a
program that sends some requests anywhere and others to public addresses only:
the same judge stands between that dial and the dialer's resolver, and literals
and given addresses are judged with it. Either way the outcome is
`GNIO_DIAL_NOT_ALLOWED`, kept apart from a resolver that failed. No rule
is applied unless a caller sets one: most programs dial names their operator
chose.

**Order.** The untried addresses are kept sorted by RFC 6724, section 6, and
then the families alternate, starting with IPv6 when the first of the sorted
list is IPv6 (RFC 8305, section 4). Rules 2 to 5, 7 and 9 need to know both
sources, and decide nothing when either is unknown. Rule 9 compares no further
than the source's prefix, and says nothing for IPv4 when that prefix is
unknown. Where the rules tie, IPv6 goes ahead of IPv4, and within a
family the order the resolver gave stands. A dial by address keeps the caller's
order and is not sorted. No more than 128 addresses of each family are
taken for one dial: the bound is per family so that many of one never crowd out
the other.

**The policy table** (section 2.1) is `GNIO_DialerConfig.policy`, or the
RFC's default, which `gnio_address_policy_default` gives to start a changed one
from. It is copied, and must have a `::/0` row, so that no address is left
without a precedence and label. Zone indexes on rows, which the RFC leaves
optional, are not kept, and no rows are added from the host's own addresses,
which it also leaves optional.

**What each system tells.** Rules 3 (avoid deprecated addresses), 4 (prefer
home addresses) and 7 (prefer native transport) need state only the system has,
asked through cutil's `gcu_socket_source_addresses`:

| system | rule 3 | rule 4 | rule 7 |
| --- | --- | --- | --- |
| Linux | told | home addresses told; care-of addresses are not designated | told: IPv6 inside IPv4 and IPv4 inside IPv6 |
| Windows | told (IPv6; an IPv4 address is never deprecated, section 3.2) | no address is designated either | told for IPv6 reached through a tunnel; not for IPv4 |
| macOS | told (IPv6) | no address is designated either | told for `gif` and `stf` |

The Linux row is run; the Windows and macOS rows are what cutil's code for them
is written to do, and it has not been run there.

*Rule 4.* RFC 6724 section 3.5 asks only "whether one's own addresses are
designated as home addresses or care-of addresses", and puts the designating
"outside the scope of this document". Windows and macOS, having no Mobile IPv6
mobile node, designate none; Linux designates home addresses and has no mark
for a care-of address. The rule's conditions each need a care-of address, so in
use it decides nothing on any of the three. It is applied all the same, and a
scripted source that designates both shows it.

*Rule 7 on Windows.* Windows says that an interface is a tunnel and of which
transition mechanism, not which version a tunnel carries IPv4 inside, so an
IPv4 destination there always reads as native. The mechanisms RFC 6724 names
for the rule (6rd, ISATAP, configured tunnels of RFC 4213) carry IPv6 inside
IPv4; going further is its "An implementation MAY generalize this rule".

A system other than these three gives no such state, and on it the three rules
decide nothing; the library is not run on one.

**Time** (RFC 8305, sections 3, 5 and 8). The first attempt starts as soon as
an IPv6 address is in hand; with only IPv4 addresses it waits
`resolution_delay_ms` for the other answer, or until that answer arrives
empty. Each later attempt starts `connection_attempt_delay_ms` after the one
before, or at once when the latest attempt fails, and never within 10 ms of
the last start. An answer that arrives while attempts are running is sorted
into what is not yet tried. `dial_ms` is one deadline for the whole dial, the
lookup included. One dial may be given a time of its own
(`GNIO_DialOptions.dial_ms`; 0 takes the dialer's), for a caller whose bound
differs from dial to dial or changes while its dialer lives.

**The end of a dial.** The first attempt to connect wins. The pending lookup
and every other attempt are canceled; an attempt that had already connected is
closed in order. A canceled attempt is held until it completes, so
`gnio_dialer_destroy` is `GNIO_ERR_REFUSED`, with the number outstanding,
until every dial and every remnant of one is gone. It is also refused from
inside an outcome. `GNIO_DIAL_LOCAL` is this host's own failure to start an
attempt (no socket to be had, say, with every descriptor spent), kept apart from
`GNIO_DIAL_UNREACHABLE` so that it is not taken for the network's, in the report
and in the dialer's counts. A failed dial says which of `GNIO_DialFailure` it was, and
the operating system's error from the last attempt that failed.

A dial that did not connect, and had no memory to keep an address, to start or
finish an attempt, or (the resolver's answer says) to resolve a family, ends
`GNIO_ERR_OOM` whatever else failed: an address never tried may have been the
good one.

**Bounds.** `max_dial_lookups` caps the lookups in flight, and a resolver that
dials by name on the dialer it serves, from `start`, `cancel` or `destroy`,
gets `GNIO_ERR_INVALID`; one that does so later, from its own completion, ends
at the cap. The dialer's own system resolver is sized so that the cap is what
is reached: cutil's defaults, or `resolver_config`, with room for two lookups
of cutil's per dial. A resolver a caller made may refuse sooner at a limit of
its own, with `GNIO_ERR_LIMIT`, counted with the cap's refusals. A canceled
lookup whose system call still runs holds one of cutil's running places until
it returns, so later lookups wait longer; none is refused for it below the
cap. A dialer given a budget refuses new dials with `GNIO_ERR_REFUSED`
while the budget is pressed. It does not set the budget's pressure.

A dialed connection reports its end to the dialer's `end_hook` and counts, as
an accepted one does to a server's, with no listener name, and it may outlive
the dialer.

**Not here.** NAT64 prefix discovery (RFC 8305, section 7) needs a resolver
that can ask for it.

**TLS.** `GNIO_DialOptions.tls` is a client-role endpoint, held until the
dial's outcome. The outcome is the TCP connect; the handshake follows on the
connection under `handshake_ms`, `on_open` after it, and a failed handshake
is the connection's end, told as every other end is. The name verified, and
sent as `server_name` when it is not an IP literal (RFC 6066, section 3), is
`tls_host`, or else the dialed name without its brackets and without the one
trailing dot a name may carry (section 3 again: the name is sent without
one). A dial by address has no name, so TLS needs `tls_host`. The endpoint's
role is checked at the call: a server's is `GNIO_ERR_INVALID` for a dial, and
a client's for a listener.

### Through proxies

A `GNIO_Route` (`route.h`) is the proxies a dial goes through, one to four, each asked for
the next and the last for the place dialed. It is made once, never changes, is shared by
counting, and may be used from any thread. The dial connects to the first proxy as it would
to a place: the lookup, the race of its addresses and the rule on them are all for that name.

**Asking.** SOCKS version 5 is spoken here (RFC 1928; the user name and password of RFC
1929). A proxy that wants no password is not given it, and one that asks for something not
offered is broken. Any other way to ask is the caller's `GNIO_HopExchange`: HTTP's CONNECT
is a message of HTTP, which this library does not speak. It is given the connection to the
proxy, writes to it, and is fed what the proxy says until it calls the hop open or says why
not; what it leaves unread is the next place's, and may have come in the same segment.

**The name goes to the proxy.** The place dialed is never looked up here, so its name is not
shown to this host's resolver and the proxy's view of the network decides. A caller that
wants the lookup made here makes it and dials the address, written as a name. For the same
reason a rule on addresses (`address_rule`) judges only the first proxy: where the proxy goes from there
cannot be seen. A caller that has to know refuses a route, or has a proxy that judges.

**TLS** may run to each proxy, with an endpoint of its own, and to the place through all of
them. Each is a connection like any other over what is below it, so the checks, the alerts,
the ends and the bounds are the same code. TLS with a proxy offers no earlier session: the
report has no place for its tickets.

**Time.** `hop_ms` is for each proxy, from its connection to the word that it is open, its
TLS included, and all of it is inside the dial's own time. One address of the first proxy
wins the race, and a failure after that ends the dial: the other addresses are the same
proxy, which has answered, or a caller's choice to make.

**What is told.** The report counts the hops from 1 (`hop`), with SOCKS's reply code, the
state of the caller's exchange, or how TLS failed. A proxy that refuses, one that wants
another password, one that cannot be understood, one whose TLS fails and one that is too
slow are five different outcomes, and none of them is ever a connection. The connection's
own information has the proxy's address as the socket's peer and none for the place, which
is not known.

**Carrying.** An open hop is the transport of the next connection. It holds at most one
write of `hold_bytes` that the proxy has not taken, and one delivery that the connection has not
read, and stops reading from the proxy meanwhile. An end of the stream, a reset and an
alert go through as what they are: an orderly close stays orderly, and one cut short is not
made to look whole. When the connection ends in order, what it sent last may still be on its
way to the proxy, and the proxy may have still to end its own side, with TLS in octets of its
own. So the connection to the proxy then closes in stages, for at most 2 s, counted against
the budget as other lingering is, and is given up when memory is short.

## Connection pools

`GNIO_Pool` (`pool.h`) keeps the connections of one loop for reuse. **It speaks no
protocol and holds no socket.** Whether a connection can be used again is the
protocol's to know: HTTP/1.1 reads a response to its end first, HTTP/2 asks the peer's
limit on streams. So the pool keeps places. The runtime opens and closes the
connections when asked, and says how many more uses each can take. The same code
then serves a protocol with one use at a time and one with a hundred, and all of it is
tested without a socket.

**What may be shared.** A place serves requests for an equal `GNIO_PoolTarget`: the
dial's pool key (scheme, host, port, TLS endpoint, the name TLS verifies, the route) and a
partition of the caller's. The endpoint stands for the trust, the client certificate
and the ALPN list. The partition is for what this library cannot see; a client that
limits a request to public addresses puts the rule there, or the request could ride a
connection that another made to a private one. A target may have a cap of its own
(`max_places`) instead of the pool's `max_per_key`: connections that are kept for hours, as
WebSockets are, need another number than those that requests share.

**One place where callbacks are made.** Every call changes the books and asks for a turn,
by one record posted to the loop, which allocates nothing. The turn alone calls back.
So nothing is told from inside a call, any call may be made from a callback, and what
happens at once is decided together.

**Order.** For one target, first come first served. The oldest connection in use that has
room goes first, so that the spare ones become idle; then the idle one used last, for
the same reason. A connection being opened belongs to the wait it was opened for. When
that wait is served by one that came free earlier, the next wait gets it, and with none
left it is idle, and closed like the others when its place is needed. A wait can ask for a
connection that was never used, because a request made again after a kept connection had
died must not be given the next dead one; those behind it are not held up. It can also ask for a
connection that is open now or none (`GNIO_POOL_OPEN`), for a use that is only worth having as
one more on a connection that is there. A failure is told to the wait it belongs to alone. The time a
wait may take runs only while nothing is being opened for it, because the opening has
its own.

**Holding back.** The first connection to a server may turn out to take many uses, so
the other waits for the target can be told to hold back for a moment
(`hold_back_ms`). It is the target's, because the same pool also serves targets known not
to have such connections. When a place has opened with room for one, nobody holds back for
that target again while the pool remembers it, which is as long as it has a place or a wait.

**The total.** Pools on several loops share a `GNIO_PoolTotal`. A pool that only the total
keeps from a connection is hungry, and the hungry are served first come first. When all
the places are taken and one of them is idle, in any pool, the pool with the one idle the
longest is asked to close it. A place being closed counts until its connection has
ended, so the total is never passed. A pool wakes another by a post, which can fail
when the system refuses the wake; a hungry pool therefore looks again each second.

**Ends.** A place idle for its time or past its life is closed by a timer, or as soon as
it is no longer in use. What arrives on an idle connection is the protocol's to judge: it
says that the place is no more (`gnio_pool_remove()`). `on_empty` says that nothing is left,
and a pool may be destroyed from inside it, so a runtime can make a pool when a loop first
needs one and let it go by itself.

**A loop that ends first.** A pool with anything in it always has a timer in flight, and
its cancellation says that the loop is being destroyed. The pool then drains, so every wait
is told, and posts nothing more to the loop, for another pool's sake either. As there are no
more turns, callbacks come from inside the calls that cause them from then on.

## Fibers

`fiber.h` lets code written as one sequence wait on a connection by parking a
fiber instead of returning from a callback. A `GNIO_FiberConn` is the
connection's protocol: it is given as the handler of `gnio_conn_create`, of a
dial or of an `on_accept`, and at the first callback it calls the caller's
start function, which creates a fiber and switches to it. That callback is
`on_open`, or `on_end` for a handshake that failed, so a start always comes
and always finds what happened.

**The scheduler is the caller's.** `GNIO_FiberScheduler` is two functions,
`park` (suspend the running fiber until woken or a delay passes) and `wake`.
The library knows nothing else about fibers, so the adapter builds where
cutil has none. `wake` is called from inside a callback of the connection and
must not switch to the fiber before it returns: the connection's callbacks do
not nest. It is called at most once per park, and `park` may also return
early, because **the condition is checked again after every resume**: a
fiber is never told a connection is readable or writable when it is not.

`gnio_fiber_scheduler_loop` is the scheduler over a cutil loop: a park is a
loop timer the fiber waits on with `gcu_loop_fiber_wait`, and a wake cancels
it. The record of a park lives in the `GNIO_FiberConn` and must stay valid
until that wait returns, which is why a fiber woken but not yet resumed still
counts as parked and `gnio_fiber_conn_destroy` is `GNIO_ERR_REFUSED`. Where
cutil has no fibers or no loop it is `GNIO_ERR_UNSUPPORTED`.

**What holds.** `GNIO_FIBER_READABLE`: bytes are buffered, or the peer's end
of stream has come, or the connection has ended. `GNIO_FIBER_WRITABLE`:
`gnio_conn_output_room` is above zero, or the connection has ended. A park
also ends at its deadline, a time on the connection's clock. The wake reason
says which: ready, deadline, ended or stopping.

**The buffer.** Bytes arrive in callbacks and are read by the fiber later, so
they are copied. At `GNIO_Limits.hold_bytes` buffered the adapter pauses
reading, and resumes once a read brings it below: a peer is held back by a
fiber that does not read, as by a protocol that pauses. One delivery may pass
the bound.

**One thread.** cutil's fibers do not move between threads, and a connection's
callbacks run on one. The adapter records it at the first callback; a park or
a read on another thread is `GNIO_ERR_INVALID` and touches nothing.

**A stop.** A server's stop reaches the adapter's `on_stop`: it wakes the
parked fiber, or the next one to wait, with `GNIO_FIBER_WAKE_STOPPING`, once,
so that what is in hand can still be written with parks of its own.
`gnio_fiber_conn_stopping` stays true. `on_tls_ready` wakes a fiber too:
after a STARTTLS there is room to write again, which nothing else would say.

**STARTTLS.** What the adapter holds was read in plaintext and the
connection cannot see it, so the adapter says so: `gnio_conn_start_tls` is
refused, ending the connection with `GNIO_END_TLS_INJECTED`, while it holds a
byte the fiber has not read (RFC 3207, section 4.2). A protocol of the
caller's that buffers what it is delivered, a fiber keeping what it has read
included, passes the number of bytes it holds past the upgrade command as
`GNIO_TlsStart.trailing`.

**Ownership.** From its first callback the connection is the adapter's: it is
destroyed when it ends, and by `gnio_fiber_conn_destroy`, which ends it first
if need be. The adapter outlives it, so what was read before the end can
still be taken. Destroyed from inside the start function, the adapter is freed
once the connection's last callback has returned.

## Observability

A server keeps counts and reports each connection's end. Both say what
happened and how much moved, and neither has a field that could carry a byte
of what moved, a server name, a key or a secret.

**Counts.** `gnio_server_stats` answers them: the connections open and handed
off, every refusal by its cause, accept errors and pauses, handshakes in
progress, started, completed, failed and timed out, ends by `GNIO_EndReason`,
and bytes read and written. Bytes are the transport's, so over TLS they count
ciphertext, and a PROXY header, which is read before the connection exists, is
not among them. A handshake refused by the per-loop cap is counted as refused
and not as started. A handshake counts as timed out when the handshake
deadline ends the connection, and as failed when anything else ends it before
it completes.

Each count is a 64-bit atomic in a wrapper type, so that `++` on one does not
compile, and it is changed and read only by three functions. The member is
declared aligned to 8, which the atomics require on a 32-bit host, where a
`uint64_t` in a struct is aligned to 4. `make check-counters`
(`tools/check-counters.py`, part of `make test`) holds the source to this,
refusing a counter's member named outside the three functions and a counter's
memory copied, set or cast: a data race on a count is something no test is sure
to see. The counts that are
also limits (connections, hand-offs, handshakes) change under the server's
lock, so that a cap is decided and counted as one step; `gnio_server_stats`
reads under the same lock. Counts that only grow are read without any claim
that two of them were true at the same instant.

**The end hook.** `GNIO_ServerConfig.end_hook`, and for dialed connections
`GNIO_DialerConfig.end_hook`, is called once for each connection that was
started, on its loop's thread, after its `on_end` has returned. The
`GNIO_EndReport` is taken before `on_end` runs, so that nothing the protocol
does there changes it. It holds the reason; whether a timer ended the
connection and which (one of the connection's own, including a close made
inside `on_timeout`; the handshake deadline and the staged close's bounds are
named by their reasons); the TLS failure and the alert sent; bytes in and out;
the time since the accept; the two addresses, the client's behind a PROXY
listener; and the listener's configured name. A connection refused at accept or
by `on_accept` was never a connection to the protocol: it is counted and not
reported. The same figures can be read while the connection lives:
`gnio_conn_bytes_in()`, `gnio_conn_bytes_out()` and `gnio_conn_age_ms()` are
what the report will say, and from inside `on_end` on they are what it says, so
that a protocol can account for its connection without the hook, which carries
no pointer to it. A test sends a marked payload and a server name through a TLS
connection and looks for them in everything the hook and the counts hold.

## The test seam

`GNIO_Script` (`script.h`) is a transport whose far side is a script of the
peer's actions: bytes sent, in the cuts the test chooses (a read never joins
two cuts); time passing on the virtual clock; the peer reading part of the
output, opening its receive window; the peer closing its sending side; a reset;
a transport error on reading (in its place in the stream, after the bytes sent
before it) or on writing (from then on); and a call into the test between
actions. Running the script carries the actions out in order against a
connection and tells it what a socket's readiness would have; the script
records every byte the peer received, whether the connection closed its sending
side, and whether it closed the transport, orderly or abortively. A reset loses
the bytes not yet read, as a reset does. By default the transport cannot tell
what the peer has acknowledged; `gnio_script_track_acks` makes it, and
`gnio_script_ack` scripts the acknowledgment. The scripted resolver and
connector, and `gnio_script_dial_run`, which drives a dial over them, are
described in *Dialing*.

- **A script that could not happen is refused as it is written**
  (`GNIO_ERR_INVALID`): no byte, fin or read error after the peer's fin, a
  reset or a read error, and no reset or write error after a reset. A test
  that scripted bytes after a fin would otherwise test a peer no network can
  produce, and pass or fail for reasons of its own.
- **Several connections on one clock.** `gnio_script_run_many` runs several
  scripts, each against its own connection, on their one virtual clock: at
  each instant every script whose time has come runs, in the order given, up
  to its next advance, and time then passes to the earliest instant any of
  them waits for, firing every connection's wakeups on the way in time order.
  `gnio_script_run` is the same driver with one script. A server's tests need
  this the moment two clients overlap in time.
- **The driver never touches a connection that has closed its transport**:
  it reads its own record of the close, not the connection, because a
  connection destroyed from its own callback, or by the test, is gone.
- **The close is orderly or abortive.** The transport's `close` is told
  which. It is orderly only when the connection's FIN went out after every
  byte it queued and it discarded no byte the peer sent. Anything cut short
  is abortive - output dropped, held bytes unread, no FIN sent (a connection
  closed or timed out mid-stream, or never started), a reset, a failure - and
  a socket transport resets the connection, so that the peer never reads a
  truncated stream as a complete one. RFC 9293 names the two ways a
  connection ends, the FIN handshake and the abort (section 3.6), and has a
  close with received data still pending send a reset "to show that data was
  lost" (section 3.6.1). The staged (lingering) close is built on this: it
  closes the sending side, reads and discards for the protocol's bounds, then
  closes.

It is public interface, documented and versioned with the rest, not test
code: a protocol library above this one (the HTTP server first) builds its own
scripted-peer tests on it, against its real engine, without sockets and
without real time. That is why it is installed and why its behavior is
specified here rather than left to the tests that use it.

**TLS under the seam.** The scripted transport gains nothing for TLS. The
peer in the TLS tests is `tls` itself in the client role, whose output the
test sends as the scripted peer's bytes and whose input is what the peer
received, so a test can cut records anywhere, hold the peer's reads, and step
both sides one call at a time. `tls`'s want of memory is reached through the
endpoint's allocator: a test allocator fails the next allocation on request
(at the start of a connection, in the first allocation of the handshake's
first rounds, in sealing a write and in a revocation answer), and numbers
every allocation of one connection's whole life, net's and `tls`'s, from
the start of TLS through a request, its reply and both close_notifys, so
that a sweep fails each in turn: every outcome ends the connection within
that life, never waiting for a deadline, and gives the handshake count
back. The scripted fetcher (`script.h`,
`gnio_script_fetcher_*`) answers a revocation want with evidence the test
gives, reports it unavailable, or never answers, after a delay on the
script's clock, and counts its starts, cancels, answers and resumes.

**The toy line protocol** (`tests/toy_line.h`) is this library's own test
subject: a few commands, replies shaped like SMTP's (RFC 5321, section 4.2) so
that an SMTP-speaking client can drive it, a line limit enforced by ending
the connection rather than truncating, and backpressure both ways (a reply
the output bound refuses pauses reading until `on_drain`). With TLS
configured, `EHLO` answers `250-toy` and `250 STARTTLS`, and `STARTTLS`
answers `220 ready` in the clear and then upgrades, so it exercises the
mid-stream upgrade, including the refusal of plaintext sent after the command
(RFC 3207, section 4.2); without, `STARTTLS` answers 454. The tests run whole
sessions through it under every cut size and every two-way split of the input,
and require the same replies each time.

## Fuzzing

`tests/fuzz/fuzz_net_stream.cpp` runs a connection and the toy line protocol
against a scripted peer whose every action comes from the input: bytes in any
cuts, time passing, the peer reading part of the output, its close, its reset
and transport errors on either side; and the protocol's own calls: pause,
resume, half-close, a deadline, a write-progress rule, writes of chosen sizes
(up to past the largest output bound), a close with any reason, a staged
close with chosen bounds, and a destroy from inside its next callback
(`on_end` included). The test destroys the
connection from a script call, and the wall clock jumps by hours either way.
Its first byte chooses the holding buffer, the output bound, the budget (from
one too small for the read buffer to one that never binds), whether the peer
reads only when told, and a read progress rule. After every action it checks
five invariants, and a broken one is printed as
`fuzz_net_stream: invariant: <name>` before the harness aborts:

- **output bound**: what the allocator handed the connection never passes its
  struct, its holding buffer and `max_output_bytes`, and the output it
  reports buffered never passes the bound. The first is measured from the
  allocation sizes, so an output buffer grown past the bound is caught even
  when the bytes queued in it stay within it;
- **use after close**: no callback after `on_end`, a write after the end is
  refused, and a call that freed the connection returns
  `GNIO_ERR_CANCELLED` (and one that did not, does not);
- **budget exceeded**: the bytes the budget took from the allocator under it
  never pass its limit. The harness supplies that allocator and counts every
  block itself, so the invariant does not rest on the budget's own count;
- **deadline early**: a connection ended by its deadline ended at or after
  it on the monotonic clock, whatever the wall clock did;
- **allocation not freed**: once the connection is destroyed, the budget and
  the allocator under it hold nothing of it.

The seed corpus, `tests/fuzz/corpus/net_stream/`, is written by
`tools/make-fuzz-seeds.py`, one small session per mechanism the invariants
watch, so that the replay gate (`fuzz-replay`) reaches each of them. Each
invariant has a plant, run against the replay of that corpus.

`tests/fuzz/fuzz_net_proxy.cpp` feeds the PROXY header parser the first bytes
of a connection. Its first byte may put a version 1 or version 2 signature (or
the start of a TCP over IPv4 version 2 header) in front of the rest, so that a
campaign reaches the fields rather than the signature, and may fill in the
right checksum, so that it reaches what lies past one. It asks the parser
about the whole input and its prefixes (every length up to 512 bytes, then
a sample, then the last few), and judges each answer against an oracle: a
reading of the header written in the harness from the specification alone,
sharing no code with the library. The oracle reads a version 1 line's
addresses with the system's `inet_pton` (an implementation of RFC 4291's
text forms that agrees with the library's on every string of up to nine
characters drawn from `0`, `1`, `9`, `f`, `:` and `.`, about twelve million,
and on every dotted-quad candidate of up to ten characters) and computes the CRC32c bit by
bit. Its byte order for the checksum is not the parser's: when the harness
starts, it reproduces the checksums in three headers HAProxy wrote and takes
the one byte order in which all three match (and stops, as **oracle broken**,
if none or both do). Wherever the oracle can decide (a version 1 line whose
CRLF has arrived or whose 107 bytes are in, a version 2 header that has
arrived whole, any input whose fixed part already fails) the parser must
agree both ways: what the oracle takes, the parser takes, with the same
length and the same addresses and ports read from the bytes; what the oracle
refuses, the parser refuses, with the same result. A broken invariant is
printed as `fuzz_net_proxy: invariant: <name>`:

- **decision changed**: once a prefix gets an answer (a header or a refusal),
  every longer one gets the same;
- **used out of range**: the header's length is within the input;
- **not reparsed**: the header's own bytes, alone or with a byte after them,
  give the same header;
- **guessed**: input that does not begin a signature is refused;
- **refused when valid**: the oracle takes the header and the parser does not;
- **wrong refusal**: both refuse, with different results;
- **wrong header**: both take it, and its length, version, whether it names a
  client, or the addresses and ports differ;
- **accepted when invalid**: the oracle refuses and the parser takes the
  header or still waits; named instead by the oracle's reason where it has
  one: **unknown family accepted** (a version 2 version, command, family or
  transport the specification does not define, or a length too short for the
  addresses), **field overrun** (a field that does not fit, or a unique ID
  past 128 bytes), **checksum not checked** (a checksum field of the wrong
  size, a second one, or one that does not match), **line unbounded** (a
  version 1 line with no CRLF in its first 107 bytes).

Its corpus, `tests/fuzz/corpus/net_proxy/`, comes from the same script:
headers a real sender wrote, each form of each version, and the malformed
input each invariant is about.

`tests/fuzz/fuzz_net_pool.cpp` walks two connection pools that share a total, one step
for each two octets: requests, connections that open, fail and end, uses that end,
cancels, time passing, and drains. `tests/pool_walk.h` has the model it is checked against
and lists the invariants; a broken one is printed as `fuzz_net_pool: invariant: <name>`.
The unit tests run the same walk on random octets. It does not reach loops and threads,
which `test_pool.cpp` does, and failed allocations, which are swept there.

`tests/fuzz/fuzz_net_tunnel.cpp` has two harnesses behind its first byte. One gives SOCKS5's
half the input as the proxy's answers, in pieces, and compares what it says, what it
takes and what it comes to with a reading of RFC 1928 and RFC 1929 written in the harness,
which has the whole input at once. The other carries a connection over an open hop, on a
scripted wire, and checks that a known sequence arrives whole and in order both ways, that an
end comes only after the last octet, and that nothing is left when the connection is gone. A
broken invariant is printed as `fuzz_net_tunnel: invariant: <name>`. It does not reach TLS over
TLS, loops and failed allocations, which `test_dial_route.cpp` does.

`tests/fuzz/fuzz_net_tls.cpp` runs a connection serving TLS from the start
against `tls` in the client role, over the scripted transport. Its first byte
chooses whether the handshake is suspended for revocation evidence and how
the scripted fetcher answers (evidence, unavailable, or never), the output
bound (256 bytes to 64 KiB), whether the protocol pauses before the handshake,
whether the peer reads only when told, and a 1-second handshake deadline. The
rest are actions: the client's next flight in chosen cuts, raw bytes, time
passing, the peer reading, its FIN and its reset, the protocol pausing,
resuming, writing, shutting its side, closing, and destroying the connection
from its next callback, the client's close_notify and writes, the fetcher
finishing, and one byte of the client's next output flipped. Its invariants
are measured from outside the connection - its callbacks, the scripted peer,
the handshake counter, the endpoint's refusal to be destroyed, and a count of
the calls `tls` forbids while suspended - and a broken one is printed as
`fuzz_net_tls: invariant: <name>`:

- **plaintext before the handshake**: nothing is delivered before `on_open`;
- **end once**: `on_end` comes exactly once by the end of the input (the
  destroy that closes every run counts), and nothing after it;
- **handshake count**: the count never passes 1, and is 0 once the
  connection has ended;
- **context released**: once the connection is gone, the endpoint can be
  destroyed with nothing outstanding;
- **forbidden call while suspended**: neither `tls`'s end of stream nor its
  close is called on a suspended handshake;
- **output bound**: a write is admitted only when it fits beside what is
  buffered, and once the handshake is done the buffered count passes the
  bound by no more than the record framing of a bound's worth of records;
  and, measured without the connection's own count, plaintext written and
  not yet read by the peer (once it has fed everything sent to it) is at
  most the bound and one record the peer holds in part.

What it does not reach, measured instead by unit tests and plants: the
staged close, an upgrade from plaintext (STARTTLS), a context swap or key
rotation during the run, and failed allocations (the handshake suite's
allocation sweep fails each allocation of a whole life in turn).

Its corpus, `tests/fuzz/corpus/net_tls/`, holds a seed for each path: a
handshake and echo, records in cuts, each fetch outcome and each end of a
fetch that never answers (the deadline, a reset, a close, a destroy), a
paused protocol meeting a truncated stream and a close_notify, the output
bound at small and large sizes and with ciphertext still held, garbage, a flipped byte, a destroy from a
callback, and a close, a shutdown, the deadline and an EOF during the
handshake.

## The heavier gates

**One runner.** `tools/run-tests.py` runs the test programs under an
instrument, several at once, each with a time limit, and all of them whatever
the ones before did. A program that fails, crashes, hangs, runs no test or ends
without a summary is a failure, and skipped tests are named.

**ThreadSanitizer sees only what was built with it.** A race inside a library
that was not is invisible, and the run would pass. So `make test-tsan` refuses
to start while a Ghoti.io library the tests load has not been built with it. It
runs every test, not a list of the ones that start threads.

**The allocation sweep.** `make check-alloc-sweep` takes the fuzz corpora as
scripted conversations: a file is what a peer sends, the time that passes and
what the application calls. Each file runs once to count its allocations and
then once for each of them, refused alone and refused with every later one. The
refusals are made in `malloc` itself, so the libraries underneath are swept
with this one. In every run the harness's invariants hold, nothing is left
allocated, and no freed block is written to. It does not know what the peer
should be told; the unit tests that refuse allocations say that.

**A campaign can fail.** The fuzzers are built so that undefined behavior ends
the run (`check-fuzz-ub` plants some). What a campaign finds goes under
`build/`, never into the committed corpus.

**Coverage lists what did not run**, line by line with its function. A line is
to be classified by its file, function and text, so that an edit above it does
not move the reason; then a line with no reason fails, and so does a reason
that fits nothing. Until there is such a file the target reports and does not
judge.

**Each is shown to fail.** `tools/gate-plants.tsv` has a fault for each gate
and the words the gate must say; `make check-gate-plants` plants them one at a
time, after the unplanted tree has passed. They are apart from the plants of
`check-defects` because ordinary tests do not see them.

## Plants

A test is a gate only once it has been seen to fail. `tools/check-defects.sh`
(run by `make test` as `check-defects`) copies the tree, plants each defect in a
copy of its own by an exact textual edit, and requires that the test written for
it fails, naming that test, while the unpatched copy passes. It also requires the
failure to be at the assertion recorded for the plant: each row carries one,
as `tools/gtest-failure.py` prints it from the planted run (the test's source
file and the assertion as written, `a == b` or `Value of: x`, without the
values seen or the line it is on; for the fuzz replay, the harness and the
invariant that fired). A plant that turns its test red at another assertion
has shown a different defect, and a row with no assertion recorded is an
error even in a partial run. Each run has a time limit
(`GHOTI_PLANT_TIMEOUT`, 900 s by default): a plant that makes the code hang
has not been shown to turn the tests red, so it fails the gate rather than
holding it open, and so does a control that does not finish. The nested builds
use the same `BUILD` as the make that runs the gate, so `make test-debug` plants
into a debug build. Each plant caught is reported with every test (or fuzz
invariant) it fails in the program run, not only the one named for it, and the same is written, one
tab-separated line per plant, to `check-defects.txt` in the build directory,
which outlives the scratch copies: a plant that turns many tests red says
something different from one only its own test sees.

Plants run side by side: `GHOTI_PLANT_WORKERS` sets how many, by default half
the CPUs, or fewer where memory does not hold `GHOTI_PLANT_WORKER_MIB` (1024)
for each; `tools/check-defects.sh` gives the rule in full. Two things follow
from running them together. A plant whose worker is lost, or whose result never
arrives, counts as not run and fails the gate. And a test that fails under load
on its own would "catch" whatever was planted, so each test program named by a
plant also runs once with nothing planted, among the plants, and must pass. So
no test may depend on having the machine to itself: a port that must stay
closed, for one, is held by a socket that does not listen. Results are printed,
and recorded, in the order the plants are listed.
`tools/check-defects-selftest.sh` (`check-defects-selftest` in `make test`)
drives the script with a stand-in for `make` and requires each of these to turn
it red.

The script is the plant list; each plant stands for a defect the design above
rules out:

| Plant | The defect | Caught by |
| --- | --- | --- |
| `default-field-unset` | `gnio_limits_default` forgets a field | `LimitsDefault.SetsEveryFieldWhateverTheStructHeldBefore` |
| `free-not-counted` | a free is not subtracted from the budget | `Budget.FreeingEveryBlockReturnsTheCountToZero` |
| `write-past-output-bound` | the output bound checks each write alone, not with what is already held | `Conn.AWritePastTheOutputBoundIsRefusedWhole` |
| `half-close-stops-reading` | nothing more is read once the half-close is asked for (no end of stream invented) | `Conn.HalfCloseSendsFinAfterTheQueuedBytesAndKeepsReading` |
| `peer-close-not-reported-while-paused` | no read stays posted while paused, so a close goes unseen | `Conn.APeerCloseWhilePausedIsReportedBeforeReadingResumes` |
| `rate-from-last-call` | the rate window restarts at every byte | `ReadProgress.TheRateIsMeasuredOverAWindowFromItsStart` |
| `timer-refires-in-one-call` | a timer re-armed for now from `on_timeout` fires again within the same call, which never returns | `Deadline.ReArmedForNowFiresOncePerCall` |
| `bytes-before-tracker-start-lost` | a rule starts only at the end of the call that made it run, losing that call's bytes | `WriteProgress.BytesTakenByTheWriteThatQueuedThemCount` |
| `deadline-on-wall-clock` | a second, wall-clock copy of the deadline fires it too; without a clock being set it never fires early, so only the jump shows it | `Deadline.IsKeptOnTheMonotonicClockNotTheWallClock` |
| `staged-close-time-from-the-call` | the staged close's time bound runs from the call, so a peer slow to read the answer loses the wait | `StagedClose.TheTimeBoundRunsFromTheFin` |
| `staged-close-time-from-the-fin` | the time bound starts at the FIN even when the transport tells the peer has not acknowledged it | `StagedClose.TheTimeBoundRunsFromThePeersAcknowledgment` |
| `staged-close-timeout-after-fin` | after the FIN, the protocol's deadline still calls `on_timeout` on a protocol that has closed | `StagedClose.NoTimeoutReachesTheProtocolAfterTheFin` |
| `socket-fin-ahead-of-write` | the socket transport counts a write the loop has not finished as passed on, so the FIN overtakes the end of a large answer | `ServerStagedClose.TheFinFollowsALargeWriteStillInFlight` |
| `socket-unacked-unreported` | the socket transport reports everything acknowledged, so the time bound runs from the FIN while the client has not read | `ServerStagedClose.TheTimeBoundWaitsForThePeersAcknowledgment` |
| `fin-ahead-of-unsent` | bytes a transport still holds are counted as sent, so the FIN can overtake them | `Unsent.TheFinWaitsForTheBytesTheTransportStillHolds` |
| `script-joins-cuts` | the scripted peer's read joins two cuts | `Script.EachCutIsReadAlone` |
| `script-ticks-only-at-the-end` | the scripted clock fires timers only at the end of an advance | `Deadline.FiresAtItsTimeAndNotBefore` |
| `script-reads-past-a-reset` | the scripted peer delivers bytes sent before a reset | `Script.AResetLosesTheBytesNotYetRead` |
| `mapped-keyed-separately` | an IPv4-mapped IPv6 address is keyed apart from its IPv4 address | `ClientKey.AnIPv4MappedAddressIsKeyedAsItsIPv4Address` |
| `ipv6-keyed-per-address` | IPv6 is keyed per address instead of per /64 | `ClientKey.IPv6IsKeyedPerSlash64` |
| `cap-table-unbalanced` | the count tree's split does not raise a level, so its depth is unbounded | `CapTable.StaysBalancedAndExactUnderManyKeys` |
| `socket-handed-over-after-use` | the accepting loop starts a read on a socket it hands to another loop, binding it there; a socket it keeps is untouched | `ServerHandOff.TheLeastLoadedLoopTakesTheNextConnection` |
| `cancelled-handoff-socket-left-open` | a hand-off cancelled by its loop's destroy leaves its socket open | `ServerHandOff.ACancelledHandOffClosesItsSocketAndReturnsItsCap` |
| `cancelled-handoff-cap-kept` | a hand-off cancelled by its loop's destroy keeps its client's cap | `ServerHandOff.ACancelledHandOffClosesItsSocketAndReturnsItsCap` |
| `total-cap-unenforced` | the total cap lets one more connection in than it says | `ServerCaps.TheTotalCapRefusesAndTheListenerGoesOn` |
| `listener-stops-on-cap` | a refused connection leaves the listener unarmed | `ServerCaps.TheTotalCapRefusesAndTheListenerGoesOn` |
| `emfile-spins` | out of descriptors, the listener accepts again at once | `ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets` |
| `accept-oom-left-in-backlog` | an accept refused for memory leaves the connection in the backlog, its client answered by nothing | `ServerBackoff.AConnectionWaitingOnMemoryIsResetNotLeftSilent` |
| `pause-timer-oom-closes-listener` | after a memory shed, a pause whose timer cannot be started closes the listener for good | `ServerBackoff.APauseWhoseTimerCannotStartKeepsTheListener` |
| `emfile-timer-oom-spins` | out of descriptors with the pause's timer refused, the listener accepts again at once and spins | `ServerBackoff.ADescriptorShortageWhosePauseCannotBeTimedFailsTheListener` |
| `listener-failed-before-close` | a listener is reported failed before its socket is closed, so a client connecting on the event waits in a backlog nobody accepts | `ServerBackoff.AnAcceptThatCannotStartOnABadSocketFailsTheListener` |
| `refusal-reset-read-as-end` | the tests' refusal helper reads after a send that has already reported the reset, and takes the end of stream it then sees for an orderly close (a loaded machine, where the reset beats the client's text, made this a sporadic failure) | `ServerLimits.AResetBeforeTheClientSendsIsAReset` |
| `shed-takes-one` | one shed takes a single connection, so a backlog is reset one per pause | `ServerBackoff.AShedTakesSixtyFourAtOnceAndResetsEachCounted` |
| `shed-closes-without-reset` | a shed connection is closed without `SO_LINGER`, so its client sees a FIN | the same |
| `shed-counted-after-reset` | a shed connection is counted after its reset | the same |
| `shed-inheritable` | a shed descriptor is accepted without close-on-exec | the same |
| `proxy-from-unlisted-source` | a source list's prefix is compared only to its last whole byte, so a source one bit outside a /9 is taken | `ServerProxy.ASourceOneBitOutsideItsPrefixIsRefused` |
| `prefix-ipv6-takes-mapped` | an IPv6 prefix matches an IPv4 client of a dual-stack listener | `PrefixMatch.AnIPv6PrefixDoesNotMatchAnIPv4Address` |
| `prefix-mapped-not-ipv4` | a prefix of mapped addresses is not the IPv4 prefix it spells | `PrefixMatch.APrefixOfMappedAddressesIsTheIPv4Prefix` |
| `unread-foreign-lock-cleared` | keeping the receive buffer's size lets go of the send buffer's | `ServerUnread.TheSendBuffersOwnSizeIsNotLetGo` |
| `unread-own-size-taken` | an adopted listener's own receive buffer size is let go | `ServerUnread.AnAdoptedListenersOwnSizesAreKept` |
| `listener-closed-twice` | a second close of a listener is taken | `ListenerClose.ASecondCallIsRefused` |
| `listener-close-lost` | a close that did not reach the loop is taken for one that did | `ListenerClose.OneThatCannotBeAskedForIsReported` |
| `listener-fails-open` | a listener closed inside the pause's event fails with its socket open | `ListenerClose.ClosedInsideTheEventOfAPauseThatFails` |
| `listener-close-told-early` | the close asked for is told ahead of the failure it met | `ListenerClose.ClosedInsideTheEventOfAPauseThatFails` |
| `listener-close-told-open` | the close is told of before the socket closes | `ListenerClose.ItsAddressIsFreeAtTheEvent` |
| `prefix-mapped-not-matched` | an IPv4 prefix no longer matches the IPv4-mapped form of its addresses | `PrefixMatch.AnIPv4PrefixMatchesItsAddressesAndTheirMappedForm` |
| `prefix-length-unchecked` | a prefix longer than its family's addresses compares the bytes past them | `PrefixMatch.WhatCannotBeAPrefixMatchesNothing` |
| `conn-local-certificate-not-passed` | the certificate served is answered empty rather than read from the connection | `TlsWrap.TheCertificateServedIsReadFromTheConnection` |
| `conn-client-auth-not-passed` | the client-authentication outcome is answered without asking `tls`, so a client that declined reads as one never asked | `TlsWrap.TheClientAuthenticationOutcomeIsPassedThrough` |
| `conn-renegotiation-only-with-data` | the request is reported only when its read carried data | `TlsRenegotiation.AnAttemptOnItsOwnIsTold` |
| `conn-renegotiation-after-data` | the request is reported after the data of its read | `TlsRenegotiation.ItComesBeforeTheDataOfTheSameRead` |
| `conn-renegotiation-before-open` | a request behind the peer's Finished is reported before `on_open` | `TlsRenegotiation.OneBehindTheFinishedFollowsOnOpen` |
| `conn-renegotiation-told-once` | only the first request of a connection is reported | `TlsRenegotiation.EachReadThatRaisesTheCountTellsOnce` |
| `conn-renegotiation-not-a-clients` | a connection in the client role is not told of a HelloRequest | `TlsRenegotiation.AClientIsToldOfAHelloRequestOnceARead` |
| `conn-renegotiation-told-past-the-cap` | the read that goes past the cap is reported before the connection ends | `TlsRenegotiation.AReadThatAlsoFailsTheConnectionIsNotTold` |
| `proxy-unnamed-client-per-address` | a header naming no client is counted against the proxy's address under the per-address cap | `ServerProxy.HeadersNamingNoClientAreCountedAgainstTheProxy` |
| `proxy-sniffed` | bytes that are not a PROXY header are taken for a client that sent none | `ServerProxy.ANoHeaderConnectionIsRefusedNotGuessed` |
| `timer-leaked-per-connection` | a closed connection's timer is left running, and holds its state until it fires | `ServerTimers.AnEndedConnectionLeavesNoTimer` |
| `proxy-v2-buffer-not-grown` | a version 2 header longer than the read buffer is never given room, and is refused | `ServerProxy.AVersion2HeaderLongerThanTheBufferIsTaken` |
| `adopt-takes-a-non-listener` | an adopted socket is taken whether it listens or not | `ServerAdopt.ANonListenerOrABadConfigurationIsRefusedAndLeftOpen` |
| `adopt-closes-callers-socket` | a listener that cannot start closes the handle the caller passed to adopt, which the caller still owns | `ServerAdopt.ARefusalLeavesTheSocketOpenAndTheCallers` |
| `server-link-idle-untimed` | a server's connection with no deadline has no timer, and nothing ends it with its loop | `ServerStop.ALoopsDestroyEndsAConnectionWithNothingInFlight` |
| `dialed-link-idle-untimed` | the same for a dialed connection | `DialLoop.DestroyingTheLoopEndsAnIdleDialedConnection` |
| `server-timer-loss-releases` | a server's connection that loses its timer is released instead of ended for the loss | `ServerStop.ALoopsDestroyEndsAConnectionWithNothingInFlight` |
| `listener-closed-never-told` | `on_closed` is never called | `ListenerClosed.ToldOnceWhenAStopClosesIt` |
| `listener-closed-not-outstanding` | the server does not count a listener whose `on_closed` is running | `ListenerClosed.ToldOnceWhenAStopClosesIt` |
| `listener-closed-before-handoff` | a connection on its way to a loop does not keep its listener waiting | `ListenerClosed.WaitsForAConnectionNoLoopHasTakenYet` |
| `listener-closed-inside-a-callback` | a connection does not keep its listener waiting until its own callbacks are over | `ListenerClosed.ToldAfterEveryCallbackOfItsConnections` |
| `listener-closed-before-failed-event` | a failed listener is told as closed before it is reported failed | `ListenerClosed.ToldAfterTheListenerFailed` |
| `listener-start-tries-one-loop` | a loop being destroyed refuses a listener's start and no other loop is tried | `ListenerClosed.ListeningAgainFromALoopsDestroyUsesAnotherLoop` |
| `listener-given-after-the-unlock` | `out_listener` is written after the listener may have been told as closed | `ListenerClosed.NotToldBeforeListenHasGivenTheListener` |
| `adopted-handle-closed-after-the-unlock` | the caller's handle is closed after the listener may have been told as closed | `ListenerClosed.NotToldBeforeAdoptHasClosedTheHandle` |
| `listener-close-not-posted` | a listener asked to close goes on accepting | `ListenerClose.ItsConnectionsGoOnAndSoDoTheOtherListeners` |
| `listener-close-resets-an-accept` | a connection accepted as its listener closes is reset | `ListenerClose.AnAcceptThatBeatTheCloseIsServed` |
| `listener-close-kept` | a listener given back stays until the server is destroyed | `ListenerClose.TheAddressCanBeListenedOnAgainAndNothingAccumulates` |
| `listener-close-late-not-told` | one given back after it had closed is not reported | `ListenerClose.FromInsideOnClosedAndAfterAFailure` |
| `listener-close-not-told` | one that closes after it was given back is not reported | `ListenerClose.ItsLoopIsDestroyedFirst` |
| `unsent-unbounded` | what the system holds unsent for an accepted connection is not bounded | `ServerUnsent.WhatTheSystemHoldsForAStoppedReaderIsBounded` |
| `unsent-unbounded-dialed` | the same for a dialed one | `DialLoop.BothEndsBoundWhatTheSystemHoldsUnsent` |
| `unsent-zero-is-none` | a zeroed `max_unsent_bytes` is no bound | `ServerUnsent.WhatTheSystemHoldsForAStoppedReaderIsBounded` |
| `unsent-change-ignored` | a new connection keeps the bound the server was made with | `ServerUnsent.AChangedBoundIsANewConnections` |
| `prefix-length-guessed` | an address with no length is read as one host | `Prefix.RefusesALengthThatIsMissingOrNotOne` |
| `prefix-host-bits-dropped` | bits beyond a prefix's length are dropped | `Prefix.RefusesBitsBeyondTheLength` |
| `prefix-leading-zero` | a number with a leading zero is read as decimal | `Prefix.RefusesALeadingZero` |
| `prefix-mapped-taken` | a prefix of IPv4-mapped addresses is taken, and matches no IPv4 client | `Prefix.RefusesAnIpv4PrefixInAnIpv6Spelling` |
| `address-private-172` | 172.16.0.0/12 is taken for 172.0.0.0/11 | `AddressClass.EveryClassOfIpv4` |
| `address-unspecified-slash-8` | only 0.0.0.0 is unspecified, not its network | `AddressClass.EveryClassOfIpv4` |
| `address-metadata-unnamed` | the commonest metadata address is not named | `AddressClass.ACloudMetadataAddressIsNeitherLinkLocalNorPrivate` |
| `address-metadata-is-link-local` | allowing link-local addresses allows the metadata service | `AddressClass.ACloudMetadataAddressIsNeitherLinkLocalNorPrivate` |
| `address-v6-link-local-wide` | fe80::/10 is taken for fe80::/9 | `AddressClass.EveryClassOfIpv6` |
| `address-prefix-rest-ignored` | the bits of a prefix past its last whole octet are not compared | `AddressClass.EveryClassOfIpv6` |
| `address-srv6-public` | 5f00::/16 is public | `AddressClass.EveryClassOfIpv6` |
| `address-protocol-block-public` | the unassigned rest of 2001::/23 is public | `AddressClass.EveryClassOfIpv6` |
| `address-widest-block-decides` | the widest block that holds an address decides, not the narrowest | `AddressClass.EveryClassOfIpv6` |
| `address-mapped-unwrapped` | an IPv4-mapped address is not judged as the address it carries | `AddressClass.AnAddressInsideAnotherIsJudgedAsTheOneItCarries` |
| `address-nat64-unwrapped` | every NAT64 address is public | `AddressClass.AnAddressInsideAnotherIsJudgedAsTheOneItCarries` |
| `address-6to4-unwrapped` | every 6to4 address is public | `AddressClass.AnAddressInsideAnotherIsJudgedAsTheOneItCarries` |
| `address-rule-null-allows` | no rule allows everything | `AddressRule.AZeroRuleAllowsOnlyAPublicAddress` |
| `address-rule-one-bit-allows-all` | a rule that allows one class allows them all | `AddressRule.EachBitAllowsItsOwnClassOnly` |
| `dial-rule-literal-unjudged` | a literal is dialed whatever the dial's own rule says | `DialRule.AnAddressThatIsNotLookedUpIsJudgedToo` |
| `dial-rule-name-unjudged` | a name's answers are not held to the dial's own rule | `DialRule.ANameWithOneAddressItRefusesIsRefusedWhole` |
| `dial-rule-refusal-unnamed` | a refusal reads as a name that was not found | `ResolverJudged.AZeroRuleRefusesLoopback` |
| `session-of-old-settings` | a session made under other settings resumes, with their trust | `TlsSession.OneOfOtherSettingsIsPassedOver` |
| `session-contexts-unnumbered` | a session outlives a swap of its endpoint's settings | `TlsSession.OneOfOtherSettingsIsPassedOver` |
| `session-ticket-twice` | a TLS 1.3 ticket is offered by every connection given it | `TlsSession.ATls13OneIsOfferedOnce` |
| `session-tls12-spent` | a TLS 1.2 session is spent by its first use | `TlsSession.ATls12OneServesAgain` |
| `session-not-offered` | a dial forgets the session it was given | `TlsSession.OneIsResumed` |
| `session-not-held` | a dial does not hold the session it was given | `TlsSession.ADialHoldsTheOneItIsGiven` |
| `session-after-data` | a session is told after the data it came before | `TlsSession.OneThatComesWithDataIsToldFirst` |
| `session-without-tls` | a session for a dial without TLS is taken and forgotten | `TlsSession.OneThatHasNoPlaceIsRefused` |
| `peer-alert-is-ours` | the alert the peer sent is told as the one this end did | `TlsEnd.ThePeersAlertIsTold` |
| `judged-address-unchecked` | the addresses of a name are not judged | `ResolverJudged.AZeroRuleRefusesLoopback` |
| `judged-first-address-only` | only the first address of a name is judged | `ResolverJudged.AMixedNameIsRefusedWhole` |
| `judged-one-family` | only one family is judged | `ResolverJudged.AnAddressInTheOtherFamilyRefusesTheNameToo` |
| `judged-last-part-decides` | a later part of an answer clears the refusal of an earlier one | `ResolverJudged.AMixedNameIsRefusedWhole` |
| `judged-unkept-unjudged` | an address there is no memory to keep is not judged | `ResolverJudged.ARefusedAddressIsRefusedWithoutMemoryToKeepIt` |
| `judged-after-memory-unjudged` | what comes after memory ran out is not judged | `ResolverJudged.WhatComesAfterMemoryRanOutIsJudgedToo` |
| `judged-cancel-kept` | a canceled dial leaves its lookup in the inner resolver | `ResolverJudged.ACanceledDialWithdrawsTheInnerLookup` |
| `tls-failure-closes-at-once` | the socket closes as TLS fails, over what the peer has in flight | `ServerTlsFailure.APeerWithOctetsInFlightReadsWhy` |
| `tls-failure-rest-dropped` | an alert that waits for a write in flight is dropped | `ServerTlsFailure.APeerWithOctetsInFlightReadsWhy` |
| `tls-failure-told-for-good` | a peer that does not close after a TLS failure keeps its socket | `ServerTlsFailure.TellingIsBoundedInTime` |
| `tls-failure-reads-on` | what is discarded after a TLS failure has no bound but the time | `ServerTlsFailure.TellingIsBoundedInOctets` |
| `tls-failure-keeps-pressed-memory` | a socket that tells of a TLS failure holds on under a pressed budget | `ServerTlsFailure.TellingGivesWayToAPressedBudget` |
| `tls-failure-keeps-its-address-out` | such sockets fill their address's cap | `ServerTlsFailure.ABrokenClientKeepsNoOtherOfItsAddressOut` |
| `tls-failure-fills-the-server` | such sockets fill the server | `ServerTlsFailure.ABrokenClientDoesNotFillTheServer` |
| `tls-failure-presses-the-budget` | what such sockets hold presses the budget | `Budget.WhatLingersDoesNotPressIt` |
| `tls-failure-evicted-not-closed` | one whose place was taken keeps its socket | `ServerTlsFailure.ANewConnectionTakesItsPlace` |
| `tls-failure-memory-unbounded` | what they hold together has no bound | `ServerTlsFailure.TellingIsBoundedInMemory` |
| `tls-failure-number-unbounded` | their number has no bound | `ServerTlsFailure.TellingIsBoundedInNumber` |
| `tls-failure-outlasts-a-stop` | a stop waits for a socket that tells of a TLS failure | `ServerTlsFailure.AStopCutsTellingShort` |
| `tls-failure-told-while-stopping` | a TLS failure while the server stops holds the stop up | `ServerTlsFailure.AStoppingServerTellsNoOne` |
| `tls-failure-dialed-unbudgeted` | a dialed socket that tells of a TLS failure holds on under a pressed budget | `DialedTlsFailure.TellingGivesWayToAPressedBudget` |
| `tls-failure-told-to-who-said-it` | a peer whose own alert ended the connection keeps its socket | `ServerTlsFailure.APeerThatFailedTlsItselfIsToldNothing` |
| `tls-failure-dialed-not-told` | a dialed connection's socket closes as TLS fails | `DialedTlsFailure.APeerWithOctetsInFlightReadsWhy` |
| `unread-unbounded` | the size of the receive buffer is not looked at after a read | `ServerUnread.WhatTheSystemHoldsForAPausedUploadIsBounded` |
| `unread-size-not-kept` | a size near the bound is not kept, and the system goes on from it | `ServerUnread.ASizeNearTheBoundIsKept` |
| `unread-stopped-not-kept` | the buffer of a connection that nobody reads is left for the system to enlarge | `ServerUnread.TheSizeIsKeptWhileNothingReads` |
| `unread-kept-for-good` | its size is still kept when the connection reads again | `ServerUnread.TheSizeIsKeptWhileNothingReads` |
| `unread-zero-is-none` | a zeroed `max_unread_bytes` is no bound | `ServerUnread.WhatTheSystemHoldsForAPausedUploadIsBounded` |
| `unread-start-unbounded` | a bound under the size a buffer starts with waits for a first read | `ServerUnread.ASmallBoundHoldsFromTheStart` |
| `unread-unbounded-dialed` | a dialed connection has no bound | `DialLoop.ADialedConnectionBoundsWhatTheSystemHoldsUnread` |
| `unread-change-ignored` | a new connection keeps the bound the server was made with | `ServerUnread.AChangedBoundIsANewConnections` |
| `loop-detached-from-on-closed` | a loop is detached, and freed, from inside `on_closed` in the middle of its destroy | `ListenerClosed.ALoopIsNotDetachedFromInsideIt` |
| `on-closed-not-marked` | the same, for a listener told as closed by its last connection | `ListenerClosed.ALoopIsNotDetachedFromInsideItAfterAConnection` |
| `loop-read-after-on-stopped` | a drained loop is read after `on_stopped`, which may have detached it | `ListenerClosed.ALoopDetachedFromOnStoppedIsNotUsedAfter` |
| `loop-freed-uncounted` | a detached loop is no longer counted before its memory is given back, so a destroy may run in between | `ServerLoops.ADetachedLoopIsCountedUntilItIsFreed` |
| `post-tries-one-loop` | `gnio_server_post` stops at the first loop, though it has been destroyed | `ServerLoops.APostGoesToALoopThatTakesIt` |
| `post-refusal-untold` | an operation no loop took is reported as posted | `ServerLoops.APostGoesToALoopThatTakesIt` |
| `stop-waits-on-connection` | the drain time passes and no connection is ended | `ServerStop.TheDrainTimeEndsEveryConnection` |
| `drain-time-ignored` | the drain timer is started at 0 ms, so a stop ends every connection at once | `ServerStop.ADrainStillServesAndEndsAtItsTime` |
| `handoff-after-stop-taken` | a hand-off reaching its loop after the stop is taken and served | `ServerHandOff.AHandOffArrivingAfterTheStopIsRefused` |
| `accept-backoff-no-pause` | the backoff timer is 0 ms: a failing accept is retried at once | `ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets` |
| `accept-backoff-never-resets` | a taken connection does not reset the pause | `ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets` |
| `accept-backoff-no-ceiling` | the pause doubles past 1 s | `ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets` |
| `accept-start-failure-uncounted` | an accept that cannot start is not counted | `ServerBackoff.AnAcceptThatCannotStartIsCountedAndPausedOn` |
| `fatal-accept-error-backs-off` | `EFAULT` pauses instead of closing the listener | `ServerAcceptErrors.EachErrorIsClassifiedAsListed` |
| `accept-aborted-pauses` | a connection aborted before its accept pauses the listener | `ServerAcceptErrors.AConnectionAbortedBeforeItsAcceptDelaysNobody` |
| `accept-aborted-closes-the-listener` | the same closes the listener | the same |
| `accept-not-connected-pauses` | `WSAENOTCONN` from an accept pauses the listener | `ServerAcceptErrors.EachErrorIsClassifiedAsListed` |
| `accept-taken-listener-backs-off` | a listener tied to another completion port is paused on for ever and never reported | the same |
| `unknown-accept-error-retried` | an unlisted accept error is retried at once | `ServerAcceptErrors.EachErrorIsClassifiedAsListed` |
| `drain-timer-failure-unbounded` | a drain timer that cannot start leaves the open connections to run, and the stop never finishes | `ServerStop.StopFinishesWhenItsDrainTimerCannotStart` |
| `inherited-pid-unchecked` | variables a parent left set are taken as this process's | `Inherited.MeantForAnotherProcessIsNone` |
| `inherited-read-before-pid` | the count is read before the process ID, so another process's malformed variables are reported as this one's | `Inherited.MeantForAnotherProcessIsNoneEvenWhenMalformed` |
| `inherited-pidfd-error-passes` | any failure to make a pidfd is taken for a system without them, and the check passes on the PID alone | `Inherited.APidfdThatCannotBeMadeIsAnError` |
| `inherited-count-unbounded` | the count is not bounded by the descriptors the process may hold | `Inherited.ACountPastTheDescriptorLimitIsRefused` |
| `inherited-changed-before-checked` | descriptors are changed as they are checked, and a later one not open leaves the earlier ones changed | `Inherited.ADescriptorNotOpenChangesNone` |
| `inherited-left-inheritable` | inherited descriptors are not set close-on-exec | `Inherited.DescriptorsAreFoundNamedAndCloseOnExec` |
| `fuzz-output-bound` | as `write-past-output-bound` | `fuzz_net_stream`: output bound |
| `fuzz-write-after-end` | a write after the end is accepted | `fuzz_net_stream`: use after close |
| `fuzz-callback-after-end` | the end is reported again by a later call | `fuzz_net_stream`: use after close |
| `fuzz-output-buffer-oversized` | the output buffer grows past the bound though the bytes queued do not | `fuzz_net_stream`: output bound |
| `fuzz-budget-unchecked` | the budget never refuses | `fuzz_net_stream`: budget exceeded |
| `fuzz-hold-buffer-leaked` | the read buffer is dropped, not freed, at the end | `fuzz_net_stream`: allocation not freed |
| `fuzz-proxy-guessed` | bytes that are no PROXY header wait for more instead of being refused, so a connection without one would be taken | `fuzz_net_proxy`: guessed |
| `fuzz-proxy-line-unbounded` | a version 1 line is searched for its CRLF past 107 bytes | `fuzz_net_proxy`: decision changed |
| `fuzz-proxy-checksum-unchecked` | a wrong checksum is accepted | `fuzz_net_proxy`: checksum not checked |
| `fuzz-proxy-field-overrun` | a field may run up to three bytes past the header | `fuzz_net_proxy`: field overrun |
| `fuzz-proxy-unique-id-unbounded` | a unique ID of 129 bytes is accepted | `fuzz_net_proxy`: field overrun |
| `fuzz-proxy-undefined-family` | a version 2 family nibble the specification does not define is accepted | `fuzz_net_proxy`: unknown family accepted |
| `fuzz-proxy-length-short` | a version 2 header's length is reported one byte short | `fuzz_net_proxy`: not reparsed |
| `fuzz-proxy-line-never-refused` | a version 1 line with no CRLF in 107 bytes waits for ever | `fuzz_net_proxy`: line unbounded |
| `fuzz-proxy-checksum-little-endian` | the checksum is read least significant byte first, so every header a real sender wrote with one is refused | `fuzz_net_proxy`: refused when valid |
| `fuzz-proxy-refuses-everything` | every header is refused, which no invariant that only judges accepted headers can see | `fuzz_net_proxy`: refused when valid |
| `proxy-v1-protocol-at-crlf` | a version 1 protocol name is checked only once its line ends | `ProxyV1.ALineIsRefusedAtTheFirstByteNoLineCouldHave` |
| `proxy-v1-fields-at-their-end` | a version 1 address or port is checked only once whole | `ProxyV1.ALineIsRefusedAtTheFirstByteNoLineCouldHave` |
| `proxy-checksum-only-with-addresses` | a checksum after a `LOCAL` or `UNSPEC`-transport header's block goes unread | `ProxyV2.ChecksTheChecksumWhenNoAddressesAreTaken` |
| `pressure-not-refused` | a pressed budget does not stop the listener | `ServerLimits.APressedBudgetRefusesNewConnectionsAndServesOpenOnes` |
| `pressure-share-truncated` | the pressure share is truncated, so a budget less than a byte short reads as pressed | `Budget.PressureIsReachedAtTheShareRoundedUp` |
| `pressure-product-overflows` | the share is one product, which wraps for a large limit | `Budget.PressureIsComputedWithoutOverflow` |
| `pressure-range-unchecked` | the budget takes a share of 0 or past 1000 | `Budget.PressureOutsideOneToAThousandIsRefused` |
| `pressure-limit-unvalidated` | the server takes a share past 1000 in its limits | `ServerLimits.APressureShareOverAThousandIsRefused` |
| `pressure-zero-not-default` | a zero share is refused instead of selecting 875 | `ServerLimits.AZeroPressureShareSelectsTheDefault` |
| `destroy-frees-before-refusing` | destroy frees the server's own blocks, then finds the budget held elsewhere and refuses: a second destroy frees them again | `ServerTls.ADestroyRefusedForItsBudgetLeavesTheServerWhole` |
| `loop-cutil-wrong-loop` | the cutil loop handed back is the first loop's, whichever was asked | `ServerLoops.TheCutilLoopOfARunThreadsLoopRunsWorkOnItsThread` |
| `outstanding-counts-connections-only` | the outstanding count leaves out listeners and loops | `ServerDestroy.OutstandingIsTheCountDestroyRefusesWith` |
| `proxy-unspec-family-discards` | an `UNSPEC` family's bytes that are not fields are discarded, so a family byte changed to `UNSPEC` hides the checksum that would refuse it | `ProxyV2.AChangedCommandFamilyOrLengthBitIsNeverTaken` |
| `upgrade-carries-plaintext` | bytes after STARTTLS go on to the handshake | `TlsUpgrade.PlaintextAfterTheCommandIsRefusedAndTheConnectionEnds` |
| `upgrade-ignores-held` | bytes held while paused do not refuse the upgrade | `TlsUpgrade.HeldBytesRefuseTheUpgrade` |
| `upgrade-twice` | a second start on a connection in TLS is taken | `TlsUpgrade.SecondUpgradeIsRefused` |
| `write-before-handshake` | plaintext is taken before the handshake completes | `TlsWrap.WriteBeforeTheHandshakeIsRefused` |
| `partial-feed-dropped` | ciphertext `tls` took only in part is dropped past what it took | `TlsWrap.CiphertextTlsCannotTakeWaitsForThePausedProtocol` |
| `admission-ignores-queued-plaintext` | over TLS the admission check leaves out plaintext still queued in the connection | `TlsWrap.SmallWritesFillTheBoundWithTheirBytes` |
| `tls-before-upgrade-reply` | `tls` output is sent ahead of plaintext still queued from before the upgrade | `TlsUpgrade.TheReplyGoesOutWholeBeforeTheFirstTlsByte` |
| `no-feed-while-suspended` | nothing is fed to `tls` while its handshake is suspended | `TlsSuspension.BytesKeepBeingFedWhileSuspended` |
| `tls-state-uncharged` | a context is made on the default allocator, so no TLS state is charged | `TlsEndpoint.TlsStateIsChargedToTheEndpointsAllocator` |
| `fetcher-not-copied` | the endpoint keeps the caller's fetcher pointer, so a later rotation reads the caller's struct | `TlsSettings.TheFetcherIsCopiedForLaterContexts` |
| `server-handshake-deadline-shortened` | the server hands its connections a hundredth of its handshake time | `ServerTls.TheHandshakeMustCompleteInTheServersTime` |
| `responders-not-passed` | the settings' responders ref never reaches the context, so an answer signed by a locally trusted responder is from an unknown signer | `TlsSuspension.ALocallyTrustedResponderDecidesTheCheck` |
| `rotation-keyring-unwiped` | the keyring a rotation builds is freed without being wiped | `TicketRotation.TheKeyringBuiltIsWipedBeforeItIsFreed` |
| `stop-skips-suspended` | a handshake suspended on a fetch is not counted as handshaking, so a stop tells the protocol and waits rather than ending it | `ServerTls.AStopEndsASuspendedHandshakeAtOnce` |
| `count-leak-io`, `count-leak-stopped` | the handshake count is not given back on an end for an I/O error, or for a stop (the other ends are the `handshake-count-leak-on-*` rows below) | `TlsHandshake.CountReturnsOnIoError`, `ServerTls.AStopEndsAHandshakeAtOnce` |
| `nist-touches-other-field` | the NIST preset changes a field it does not own | `TlsSettings.NistPresetHasNoChaChaAndNoX25519` |
| `staged-close-no-close-notify` | a staged close sends no close_notify before its FIN | `TlsWrap.StagedCloseOverTlsSendsCloseNotifyThenFin` |
| `shutdown-during-suspension-not-deferred` | a shutdown during a suspension is attempted before the handshake completes | `TlsSuspension.AShutdownDuringTheSuspensionIsSentAfterTheHandshake` |
| `seal-each-write` | each write is sealed at once, so small writes to a slow peer each cost the bound a record's framing | `TlsWrap.SmallWritesFillTheBoundWithTheirBytes` |
| `write-before-handshake-invalid` | a write during the handshake is refused as invalid, not declined for now | `TlsWrap.WriteBeforeTheHandshakeIsRefused` |
| `drain-during-handshake` | `on_drain` comes during a STARTTLS handshake, where nothing can be written | `TlsUpgrade.OnDrainWaitsForTheHandshake` |
| `staged-close-lingers-through-handshake` | a staged close during the handshake waits for the handshake deadline, holding the count | `TlsHandshake.AStagedCloseDuringTheHandshakeEndsAtOnce` |
| `truncated-close-sends-notify` | a truncated close sends close_notify after all | `TlsTruncatedClose.EveryByteArrivesAndNoCloseNotifyFollows` |
| `truncated-close-drops-output` | a truncated close discards what is not yet sent | the same |
| `truncated-close-no-fin` | over TLS the FIN waits for a close_notify that never comes | the same |
| `truncated-close-unbounded` | the sending has no bound of its own | `TruncatedClose.APeerThatDoesNotReadIsLetGoAtTheBound` |
| `truncated-close-bound-after-fin` | the sending's bound goes on past the FIN | `TruncatedClose.TheSendingsBoundEndsAtTheFin` |
| `truncated-close-after-shutdown` | a stream declared complete can still be "truncated" | `TruncatedClose.IsRefusedOnceTheStreamIsDeclaredComplete` |
| `staged-close-handshake-abortive` | a staged close during the handshake resets rather than closing with a FIN | `TlsHandshake.AStagedCloseDuringTheHandshakeEndsAtOnce` |
| `no-close-notify` | the shutdown sends its FIN without a close_notify | `TlsWrap.ShutdownSendsCloseNotifyBeforeFin` |
| `close-notify-before-the-data` | the close_notify is queued before every plaintext byte is sealed | `TlsWrap.CloseNotifyComesAfterAFullOutput` |
| `eof-with-plaintext-unread` | `tls` is told of the peer's end before its plaintext is read out | `TlsWrap.PeerEofDeliversEveryPlaintextByteFirst` |
| `truncation-as-eof` | a stream without a close_notify is reported as a clean end | `TlsWrap.TruncatedStreamEndsWithoutReadEof` |
| `truncated-reply-dropped` | nothing is sealed once the stream is known to be truncated, so a reply to bytes read after that is dropped | `TlsWrap.AReplyToTheLastBytesOfATruncatedStreamIsSent` |
| `truncated-ends-before-reply-sent` | a truncated stream ends once its bytes are delivered, with the reply still waiting | `TlsWrap.ATruncatedStreamEndsOnlyOnceTheReplyIsSent` |
| `tls-stalled-by-backpressure` | the transport is read only while the protocol reads, the handshake too | `TlsWrap.HandshakeCompletesWhileTheProtocolIsPaused` |
| `oom-ends-tls-failed` | `tls` running out of memory ends the connection as a TLS failure | `TlsHandshake.CountReturnsOnOom` |
| `tls-flush-failure-ignored` | a flush `tls` failed is passed over, and the connection waits for its deadline | `TlsHandshake.AnyOneAllocationFailingEndsTheConnection` |
| `deadline-skips-suspension` | the handshake deadline waits while a fetch is open | `TlsHandshake.DeadlineCoversASuspension` |
| `deadline-rearm-now-fires-inline` | a deadline already passed fires inside the call that armed it | `TlsHandshake.DeadlineArmedForNowFiresAtTheNextCall` |
| `handshake-cap-not-enforced` | the per-loop count's refusal is not heeded | `TlsHandshake.PastTheLoopCapEndsAtOnce` |
| `handshake-count-leak-on-completion`, `-failure`, `-deadline`, `-peer-close`, `-reset`, `-close`, `-oom` | the count is not given back on that path | `TlsHandshake.CountReturnsOn<Path>` |
| `eof-while-suspended` | a peer EOF during a fetch tells `tls`, which forbids it then | `TlsSuspension.PeerEofEndsWithoutStreamEof` |
| `feeding-stopped-while-suspended` | nothing is read while a fetch is open | `TlsSuspension.BytesKeepBeingFedWhileSuspended` |
| `resume-unsuspended` | a resume with nothing suspended goes on to `tls`; its own refusal shadows this guard, so the plant removes both | `TlsSuspension.ResumeWithoutSuspensionIsRefused` |
| `fetcher-cancel-twice` | the fetcher is told to cancel at the end and again at the destroy | `TlsSuspension.FetcherCancelRunsOnce` |
| `oom-want-hangs` | the scripted fetcher leaves a want open after `tls` ran out of memory (the scripted fetcher is part of the library, `script.h`, so this is a plant on the library) | `TlsSuspension.AnOomAnswerIsMarkedUnavailableAndTheHandshakeResumes` |
| `alpn-by-hand-accepted` | ALPN set in the configuration is taken | `TlsSettings.AlpnSetByHandIsRefused` |
| `sni-fields-by-hand-accepted` | `tls`'s own server-name fields set in the configuration are taken | `TlsSettings.TlsOwnSniFieldsAreRefused` |
| `strict-unnamed-accepted` | strict ON with no named identity is taken | `TlsSettings.StrictWithNoNamedIdentityIsRefused` |
| `auto-unnamed-turns-strict-on` | AUTO turns strict on with no named identity, refusing every name | `TlsSettings.AutoWithUnnamedIdentityServesEveryName` |
| `strict-sni-default-off` | AUTO turns strict off when an identity has a name | `TlsSettings.StrictSniIsOnByDefault` |
| `nist-with-chacha` | the preset lists ChaCha20-Poly1305 | `TlsSettings.NistPresetHasNoChaChaAndNoX25519` |
| `nist-tls12-list-without-tls12` | the preset sets a TLS 1.2 list on a context without TLS 1.2 | `TlsSettings.NistPresetHasNoChaChaAndNoX25519` |
| `nist-tls12-not-completed` | the preset applied before TLS 1.2 was enabled leaves tls's default TLS 1.2 list, ChaCha20 among it | `TlsSettings.NistPresetHoldsOverTls12InEitherOrder` |
| `nist-tls12-list-kept` | the preset applied before TLS 1.2 was disabled keeps a TLS 1.2 list tls refuses | `TlsSettings.NistPresetThenTls12DisabledIsServed` |
| `nist-excluded-suite-served` | a TLS 1.2 list naming a suite the preset excludes is served | `TlsSettings.NistPresetWithAChaChaTls12ListIsRefused` |
| `fetch-without-fetcher` | settings that fetch with no fetcher are taken | `TlsSettings.FetchWithoutFetcherIsRefused` |
| `swap-replaces-store` | a store named by a swap's configuration is taken | `TlsEndpoint.SwapNamingAStoreIsRefused` |
| `stores-lost-on-swap` | contexts after the first are built without the endpoint's stores | `TlsEndpoint.StoresAreTheSameAcrossSwaps` |
| `revocation-store-in-every-context` | the revocation store goes into a context that checks no client | `TlsEndpoint.StoresAreTheSameAcrossSwaps` |
| `old-context-freed-early` | a swap frees the old context under its connections, which then read it as garbage through an allocator that overwrites each block it frees (in a child process, so a crash is the test's failure) | `TlsEndpoint.OldContextsServeThroughAPoisoningAllocator` |
| `old-context-freed-early-count` | the same defect, seen in the count of live contexts | `TlsEndpoint.OldContextLivesUntilItsLastConnectionEnds` |
| `destroy-ignores-references` | the endpoint is destroyed while a connection holds a context | `TlsEndpoint.DestroyIsRefusedWhileAConnectionHoldsAContext` |
| `context-uncounted-while-freed` | a context released for the last time stops counting before it is freed, so the endpoint can be destroyed under a running release callback | `TlsEndpoint.DestroyIsRefusedUntilAContextHasBeenFreed` |
| `ref-released-twice` | a ref's release callback runs at every release, not the last | `TlsRef.ReleaseCallbackRunsOnceAtTheLastRelease` |
| `ref-release-past-zero` | the owner can release its reference twice | `TlsRef.ReleasePastZeroIsRefused` |
| `overlap-ticket-refused` | a rotation drops every old key | `TicketRotation.OldTicketOpensInsideTheOverlap` |
| `expired-key-kept` | a rotation keeps keys past their `not_after` | `TicketRotation.ExpiredKeyIsDroppedAndWiped` |
| `expired-key-not-wiped` | a dropped key's bytes stay in the endpoint | `TicketRotation.ExpiredKeyIsDroppedAndWiped` |
| `rotation-past-max` | a ninth key pushes the oldest out instead of being refused | `TicketRotation.PastEightKeysIsRefusedAndChangesNothing` |
| `refused-handshake-not-counted` | the per-loop count's refusal is not counted | `ServerCaps.TheHandshakeCountIsCappedPerLoop` |
| `listener-endpoint-not-held` | a listener does not hold its endpoint, which can be destroyed under it | `ServerTls.AListenerServesTlsFromTheStart` |
| `listener-holds-endpoint-past-close` | a closed listener keeps holding its endpoint, which then cannot go before the server | `ServerTls.AStoppedServersEndpointCanGoFirst` |
| `link-not-holding-endpoint` | a connection does not hold the endpoint it was accepted for | `ServerTls.AStoppedServersEndpointCanGoFirst` |
| `stop-tells-a-handshaking-protocol` | a stop asks a protocol that has not opened to finish | `ServerTls.AStopEndsAHandshakeAtOnce` |
| `fuzz-tls-plaintext-early` | a read before the handshake is delivered as plaintext | `fuzz_net_tls`: plaintext before the handshake |
| `fuzz-tls-end-twice` | the end of a TLS connection is reported twice | `fuzz_net_tls`: end once |
| `fuzz-tls-count-leak` | the handshake count is never given back | `fuzz_net_tls`: handshake count |
| `fuzz-tls-context-leak` | a connection's context reference is never released | `fuzz_net_tls`: context released |
| `fuzz-tls-forbidden-call` | as `eof-while-suspended` | `fuzz_net_tls`: forbidden call while suspended |
| `fuzz-tls-output-bound` | a write is admitted against the plaintext alone | `fuzz_net_tls`: output bound |
| `accessor-peer-chain-invalid` | the peer chain accessor answers nothing | `TlsSuspension.AnAnsweredFetchCompletesTheHandshake` |
| `accessor-revocation-empty` | the revocation report accessor answers nothing | `TlsSuspension.AnAnsweredFetchCompletesTheHandshake` |
| `accessor-alert-zero` | the alert accessor answers nothing | `TlsSuspension.AnUnavailableFetchRefusesUnderHardMode` |
| `rotation-keeps-key-at-not-after` | a ticket key at its `not_after` second is kept at a rotation | `TicketRotation.TheBoundariesAreTheRotationsSecond` |
| `rotation-cut-from-not-before` | older ticket keys are cut from the new key's `not_before`, not the rotation's time | `TicketRotation.TheBoundariesAreTheRotationsSecond` |
| `trust-by-hand-accepted` | a trust store set by hand, which the endpoint would not hold, is taken | `TlsSettings.BorrowedObjectsSetByHandAreRefused` |
| `responders-by-hand-accepted` | local responders set by hand are taken | `TlsSettings.BorrowedObjectsSetByHandAreRefused` |
| `pressure-not-set-at-create` | the configured pressure share never reaches the budget | `ServerLimits.ThePressureShareIsTheBudgets` |
| `pressure-not-changed-by-set-limits` | a changed pressure share never reaches the budget | `ServerLimits.ThePressureShareIsTheBudgets` |
| `counter-without-atomic` | a count is added to without the atomic | `check-counters` |
| `counter-misaligned` | a count loses the alignment the atomics need on a 32-bit host | `check-counters` |
| `counter-changed-plainly` | a count is changed outside its functions | `check-counters` |
| `counter-changed-by-memcpy` | a count is changed through its memory | `check-counters` |
| `end-hook-twice` | the end hook is called twice for one connection | `EndHook.CalledOncePerConnection` |
| `conn-age-running-after-end` | the age goes on counting while the end is told | `EndHook.TheAccessorsSayWhatTheReportSays` |
| `conn-bytes-nothing-over-tls` | the byte accessor answers nothing for a TLS connection | `EndHook.TheAccessorsSayWhatTheReportSaysOverTls` |
| `reconfigure-applies-half` | a change refused for its timeouts has applied its limits | `ServerReconfigure.AppliesBothOrNeither` |
| `reconfigure-timeouts-unlocked` | the timeouts are written without the server's lock | `ServerReconfigure.IsAppliedUnderTheServersLock` |
| `reconfigure-in-two-steps` | the timeouts change in a second hold of the lock | `ServerReconfigure.NoAcceptSeesPartOfAChange` |
| `reconfigure-budget-outside-the-lock` | the budget's limit changes outside the lock its limits change under | `ServerReconfigure.NoAcceptSeesPartOfAChange` |
| `limits-read-unlocked` | the limits in force are copied out without the lock | `ServerReconfigure.WhatIsInForceIsReadWhole` |
| `timeouts-read-unlocked` | the timeouts in force are copied out without the lock | `ServerReconfigure.WhatIsInForceIsReadWhole` |
| `set-no-limits-taken` | setting no limits is taken for a change of nothing | `ServerReconfigure.SettingNoLimitsIsRefused` |
| `accept-in-two-holds` | an accept reads the limits in one hold of the lock and takes the application's settings in another | `ServerReconfigure.AConnectionTakesOneChangeWhole` |
| `handshake-time-read-late` | a connection whose TLS follows its PROXY header takes the handshake time in force then | `ServerReconfigure.AWaitingConnectionKeepsItsHandshakeTime` |
| `settings-read-late` | `on_accept` is told the settings in force when it is called | `ServerReconfigure.AConnectionIsToldTheSettingsItWasAcceptedUnder` |
| `settings-named-after-accept` | a connection goes on naming settings that may be gone | `ServerReconfigure.AConnectionIsToldTheSettingsItWasAcceptedUnder` |
| `settings-kept-by-a-refused-link` | a connection that ends unasked never lets go of its settings | `ServerReconfigure.AConnectionIsToldTheSettingsItWasAcceptedUnder` |
| `settings-refused-half-applied` | a change refused for memory has applied its limits | `ServerReconfigure.SettingsThatCannotBeHeldChangeNothing` |
| `conn-age-before-start` | a connection not started has an age | `EndHook.TheAccessorsSayWhatTheReportSays` |
| `open-connection-takes-new-proxy-time` | an open connection is held to the PROXY time in force now | `ServerReconfigure.AnOpenConnectionKeepsItsProxyHeaderTime` |
| `dial-own-time-ignored` | a dial's own time is not used | `DialEngine.ADialsOwnTimeReplacesTheDialers` |
| `end-hook-gets-server-name` | the report carries the name the client asked for | `Observability.NoSentinelReachesAHookOrCounter` |
| `handshake-timeout-counted-as-failure` | a handshake the deadline ended counts as one that failed | `EndHook.CountsAHandshakeThatTimedOut` |
| `bytes-out-not-counted` | what the transport took is not counted | `EndHook.CalledOncePerConnection` |
| `timeout-close-not-reported` | a close inside `on_timeout` is not reported as a timeout | `EndHook.ACloseInsideOnTimeoutIsATimeout` |
| `server-end-hook-not-passed` | a server does not give its connections its end hook | `Server.TheEndHookAndTheCountsSeeEachConnection` |
| `losers-left-open` | the winner leaves the other attempts running | `DialEngine.WinnerCancelsAndClosesEveryOtherAttempt` |
| `ipv4-first-when-ipv6-answered-first` | the families alternate starting with IPv4 | `DialEngine.AaaaFirstStartsWithIpv6` |
| `wait-for-both-families` | attempts wait for the A answer | `DialEngine.AaaaAloneStartsWithoutWaitingForA` |
| `no-stagger` | the next attempt starts as soon as the 10 ms floor allows | `DialEngine.AttemptsAreStaggeredByTheConnectionAttemptDelay` |
| `deadline-reset-per-attempt` | the deadline is armed anew at each attempt | `DialEngine.DeadlineIsOneForTheWholeDial` |
| `resolver-reentrancy-recursing` | a resolver may dial by name on the dialer it serves | `Reentrancy.ResolverDialingByNameGetsInvalid` |
| `lookup-cap-not-enforced` | lookups are started past the cap | `Reentrancy.AsyncRecursionEndsAtTheLookupCap` |
| `resolution-delay-skipped` | an A answer that came first starts IPv4 at once | `DialEngine.AFirstWaitsTheResolutionDelay` |
| `late-aaaa-dropped` | addresses that arrive after the attempts began are dropped | `DialEngine.LateAnswerIsSortedIntoTheUntriedList` |
| `stagger-under-10ms` | an attempt starts within 10 ms of the last | `DialEngine.NoAttemptStartsWithinTenMilliseconds` |
| `failure-waits-full-delay` | a failure does not bring the next attempt forward | `DialEngine.FailureStartsTheNextAttemptAtOnce` |
| `lookups-left-on-win` | pending lookups go on after the win | `DialEngine.WinCancelsPendingLookups` |
| `sources-not-asked` | the addresses are ordered without their sources | `DialEngine.TheSourcesDecideTheOrder` |
| `literal-sent-to-resolver` | an IP literal is looked up | `DialName.LiteralSkipsTheResolver` |
| `non-ascii-name-looked-up` | a byte at or above 0x80 reaches the resolver | `DialName.NonAsciiNameIsRefusedBeforeAnyLookup` |
| `name-length-unchecked` | a name longer than DNS allows is taken | `DialName.NameLengthIsBounded` |
| `tls-address-no-host` | a TLS dial by address needs no name to verify | `DialAddress.TlsWithoutHostIsRefused` |
| `attempt-delay-unbounded` | the attempt delay has no lower bound | `DialerConfig.AttemptDelayIsBounded` |
| `family-count-zero` | a first family count of 0 is taken | `DialerConfig.FirstFamilyCountIsAtLeastOne` |
| `destroy-ignores-remnants` | a dialer is destroyed while a canceled attempt is completing | `Dialer.DestroyIsRefusedWhileALoserIsClosing` |
| `destroy-in-outcome` | a dialer is destroyed from inside the outcome it is telling | `Dialer.DestroyInsideTheOutcomeIsRefused` |
| `cancel-after-outcome` | a dial is canceled after its outcome | `Dial.CancelAfterTheOutcomeIsInvalid` |
| `untimed-address-dial-accepted` | a dial by address that cannot be timed is accepted and told at once | `DialLoop.ADialWhoseTimerCannotStartIsRefusedByTheCall` |
| `untimed-name-dial-accepted` | the same by name | `DialLoop.ADialWhoseTimerCannotStartIsRefusedByTheCall` |
| `cancel-from-on-open-told` | a dial canceled from its connection's `on_open` is told its outcome anyway | `Dial.CancelFromOnOpenTellsNothing` |
| `dial-made-in-a-tick-runs-in-it` | a dial made from an outcome runs in the tick that made it | `Dial.ADialMadeFromAnOutcomeWaitsForTheNextTick` |
| `address-bound-shared` | the two families share one bound, so many IPv4 answers drop IPv6 ones | `Dial.EachFamilyHasItsOwnBoundOnAddresses` |
| `address-bound-off-by-one` | the bound on a family's addresses lets one more in | `Dial.AddressesPastTheBoundAreIgnored` |
| `socket-error-dropped` | a socket the system would not make is reported without its error | `DialLoop.ASocketTheHostWillNotGiveIsALocalFailure` |
| `local-failure-reads-unreachable` | a host out of descriptors reads as an unreachable destination | `DialLoop.ASocketTheHostWillNotGiveIsALocalFailure` |
| `connect-error-dropped` | a failed connect's error is not passed on | `DialLoop.AConnectThatFailsAtOnceSaysWhy` |
| `policy-table-unused` | the caller's policy table is kept and not used | `DialOptions.ACallersPolicyTableOrdersTheAddresses` |
| `policy-ipv4-row-unmapped` | an IPv4 row of a policy table is read as a prefix of the unmapped address | `DialOptions.ACallersPolicyTableOrdersTheAddresses` |
| `policy-without-default-taken` | a policy table that leaves some address without a row is taken | `DialOptions.APolicyTableThatCannotBeUsedIsRefused` |
| `empty-label-dialed` | a name with an empty label is dialed | `DialOptions.ANameWithAnEmptyLabelIsRefused` |
| `pool-key-tls-name-raw` | a pool key keeps the TLS name as written, its trailing dot with it | `PoolKey.HoldsTheNameTlsIsGiven` |
| `pool-key-parts` | a request rides a connection of another scheme or TLS endpoint | `Pool.KeepsTargetsApart` |
| `pool-key-partition` | a request rides a connection that the caller's partition keeps from it | `Pool.KeepsTargetsApart` |
| `pool-key-cap` | a target gets a connection more than its cap | `Pool.WaitsInTurnAtTheCapForATarget` |
| `pool-target-cap` | a target's own cap is not looked at | `Pool.ATargetMayHaveACapOfItsOwn` |
| `pool-total-cap` | the pools together get a connection more than the total | `Pool.PoolsShareATotalAndTakeTurns` |
| `pool-last-come-first` | the newest wait is served first | `Pool.WaitsInTurnAtTheCapForATarget` |
| `pool-closing-given` | a connection that was asked to close is given out | `PoolWalk.KeepsItsPromisesAtRandom` |
| `pool-aged-given` | a connection past its life is given out | `Pool.ClosesWhatIsIdleOrOld` |
| `pool-orphan-kept` | a connection being opened for a wait already served is no other's | `Pool.AnEarlierConnectionThatComesFreeIsUsedFirst` |
| `pool-failure-inherited` | a failure that began with a request since canceled is told to the next | `Pool.WhatFailsForOneThatGaveUpDoesNotFailTheNext` |
| `pool-failure-unexplained` | why a connection failed is lost | `Pool.AFailureIsToldToTheOneItWasOpenedFor` |
| `pool-idle-oldest-first` | the connection idle the longest is used, so none is ever let go | `Pool.WaitsInTurnAtTheCapForATarget` |
| `pool-uses-spread` | uses are not gathered on the oldest connection with room | `Pool.ManyUsesAtOnceShareAConnection` |
| `pool-no-hold-back` | a connection is opened for each wait before it is known what the first can take | `Pool.ManyUsesAtOnceShareAConnection` |
| `pool-hold-back-long` | waits hold back past their time | `Pool.HoldsBackForItsTimeOnly` |
| `pool-idle-not-asked` | an idle connection keeps a wait for another target from its own | `Pool.AnIdleConnectionOfAnotherTargetMakesRoom` |
| `pool-newest-idle-closed` | the connection used last is the one closed to make room | `Pool.AnIdleConnectionOfAnotherTargetMakesRoom` |
| `pool-turns-ignored` | a pool takes the room another has waited for longer | `Pool.PoolsShareATotalAndTakeTurns` |
| `pool-idle-lengthened` | a server's hint keeps a connection longer than the pool would | `Pool.ClosesWhatIsIdleOrOld` |
| `pool-wait-too-long` | a wait outlasts its time | `Pool.AWaitEndsWithItsTime` |
| `pool-waits-unbounded` | more waits are taken than may be | `Pool.RefusesMoreWaitsThanItMayHave` |
| `pool-closing-uncounted` | a connection being closed no longer counts, though its socket is open | `Pool.AConnectionBeingClosedStillCounts` |
| `pool-drain-keeps-opening` | a drain leaves a connection being opened | `Pool.DrainsWhenWhatIsInUseHasEnded` |
| `pool-new-reused` | a wait for a new connection is given one that was used | `Pool.AWaitForANewConnectionGetsNoOther` |
| `pool-open-opens` | a wait for an open connection has one opened for it | `Pool.AWaitForAnOpenConnectionOpensNone` |
| `pool-open-waits` | a wait for an open connection waits behind one that nothing is free for | `Pool.AWaitForAnOpenConnectionOpensNone` |
| `pool-new-no-room` | no idle place makes room for a new one of the same target | `Pool.AWaitForANewConnectionGetsNoOther` |
| `pool-new-behind-hungry` | a wait the total holds up holds up the closing a later one needs | `Pool.ANewConnectionGetsItsPlaceWhateverTheTotalSays` |
| `pool-unwanted-kept` | a connection being opened for nobody keeps its place from the others | `Pool.WhatNobodyWaitsForAnyMoreMakesRoom` |
| `pool-loop-end-unheard` | a pool does nothing when its loop is destroyed | `PoolLoop.DrainsWhenItsLoopIsDestroyed` |
| `pool-loop-unwatched` | a pool with nothing due has no timer in flight | `PoolLoop.DrainsWhenItsLoopIsDestroyed` |
| `pool-empty-again` | that a pool is empty is told at every turn | `Pool.DrainsWhenWhatIsInUseHasEnded` |
| `pool-oom-place-kept` | a place there was no memory for counts for good | `Pool.WithoutMemoryItSaysSo` |
| `pool-timer-late` | a timer set for a later time is not brought forward | `PoolLoop.ClosesAnIdleConnectionByItsTimer` |
| `pressed-budget-not-refused` | a dial is made on a pressed budget | `Dialer.ADialOnAPressedBudgetIsRefused` |
| `rule-unusable-ignored` | RFC 6724 rule 1 is skipped | `DialSort.AnUnreachableDestinationComesLast` |
| `rule-matching-scope-ignored` | rule 2 is skipped | `DialSort.MatchingScopeComesFirst` |
| `rule-deprecated-ignored` | rule 3 is skipped | `DialSort.ADeprecatedSourceComesLast` |
| `rule-home-ignored` | rule 4 does not put a home address first | `DialSort.AHomeAddressComesFirst` |
| `rule-label-ignored` | rule 5 is skipped | `DialSort.AMatchingLabelComesFirst` |
| `precedence-ignored` | rule 6 is skipped | `DialSort.NativeIpv6PrecedesIpv4` |
| `teredo-preferred` | Teredo has the precedence of native IPv6 | `DialSort.TeredoFollowsIpv4` |
| `rule-native-transport-ignored` | rule 7 is skipped | `DialSort.NativeTransportComesFirst` |
| `scope-ignored` | rule 8 is skipped | `DialSort.SmallerScopeFirst` |
| `rule-prefix-ignored` | rule 9 is skipped | `DialSort.TheLongestMatchingPrefixComesFirst` |
| `rule-prefix-unbounded` | rule 9 compares past the source's subnet | `DialSort.TheLongestMatchingPrefixComesFirst` |
| `ipv6-never-connects` | every connect to an IPv6 address fails | `DialLoopback.AnIpv6AddressIsConnectedTo` |
| `stagger-timer-unset` | the timer between attempts is never set | `DialLoop.TheNextAddressIsTriedWhenTheStaggerIsDue` |
| `deadline-timer-unset` | a dial's deadline is never set | `DialLoop.ADialNothingAnswersEndsAtItsDeadline` |
| `dialed-timers-never-start` | a dialed connection's timer is never started | `DialLoop.ADialedConnectionsDeadlinePasses` |
| `dialer-handshake-time-ignored` | a dialed connection's handshake takes no time limit from the dialer | `DialTls.TheDialersHandshakeTimeEndsASilentHandshake` |
| `client-revocation-store-withheld` | a client's context has no revocation store | `DialTls.AClientContextHasTheRevocationStore` |
| `tls-host-override-ignored` | the TLS host given for a dial by name is not used | `DialTls.AGivenTlsHostIsTheNameVerified` |
| `system-sources-never-asked` | the system is never asked for source addresses | `DialLoop.AnAddressWithNoSourceIsTriedLast` |
| `source-deprecated-dropped` | a deprecated source is taken for a current one | `DialEngine.EachAttributeOfASourceReachesTheSort` |
| `source-tunnel-dropped` | a route through a tunnel is taken for a native one | `DialEngine.EachAttributeOfASourceReachesTheSort` |
| `source-prefix-dropped` | the length of a source's subnet is not passed on | `DialEngine.EachAttributeOfASourceReachesTheSort` |
| `resolver-try-again-lost` | a failure the system calls temporary is told as a lasting one | `DialLoop.TheSystemResolversFailuresAreTold` |
| `resolver-os-error-dropped` | the system's error from a lookup is not passed on | `DialLoop.TheSystemResolversFailuresAreTold` |
| `answer-after-cancel-taken` | an answer that arrives after its lookup was canceled is taken | `DialEngine.AnAnswerAfterACancelIsIgnored` |
| `wrong-family-address-taken` | an address of the other family in an answer is taken | `DialEngine.AnAddressOfAnotherFamilyInAnAnswerIsIgnored` |
| `rule-3-before-rule-2` | RFC 6724 rule 3 decides before rule 2 | `DialSort.AnEarlierRuleDecidesOverALaterOne` |
| `rule-8-before-rule-7` | rule 8 decides before rule 7 | `DialSort.AnEarlierRuleDecidesOverALaterOne` |
| `matrix-loser-socket-kept` | an attempt that connects after another won keeps its socket | `DialEngine.EveryCompletionOrder` |
| `attempt-oom-read-as-network` | an attempt that fails for memory is forgotten, and the dial told as a network failure | `DialEngine.AnAttemptOutOfMemoryIsNotANetworkFailure` |
| `dial-resolver-oom-read-as-refusal` | a family the resolver had no memory to answer is forgotten once another address is refused | `DialEngine.ARefusalBesideAResolverOutOfMemoryIsNoMemory` |
| `dial-dropped-addresses-read-as-refusal` | addresses there was no memory to keep are forgotten once another is refused | `DialEngine.ARefusalAfterAddressesWereDroppedIsNoMemory` |
| `on-open-destroy-unheld` | a connection destroyed from its `on_open` is freed before the dial is done with it | `DialLoop.OnOpenMayDestroyTheConnection` |
| `system-resolver-cancel-does-nothing` | the system resolver's cancel leaves the lookup in its queue | `DialLoop.ACanceledDialGivesUpItsPlaceInTheResolver` |
| `first-lookup-left-behind` | a second lookup that cannot start leaves the first one running | `DialLoop.ADialWhoseSecondLookupCannotStartLeavesNoneBehind` |
| `link-attach-failure-ignored` | a connection with no memory for its buffers is handed over | `DialLoop.AConnectionWithNoMemoryForItsBuffersIsNotHandedOver` |
| `dialer-handshake-counts-missing` | the dialer's statistics leave out its handshakes | `DialTls.TheDialersCountsHoldHandshakesAndBytes` |
| `dialer-byte-counts-missing` | the dialer's statistics leave out its bytes | `DialTls.TheDialersCountsHoldHandshakesAndBytes` |
| `not-found-family-fails-dial` | one family with no address ends the lookup | `Resolver.NotFoundForOneFamilyIsAnEmptyAnswer` |
| `socket-closed-before-completion` | a canceled attempt closes its socket with its connect in flight | `DialLoop.LoserSocketClosesOnlyAfterItsCompletion` |
| `system-resolver-a-first` | the system resolver asks for IPv4 first | `Resolver.SystemStartsAaaaBeforeA` |
| `dialed-connection-never-freed` | destroying a dialed connection only closes it | `DialLoop.AServerWaitsForADialerThatHoldsItsBudget` |
| `trailing-dot-to-tls` | the dialed name's trailing dot is left on the name TLS is given | `DialTls.TrailingDotIsDroppedForTls` |
| `client-starttls-carries-plaintext` | a client's upgrade carries on with what followed the server's go-ahead | `DialTls.ClientUpgradeRefusesInjectedServerBytes` |
| `client-host-unchecked` | a client's upgrade is taken without a server's name | `DialTls.TheRoleDecidesWhetherAHostIsGiven` |
| `server-host-accepted` | a server's upgrade is taken with a name | `DialTls.TheRoleDecidesWhetherAHostIsGiven` |
| `client-handshake-counted` | a client handshake takes a place under the loop's cap | `DialTls.AClientHandshakeIsNotCountedAgainstTheLoop` |
| `server-endpoint-dials` | a dial takes a server's endpoint | `DialTls.WhatDoesNotFitIsRefused` |
| `listener-takes-client-endpoint` | a listener takes a client's endpoint | `DialTls.AListenerTakesNoClientEndpoint` |
| `client-strict-accepted` | a client's settings keep `strict_server_name` | `DialTls.AClientEndpointTakesNoServerSettings` |
| `client-ticket-keys-accepted` | a client's settings keep ticket keys | `DialTls.AClientEndpointTakesNoServerSettings` |
| `client-status-store-accepted` | a client's endpoint takes a `status_store` | `DialTls.AClientEndpointTakesNoServerSettings` |
| `dial-endpoint-not-held` | a dial does not hold its endpoint | `DialTls.ADialHoldsItsEndpoint` |
| `dial-tls-not-started` | a dial with TLS hands over a connection in plaintext | `DialTls.CompletesAgainstAListener` |
| `dialer-resolver-queue-default` | the dialer's own resolver keeps cutil's queue, which holds half the lookups the limit allows | `DialLoop.TheDialersOwnResolverHoldsEveryLookupItsLimitAllows` |
| `resolver-limit-uncounted` | a resolver's refusal at its own limit is not counted | `DialLoop.AResolversOwnLimitIsCounted` |
| `script-answers-outlive-failed-start` | a scripted start that runs out of memory part way leaves answers naming the lookup the dialer frees | `Resolver.AScriptedStartThatFailsLeavesNothingDue` |
| `dialed-timer-failure-untold` | a dialed connection whose timer cannot start inside a call into it is never ended | `DialLoop.ATimerThatCannotStartInsideACallbackEndsTheConnection` |
| `dialed-timer-failure-closes-the-link` | a dialed connection whose timer cannot start again has its link closed under it | `DialLoop.AConnectionWhoseTimerCannotStartIsEnded` |
| `fiber-upgrade-not-told` | a fiber parked for room across a STARTTLS is never woken | `Fiber.ParkedForRoomAcrossAnUpgradeIsWoken` |
| `fiber-stop-not-told` | a parked fiber hears of a server's stop only when the drain time ends | `Fiber.AStopWakesTheWaitingPark` |
| `fiber-stop-told-again` | every park after a stop says so, and none waits | `Fiber.AServersStopIsSaidOnce` |
| `fiber-buffer-unseen-by-upgrade` | an upgrade goes ahead over bytes the adapter holds | `DialTls.AFiberAdaptersUnreadBytesRefuseTheUpgrade` |
| `fiber-resumed-off-thread` | a park or a read is taken on another thread | `Fiber.ParkOffTheLoopThreadIsRefused` |
| `fiber-destroy-parked` | an adapter is destroyed with a fiber parked on it | `Fiber.DestroyWhileParkedIsRefused` |
| `fiber-second-park-taken` | a second fiber parks on an adapter that has one | `Fiber.ASecondParkIsRefused` |
| `fiber-resume-off-thread-unnoticed` | a park resumed on another thread goes on | `Fiber.AParkResumedOnAnotherThreadIsRefused` |
| `fiber-oom-keeps-connection` | bytes there is no memory to keep are dropped and the connection goes on | `Fiber.NoMemoryForWhatArrivesEndsTheConnection` |
| `rule-ends-not-timeouts` | a stall or rate end is not counted or told as a timeout | `EndHook.ReportsTheStallAndRateRules` |
| `report-timer-dropped` | the hook's report leaves out which timer ran out | `EndHook.ReportsTheStallAndRateRules` |
| `resumed-hook-gets-server-name` | the end hook is given the server name of a resumed connection | `Observability.NoSentinelReachesAHookOrCounter` |
| `fiber-false-wake` | a wake is believed without checking the condition | `Fiber.WakeWithoutTheConditionParksAgain` |
| `fiber-timer-freed-early` | a woken fiber counts as out of its park, so the record can be freed before its wait returns | `Fiber.ParkRecordOutlivesTheWait` |
| `fiber-freed-inside-callback` | the adapter is freed under the callbacks still to come | `Fiber.DestroyedInTheStartItIsFreedAfterTheCallbacks` |
| `fiber-unbounded` | what arrives is buffered without bound | `Fiber.WhatIsBufferedIsBounded` |
| `fiber-loop-wake-ignored` | the loop's scheduler leaves a woken fiber to its deadline | `Fiber.TheLoopSchedulerResumesOnBytesAndTheDeadline` |
| `early-net-after-data` | early bytes are read out of `tls` only when nothing else moves | `TlsEarly.APauseHoldsThemAndTheyComeFirstWhenReadingResumes` |
| `early-net-ordinary-path` | early bytes of the handshake go to `on_data` although `on_early_data` is set | `TlsEarly.TheMemberTakesThemBeforeOnOpenAndOrdinaryBytesFollow` |
| `early-net-default-early` | without the member, early bytes are delivered before the handshake is done | `TlsEarly.WithoutTheMemberTheyComeThroughOnDataAfterOnOpen` |
| `early-net-read-before-drain` | ordinary data is read while early bytes still wait | `TlsEarly.APauseHoldsThemAndTheyComeFirstWhenReadingResumes` |
| `early-net-uncounted` | early bytes are not counted by the read rule | `TlsEarly.TheReadRateCountsThemOnce` |
| `early-net-doublecount` | early bytes are counted twice | `TlsEarly.TheReadRateCountsThemOnce` |
| `early-net-after-end` | every early piece is handed over, whatever the protocol did inside one | `TlsEarly.AConnectionClosedInsideTheCallGetsNoFurtherOne` |
| `early-net-held` | unread early bytes are not in the held count | `TlsEarly.APauseHoldsThemAndTheyComeFirstWhenReadingResumes` |
| `early-net-hangup-held` | `on_hangup` leaves them out | `TlsEarly.APeerThatGoesWhilePausedIsReportedWithThemHeld` |
| `early-net-orderly` | a close with early bytes unread is orderly | `TlsEarly.AClosedConnectionWithEarlyBytesUnreadIsNotOrderly` |
| `early-net-truncated` | a truncated stream ends before they are delivered | `TlsEarly.APeerThatGoesWhilePausedIsReportedWithThemHeld` |
| `early-net-linger-uncounted` | a staged close's bound does not count them | `TlsEarly.AStagedCloseDiscardsThemAgainstItsBound` |
| `early-net-linger-delivers` | a staged close delivers them | `TlsEarly.AStagedCloseDiscardsThemAgainstItsBound` |
| `early-net-linger-abortive` | what a staged close discarded makes it an abort | `TlsEarly.AStagedCloseDiscardsThemAgainstItsBound` |
| `early-net-held-first` | ordinary bytes already held are delivered before the early ones | `TlsEarly.BytesHeldAtThePeersCloseStillFollowTheEarlyOnes` |
| `early-net-upgrade-waits` | on an upgraded connection the early bytes wait for the handshake | `TlsEarly.AnUpgradeHandsThemOverBeforeTlsReady` |
| `early-net-status-accepted` | a refused offer is reported as accepted | `TlsEarly.ARefusedOfferIsReportedAsRejected` |
| `early-net-held-after-end` | an ended connection still counts its unread early bytes | `TlsEarly.AnEndedConnectionHoldsNoneOfThem` |
| `early-net-cut-abortive` | unread early bytes make a cut handshake's close a reset | `TlsEarly.AHandshakeCutShortClosesWithAFinWithThemUnread` |
| `net-pha-passthrough-dropped` | a post-handshake authentication request never reaches `tls` | `TlsPha.TheRequestIsTlssOwnAnswer` |
| `net-pha-before-ready` | a request is taken before the handshake completes | `TlsPha.ARequestIsRefusedBeforeTheHandshakeHasCompleted` |
| `net-pha-while-closing` | a request is taken on a closing connection | `TlsPha.ARequestIsRefusedOnAConnectionThatIsClosing` |
| `net-pha-no-notify` | the protocol is never told the outcome | `TlsPha.TheOutcomeIsToldOnceAfterTheAnswer` |
| `net-pha-outcome-after-data` | the outcome is told after the plaintext held behind the answer | `TlsPha.TheOutcomeIsToldBeforeWhatWasHeldBehindTheAnswer` |
| `net-pha-reads-paused` | plaintext in front of the answer is not moved out of `tls` while the protocol is paused | `TlsPha.TheAnswerBehindPipelinedDataIsReachedWhilePaused` |
| `net-pha-hold-unbounded` | what is moved out while paused may pass the holding bound | `TlsPha.WhatIsKeptWhilePausedIsBounded` |
| `net-pha-staged-close-tells` | a staged close still reads the answer and tells the protocol | `TlsPha.AStagedCloseWithARequestPendingEndsInTheOrdinaryWayAndTellsNothing` |
| `net-pha-deadline-applies` | the handshake deadline applies to a suspension after the handshake | `TlsPha.TheHandshakeDeadlineDoesNotApplyToASuspensionAfterIt` |
| `net-eof-ends-connected` | the peer's end of stream during a suspension after the handshake is taken for the handshake's | `TlsPha.ASuspensionAfterTheHandshakeLeavesTheConnectionConnected` |
| `route-too-long` | a route of five hops is made | `Route.WhatAHopHasToBe` |
| `route-long-password` | a password longer than SOCKS5 can say is cut short | `Route.WhatAHopHasToBe` |
| `route-exchange-kept` | a route goes without saying so to the exchange it was given | `Route.WhatAHopHasToBe` |
| `route-tls-role` | a server's TLS endpoint is taken for a proxy | `Route.HoldsItsEndpoints` |
| `route-endpoint-not-held` | the TLS endpoint of a hop may be destroyed under the route | `Route.HoldsItsEndpoints` |
| `route-equal-password` | routes with different passwords are the same | `Route.IsTheSameHopByHop` |
| `route-equal-endpoint` | routes with different TLS settings are the same | `Route.IsTheSameHopByHop` |
| `route-equal-exchange` | routes that ask with another caller's exchange are the same | `Route.IsTheSameHopByHop` |
| `pool-key-route` | a connection through one proxy is used for another, or for none | `Route.IsTheSameHopByHop` |
| `pool-route-not-held` | a pool goes on with a route that the caller has let go | `Pool.HoldsTheRouteOfItsTargets` |
| `address-with-route` | a dial by address ignores its route | `Route.IsNotForAnAddress` |
| `route-ignored` | the place is looked up and dialed here, past the proxy | `DialRoute.ThroughSocks` |
| `route-peer-told` | the proxy's address is given as the place's | `DialRoute.ThroughSocks` |
| `hop-asked-for-the-last` | every proxy is asked for the place dialed | `DialRoute.ThroughSeveralAndWithTls` |
| `hop-numbered-from-zero` | the report counts the proxies from 0 | `DialRoute.WhatAProxyDoesInstead` |
| `hop-oom-is-a-failure` | a hop without memory reads as a proxy that failed | `DialRoute.EveryAllocationMayFail` |
| `hop-rest-lost` | what the place said in the proxy's segment is dropped | `DialRoute.ThroughACallersExchange` |
| `hop-time-stays` | the proxy's time goes on once it is open | `DialRoute.AnOpenProxyHasNoTimeOfItsOwn` |
| `hop-untimed` | a silent proxy is waited for as long as the dial has | `DialRoute.WhatAProxyDoesInstead` |
| `hop-close-unheard` | a SOCKS5 proxy that closes instead of answering is waited for | `DialRoute.WhatAProxyDoesInstead` |
| `hop-reply-dropped` | the proxy's reason is not told | `DialRoute.WhatAProxyDoesInstead` |
| `hop-tls-reason-dropped` | why TLS with the proxy failed is not told | `DialRoute.TlsWithAProxyThatFails` |
| `hop-exchange-not-ended` | the caller's exchange is left when the hop opens | `DialRoute.ThroughACallersExchange` |
| `hop-exchange-not-ended-on-cancel` | the caller's exchange is left when the dial is canceled | `DialRoute.ACancelAtAnyTime` |
| `hop-exchange-ended-in-itself` | a cancel from inside the exchange ends it while it runs | `DialRoute.ACancelFromInsideAnExchange` |
| `hop-closed-on-the-proxy` | the connection to a proxy that has more to say is closed on it | `DialRoute.WhatLingersIsBoundedAndCounted` |
| `hop-overtaken` | the proxy is read on while the connection is behind | `DialRoute.AReaderThatIsBehindLosesNothing` |
| `hop-drops-what-is-held` | what a slow reader has still to read is dropped when both sides have closed | `DialRoute.WhatCameBeforeTheEndIsThereAfterIt` |
| `hop-abort-looks-whole` | a connection cut short is closed in order through the proxy | `DialRoute.AnAbortIsAnAbortAllTheWay` |
| `hop-reset-looks-whole` | a reset from the proxy reads as the end of the stream | `DialRoute.AnAbortIsAnAbortAllTheWay` |
| `hop-alert-lost` | the alert of a TLS failure does not go through the proxy | `DialRoute.TheAlertFollowsWhatWasBeingSent` |
| `hop-timer-not-kept` | the times set on a carried connection never come | `DialRoute.TheTimersOfWhatIsCarriedRun` |
| `hop-loop-end-unheard` | a connection with nothing to wait for outlives its loop | `DialRoute.NoRoomForATimerEndsTheConnection` |
| `hop-timer-failure-ignored` | a carried connection that cannot be timed goes on | `DialRoute.NoRoomForATimerEndsTheConnection` |
| `hop-oom-is-an-io-error` | a carried connection that ends for want of memory says its transport failed | `DialRoute.EveryAllocationMayFail` |
| `hop-lingers-under-pressure` | a closing connection to a proxy is kept while memory is short | `DialRoute.WhatLingersIsBoundedAndCounted` |
| `hop-linger-not-counted-off` | what lingered stays counted as lingering | `DialRoute.WhatLingersIsBoundedAndCounted` |
| `socks-ipv6-as-a-name` | an IPv6 address is sent as a name | `Socks5.AsksForAPlaceAtEveryCut` |
| `socks-rest-taken` | octets after the proxy's answer are taken for part of it | `Socks5.AsksForAPlaceAtEveryCut` |
| `socks-password-offer-only` | a proxy is offered a password that it cannot choose | `Socks5.SaysWhoAsks` |
| `socks-status-ignored` | a refused password is taken for accepted | `Socks5.WhatAProxyMayNotSay` |
| `socks-reply-ignored` | a refused place is taken for reached | `Socks5.WhatAProxyMayNotSay` |
| `socks-method-not-offered` | a method that was not offered is gone along with | `Socks5.WhatAProxyMayNotSay` |
| `fuzz-tunnel-step` | a refused place is taken for reached | `fuzz_net_tunnel`: step |
| `fuzz-tunnel-used` | octets after the proxy's answer are taken for part of it | `fuzz_net_tunnel`: step |
| `fuzz-tunnel-reply` | the proxy's reason is not told | `fuzz_net_tunnel`: reply |
| `fuzz-tunnel-said` | the port is sent with its octets swapped | `fuzz_net_tunnel`: said |
| `fuzz-tunnel-invented` | a write says that less was taken than was | `fuzz_net_tunnel`: invented |
| `fuzz-tunnel-lost` | the connection is not told that it can write again | `fuzz_net_tunnel`: lost |
| `fuzz-tunnel-end-lost` | the end of the stream waits for a turn that does not come | `fuzz_net_tunnel`: lost |
| `fuzz-tunnel-early-end` | what the connection did not read at once is dropped | `fuzz_net_tunnel`: order |
| `fuzz-tunnel-freed` | the hop is not freed when its connection to the proxy is gone | `fuzz_net_tunnel`: freed |

## Sources

`tools/specs/fetch.sh` (or `make specs`) downloads the specification texts
listed below into `.specs/` (not tracked) and checks each against the SHA-256
pinned in `tools/specs/SHA256SUMS`, so that a citation is read against the text
it was written from:

- RFC 9293, TCP: section 3.6, closing one direction at a time, and that the
  peer's close is signaled "even if no RECEIVEs are outstanding" (the holding
  read); section 3.6.1, half-closed connections.
- RFC 3207, SMTP over TLS: section 4.2, the command-injection rule the toy line
  protocol's `STARTTLS` is refused under.
- RFC 5321, SMTP: section 4.2, the reply-code shape the toy line protocol
  borrows.
- RFC 9112, HTTP/1.1: section 9.6, the staged close, whose bounds are the
  protocol's (see *Limits and timeouts*).
- RFC 8446, TLS 1.3: section 5.1, the 2^14-byte limit on a record's plaintext
  that sizes the holding buffer; section 5.2, the 2^14 + 256-byte limit on a
  protected record, one of the units the output bound must hold.
- RFC 9113, HTTP/2: section 4.2, the 16,384-byte default frame payload, the
  other.
- RFC 8305, Happy Eyeballs version 2: section 3, the address-family queries a
  dialer issues together and stops waiting on, and section 5, the connection
  attempts it races and abandons.
- The PROXY protocol, versions 1 and 2, as served with HAProxy 3.0
  (`proxy-protocol.txt`): section 2.1, version 1; 2.2, version 2; 2.2.3, the
  checksum; 2.2.5, the unique ID (see *The PROXY protocol*).
- RFC 4291, IPv6 addressing: section 2.2, the text forms of an IPv6 address.
- RFC 4960, SCTP: appendix B, the CRC32c.
- RFC 6724, default address selection: section 2.1, the policy table; section
  3.1, scopes; section 6, the order destinations are tried in (see *Dialing*).
- RFC 5890, IDNA definitions: section 2.3.2.1, A-labels.
- POSIX `accept` (XSH, Issue 8, `posix-accept.html`) and the Linux accept(2)
  page (`linux-accept.2`): the accept errors, and Linux passing on a new
  connection's pending network error (see *Listening*).
- Winsock's `AcceptEx` page (`winsock-acceptex.md`) and its error codes
  (`winsock-error-codes.md`): the same on Windows.
- sd_listen_fds(3) (`sd_listen_fds.xml`): the variables a service manager
  passes listening sockets in (see *Listening*).
- RFC 8446, TLS 1.3, again: section 6.1, an end of data indicated only by
  `close_notify` (see *TLS*).
- RFC 9325, recommendations for TLS: section 3.4, ticket keys changed
  regularly and old ones destroyed; section 3.7, a fatal `unrecognized_name`
  for a name the server does not recognize; section 3.8, ALPN enforced.
- RFC 6066, TLS extensions: section 3, `server_name` and `unrecognized_name`.
- RFC 7301, ALPN: section 3.2, the server's selection and
  `no_application_protocol`.
- NIST SP 800-52 Rev. 2 (`sp800-52r2.pdf`): sections 3.3.1.1 and 3.3.1.2, the
  suites, and 3.4.2.2, the groups, of the NIST preset.
- RFC 4213, IPv6 transition: configured tunnels.
- RFC 8470, early data in HTTP: section 3, a server's answers to it.
- RFC 9846, TLS 1.3: section 2.3, early data.
- RFC 1928, SOCKS version 5: section 3, the methods; section 4, the request; section 6, the
  replies. RFC 1929: the user name and password (see *Through proxies*).

## Conventions

- **Results.** A function that can fail returns `GNIO_Result`; zero is success.
  Output parameters come last and are written only on success, and on failure
  nothing is left allocated for the caller to free.
- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `gnio_allocator_default()`, and is freed by the
  matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded has a cap
  in `GNIO_Limits`, with a `gnio_limits_default()` initializer. Exceeding a
  cap is `GNIO_ERR_LIMIT`, never a silent truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GNIO_` or
  `gnio_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.
