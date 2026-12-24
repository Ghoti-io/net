#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Net.
#
# Ghoti.io Net is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Interop: this library's TLS server against OpenSSL and GnuTLS clients, and
its TLS dialing against their servers.

    interop.py --toyline PATH --dial PATH [--plant NAME] [--anchors] [--list]

The server is examples/toyline, run on this side with the credentials in
tests/data/tls. The clients are not linked: each runs in a container (podman
by default, or $GHOTI_CONTAINER_ENGINE), on the host network, from the images
pinned in containers/IMAGES - `openssl s_client` and `gnutls-cli`.

Four cases: each client, with TLS from the first byte and with the upgrade
of an SMTP-shaped STARTTLS (`s_client -starttls smtp`,
`gnutls-cli --starttls-proto=smtp`). Each case makes ten checks, each a
connection of its own (two, for resumption):

  alpn          the client offers `toy`, the certificate verifies for
                toy.test, the protocol chosen is `toy`, and a line sent after
                the handshake (after the upgrade, for STARTTLS) is echoed;
  unknown-name  a name no identity carries is refused with
                `unrecognized_name` (alert 112, RFC 6066 section 3), since
                the identities have names and strict SNI is on by default;
  absent-name   a client that sends no name is served, by the first
                identity (toy.test), and its line is echoed;
  nist-chacha   a server with the NIST SP 800-52 Rev. 2 preset refuses a
                client that offers ChaCha20-Poly1305 alone with
                `handshake_failure` (alert 40, RFC 8446 section 4.1.1);
  nist-aes      the control for nist-chacha: the same server serves a client
                that offers AES-GCM, so the refusal is the suite's;
  tls12         a client that offers only TLS 1.2 is served, in TLS 1.2;
  big           `BIG 4000` is answered with all 4000 lines (about 300 KB,
                past the 64 KiB output bound, written as it makes room),
                then the line after it;
  alpn-mismatch a client that offers only `other` is refused with
                `no_application_protocol` (alert 120, RFC 7301 section 3.2);
  resume        a second connection resumes the first's session (TLS 1.3):
                s_client with -sess_out and then -sess_in, gnutls-cli with
                --resume and --waitresumption, each judged by the client's
                own report ("Reused," or "This is a resumed session");
  resume-tls12  the same with TLS 1.2 alone (a ticket, RFC 5077).

Each s_client case makes one more: renegotiation, over TLS 1.2, where the
client, after a line and its echo, is given `R` and so sends a ClientHello on
the live connection. The server must be told of it exactly once (toyline's
`renegotiation` line) and the client must receive the warning
no_renegotiation. s_client gives the connection up at that warning with a
fatal handshake_failure of its own, so the connection must end at the server
as `TLS failed`, with no alert sent by the server.

Every served check also requires that the client logged the server's
close_notify on each connection (s_client's -msg trace, sent to stderr with
-msgfile; gnutls-cli's --debug=5 record log, since its "Peer has closed the
GnuTLS connection" is printed for a bare end of stream too), and that the
server negotiated the version the check expects. toyline runs with --log,
and each connection's end there must match what the client's own log says
it sent: after a close_notify and a FIN, `closed` with the end of stream
seen; after a FIN alone, `TLS stream truncated`. gnutls-cli sends the second
now and then: when the server's close_notify reaches it before it has read
the end of its input, it exits without one (3 connections in 25 runs of the
same command, each logged so). The first connection of
`gnutls-cli --resume` sends its close_notify and FIN and closes its socket
without waiting for the server's, so that close_notify meets a reset: that
connection alone may end `transport error`, with the end of stream seen,
and need not log the server's close_notify. A refusal check requires the
alert at the client and the server's end as `TLS failed` with the same alert.

Before each case the client's own version string is read from the image and
compared with IMAGES, and the image's ID with the one IMAGES records; a
difference fails the case, and so does a missing image. Nothing is skipped.

The clients' output never reaches the container engine's log: every client
container runs with --log-driver=passthrough, under a name of its own, so its
stdout and stderr are the driver's own pipes, which the driver reads, keeping at most OUTPUT_CAP
(8 MiB) of each and dropping the rest with a marker that says how many bytes
went. A client still running at its timeout is killed and removed by name
(`kill`, then `rm -f`), and the driver checks that the container is gone and
stops, failing loudly, when it is not; at the end it checks that no container
it started is left.

None of that helps when the driver itself is killed, so every container also
runs with --init under `timeout --signal=KILL LIFETIME`, and lifetime.py
removes the ones registered to a driver that exits, fails or gets SIGTERM or
SIGINT. A control starts a second driver holding the flood's container, kills
it each of those ways and requires the container to go.

Before the cases a control runs a client that prints
without end for FLOOD_SECONDS and requires that its output was capped, that
it was handed to the driver unlogged, and that the container was removed.

The dialing cases run examples/dial on this side against `openssl s_server`
(`-rev`, so a line comes back reversed) and `gnutls-serv --echo` from the same
images, over the loopback interface, with TLS from the first byte, under a
root and a leaf for `localhost`, 127.0.0.1 and ::1 that the driver makes at
each run with the pinned openssl. Each peer is dialed five times, each time a
server of its own: `localhost` (name), `localhost.` (dot), 127.0.0.1 (ipv4)
and [::1] (ipv6). Each check requires the line echoed, TLS 1.3 and the
protocol `toy` as dial reports them, and the server name the server received:
`localhost` for the two names, without the dot (RFC 6066 section 3), and none
for the two literals (the same section). The fifth dials
127.0.0.2, which the leaf does not name: dial must fail the handshake and
print nothing from the server. A client's upgrade mid-stream has no
case: neither server speaks a protocol with STARTTLS as a server.

The engine may be podman or docker ($GHOTI_CONTAINER_ENGINE). Docker has no
`passthrough` log driver and uses `none`, which there keeps no log and loses
no output; interop-client-output-dropped is a defect only podman can have,
and says it was not run under docker.

--plant NAME builds a scratch copy of the tree with one defect planted (see
PLANTS), runs every case against the planted toyline with the planted copy's
own driver (some plants are defects in the driver itself), and succeeds only
when each check the plant names fails for the reason it names, and every other
check still passes. --anchors checks that every plant still
applies exactly once, without building anything.
"""

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import queue
import sys
import tarfile
import tempfile
import threading
import time

import lifetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PKI = os.path.join(ROOT, "tests", "data", "tls")
IMAGES_FILE = os.path.join(HERE, "containers", "IMAGES")
ENGINE = os.environ.get("GHOTI_CONTAINER_ENGINE", "podman")
CLIENT_TIMEOUT = 40
# What the driver keeps of each client's stdout and of its stderr; past it the
# bytes are read and dropped, and a marker says how many. gnutls-cli's
# --debug=5 log is a few hundred KB for the largest check.
OUTPUT_CAP = 8 << 20
# The flood self-check: a client that prints without end, for this long.
FLOOD_SECONDS = 5
# The most any container lives, enforced inside it (lifetime.py): far past the
# longest a check keeps one, so it ends only a container nothing else will.
LIFETIME = 600
TOKEN = "interop-line"

CHECKS = ["alpn", "unknown-name", "absent-name", "nist-chacha", "nist-aes",
          "tls12", "big", "alpn-mismatch", "resume", "resume-tls12"]
SERVED = ["alpn", "absent-name", "nist-aes", "tls12", "big", "resume", "resume-tls12"]
REFUSED = {"unknown-name": 112, "nist-chacha": 40, "alpn-mismatch": 120}
BIG_LINES = 4000
BIG_LINE = "250-" + "x" * 70
END_WAIT = 10
# The last dials an address the certificate does not name, and must be refused.
# s_client alone sends a renegotiation on request: a line `R` on its input.
RENEGOTIATION = "renegotiation"
NO_RENEGOTIATION = r"^<<< TLS 1\.2, Alert \[length 0002\], warning no_renegotiation$"
GIVEN_UP = r"^>>> TLS 1\.2, Alert \[length 0002\], fatal handshake_failure$"
STEP_WAIT = 15
DIAL_SERVED = ["name", "dot", "ipv4", "ipv6"]
DIAL_CHECKS = DIAL_SERVED + ["wrong-name"]
DIAL_HOSTS = {"name": "localhost", "dot": "localhost.", "ipv4": "127.0.0.1", "ipv6": "[::1]",
              "wrong-name": "127.0.0.2"}
DIAL_CASES = [("openssl", "dial"), ("gnutls", "dial")]
SERVER_WAIT = 20

# Each plant: the file, the text, its replacement (as many pairs as needed; a
# third element names another file for that pair), and the checks that must fail under it, as {(client, mode, check): a regular
# expression the failure must match}. Every other check must still pass.
STARTTLS_CASES = [("openssl", "starttls"), ("gnutls", "starttls")]
ALL_CASES = [(c, m) for c in ("openssl", "gnutls") for m in ("implicit", "starttls")]


def every(cases, checks, why):
    return {(c, m, k): why for c, m in cases for k in checks}


def checks_of(client):
    return CHECKS + ([RENEGOTIATION] if client == "openssl" else [])


DRIVER = "tools/oracle/interop.py"
FLOOD = [("driver", "flood", k) for k in ("capped", "no-log", "removed")]
SAFEGUARDS = "tools/oracle/lifetime.py"

PLANTS = {
    # The driver keeps every byte a client prints.
    "interop-client-output-uncapped": (
        DRIVER,
        [("        room = OUTPUT_CAP - len(keep[\"data\"])\n",
          "        room = len(chunk)\n")],
        {("driver", "flood", "capped"): r"not capped"}),
    # Client containers run with podman's default log driver.
    "interop-client-output-logged": (
        DRIVER,
        # (The anchors are split so that this entry's own text is not one.)
        [('    cmd = [ENGINE' ', "run", "--rm", "--log-' 'driver=passthrough", "--name", name]',
          '    cmd = [ENGINE' ', "run", "--rm", "--name", name]')],
        {("driver", "flood", "no-log"): r"log driver '(k8s-file|json-file)'"}),
    # Client containers run with the none log driver, which keeps no log but
    # now and then loses the end of a client's output as it exits.
    "interop-client-output-dropped": (
        DRIVER,
        [('    cmd = [ENGINE' ', "run", "--rm", "--log-' 'driver=passthrough", "--name", name]',
          '    cmd = [ENGINE' ', "run", "--rm", "--log-' 'driver=none", "--name", name]')],
        {("driver", "flood", "no-log"): r"log driver 'none'"}),
    # A client that times out leaves its container running.
    "interop-timeout-leaves-container": (
        DRIVER,
        [('    subprocess.run([ENGINE, "kill", name], capture_output=True, timeout=120)\n'
          '    subprocess.run([ENGINE, "rm", "-f", "-t", "0", name], capture_output=True, timeout=120)\n',
          '')],
        {("driver", "flood", "removed"): r"left after its timeout",
         ("driver", "containers", "left"): r"containers left at the end"}),
    # A container has no lifetime bound: a killed driver leaves it running.
    "interop-container-unbounded": (
        SAFEGUARDS,
        [('    return ["timeout", ' '"--signal=KILL", str(int(seconds))]', '    return []')],
        {("driver", "lifetime", "bounded"): r"still there"}),
    # SIGTERM kills the driver with its containers left running.
    "interop-signal-leaves-container": (
        SAFEGUARDS,
        [('            signal.signal(sig, ' '_on_signal)', '            pass')],
        {("driver", "lifetime", "sigterm"): r"still there"}),
    # The 220 is sent after the switch, under TLS, so a client waiting for
    # it in the clear never starts the handshake, and no check of a STARTTLS
    # case gets as far as TLS.
    "interop-starttls-plaintext": (
        "examples/toyline.c",
        [('      // The reply goes first, in the clear; the handshake follows it.\n'
          '      reply(t, "220 ready");\n'
          '      return true;',
          '      return true;'),
         ('  Line * t = ctx;\n  t->in_tls = true;\n}',
          '  Line * t = ctx;\n  t->in_tls = true;\n  reply(t, "220 ready");\n}')],
        # (A resumption check judges resumption first, so there it is the
        # first connection that never got a full handshake.)
        {**every(STARTTLS_CASES, [c for c in CHECKS if not c.startswith("resume")],
                 r"not echoed|not with alert|lines|no connection ended"),
         **every([("openssl", "starttls")], [RENEGOTIATION], r"not echoed"),
         **every(STARTTLS_CASES, ["resume", "resume-tls12"],
                 r"the first connection was not a full handshake|not resumed: gnutls-cli")}),
    # The listener's protocols never reach the TLS context: none is chosen,
    # and a client offering only another is served.
    "interop-no-alpn": (
        "src/tls/endpoint.c",
        [("  cfg->alpn = s->alpn;\n  cfg->alpn_count = s->alpn_count;",
          "  cfg->alpn = NULL;\n  cfg->alpn_count = 0;")],
        {**every(ALL_CASES, ["alpn"], r"the protocol chosen was none"),
         **every(DIAL_CASES, DIAL_SERVED, r"the protocol chosen was none"),
         **every(ALL_CASES, ["alpn-mismatch"], r"^served, where")}),
    # Strict SNI off by default: an unknown name is served.
    "interop-sni-not-strict": (
        "src/tls/endpoint.c",
        [("  default:\n    return has_named_identity(s->config);",
          "  default:\n    return false;")],
        every(ALL_CASES, ["unknown-name"], r"^served, where")),
    # The NIST preset lets ChaCha20-Poly1305 through.
    "interop-nist-chacha": (
        "src/tls/endpoint.c",
        [("    GTLS_SUITE_AES_256_GCM_SHA384,\n};",
          "    GTLS_SUITE_AES_256_GCM_SHA384,\n    GTLS_SUITE_CHACHA20_POLY1305_SHA256,\n};")],
        every(ALL_CASES, ["nist-chacha"], r"^served, where")),
    # A shutdown sends the FIN without the close_notify before it.
    "interop-no-close-notify": (
        "src/conn/conn.c",
        [("    GTLS_Result r = tls_close(c);\n    if (r == GTLS_OK) {",
          "    GTLS_Result r = GTLS_OK;\n    if (r == GTLS_OK) {")],
        every(ALL_CASES, SERVED, r"no close_notify from the server")),
    # The peer's close_notify is not seen, on either path it arrives by
    # (read with the data, or found at the transport's end of stream): its
    # clean end is taken for a failure or a truncation.
    "interop-client-close-unseen": (
        "src/conn/conn.c",
        [("  if (gtls_conn_peer_closed(c->tls)) {",
          "  if (false && gtls_conn_peer_closed(c->tls)) {"),
         ("    if (r == GTLS_ERR_CLOSED) {\n      // The peer's close_notify, after everything it sent before.",
          "    if (false && r == GTLS_ERR_CLOSED) {\n      // The peer's close_notify, after everything it sent before.")],
        # s_client sends its close_notify only after the server's, so its
        # cases show the end misread, as do the first connections of
        # gnutls-cli --resume, which closes without waiting. Otherwise
        # gnutls-cli sends its own as soon as its input ends, often before
        # the replies are back: the server then fails the connection at it
        # and the replies are lost. When the replies and the server's
        # close_notify arrive first it sends none, and the case passes.
        {**every([c for c in ALL_CASES if c[0] == "openssl"], SERVED,
                 r"where the client sent close_notify"),
         **every([c for c in ALL_CASES if c[0] == "gnutls"], ["resume", "resume-tls12"],
                 r"where the client sent close_notify|not echoed")},
        # What may fail, as the client's timing falls.
        every([c for c in ALL_CASES if c[0] == "gnutls"],
              [k for k in SERVED if not k.startswith("resume")],
              r"where the client sent close_notify|not echoed|lines arrived")),
    # The protocol is told of a renegotiation attempt only when the same read
    # carried data.
    "interop-renegotiation-only-with-data": (
        "src/conn/conn.c",
        [("    // Ahead of every delivery: nothing the same read brought comes first.\n"
          "    if (tls_renegotiated(c)) {\n      continue;\n    }\n", ""),
         ("      c->h.on_data(c, c->ctx, c->pbuf, n);\n",
          "      (void)tls_renegotiated(c);\n      c->h.on_data(c, c->ctx, c->pbuf, n);\n")],
        every([("openssl", "implicit"), ("openssl", "starttls")], [RENEGOTIATION],
              r"told of 0 renegotiations")),
    # The endpoint drops TLS 1.2 from whatever the configuration enables.
    "interop-tls12-dropped": (
        "src/tls/endpoint.c",
        [("  cfg->role = role;\n",
          "  cfg->role = role;\n  cfg->versions = GTLS_VERSION_TLS13;\n")],
        {**every(ALL_CASES, ["tls12"], r"not echoed"),
         **every([("openssl", "implicit"), ("openssl", "starttls")], [RENEGOTIATION],
                 r"not echoed"),
         **every(ALL_CASES, ["resume-tls12"],
                 r"the first connection was not a full handshake|not resumed: gnutls-cli")}),
    # on_drain never comes over TLS, so output past the bound never resumes.
    "interop-tls-drain-lost": (
        "src/conn/conn.c",
        [("  if (c->drain_due && !(c->tls && !c->tls_ready)) {",
          "  if (c->drain_due && !c->tls) {")],
        every(ALL_CASES, ["big"], r"lines")),
    # The dialed name's trailing dot is sent through to TLS: each place that
    # drops or refuses it is planted.
    "interop-dial-sni-with-dot": (
        "src/dial/dial.c",
        [("  if (len && name[len - 1] == '.') {\n    len--;",
          "  if (false) {\n    len--;"),
         ("  if (len && host[len - 1] == '.') {\n    len--;\n  }\n"
          "  if (len < 1 || len > MAX_NAME || !labels_ok(host, len)) {",
          "  if (len < 1 || len > MAX_NAME || !labels_ok(host, len)) {"),
         ("(i == 0 || i == len - 1 || name[i - 1] == '.')",
          "(i == 0 || name[i - 1] == '.')"),
         ("  if (!host || !len || len > 253 || host[len - 1] == '.') {",
          "  if (!host || !len || len > 253) {", "src/conn/conn.c")],
        every(DIAL_CASES, ["dot"], r"not echoed.*TLS failed")),
    # A dial to an address verifies the name localhost in its place: the
    # server is sent a name, and a certificate without the address passes.
    "interop-dial-sni-for-an-address": (
        "src/dial/dial.c",
        [("      && !gnio_dial_tls_name(options->tls_host ? options->tls_host : n.host,\n"
          "          options->tls_host ? options->tls_host_len : n.host_len,",
          "      && !gnio_dial_tls_name(options->tls_host ? options->tls_host\n"
          "              : n.literal ? \"localhost\" : n.host,\n"
          "          options->tls_host ? options->tls_host_len\n"
          "              : n.literal ? 9 : n.host_len,")],
        {**every(DIAL_CASES, ["ipv4", "ipv6"], r"the server name 'localhost', not None"),
         **every(DIAL_CASES, ["wrong-name"], r"^served, where")}),
    # A client's protocols never reach the TLS context: none is offered.
    "interop-dial-alpn-dropped": (
        "src/tls/endpoint.c",
        [("  cfg->alpn = s->alpn;\n  cfg->alpn_count = s->alpn_count;",
          "  cfg->alpn = role == GTLS_ROLE_CLIENT ? NULL : s->alpn;\n"
          "  cfg->alpn_count = role == GTLS_ROLE_CLIENT ? 0 : s->alpn_count;")],
        every(DIAL_CASES, DIAL_SERVED, r"the protocol chosen was none")),
    # The endpoint's ticket keys never reach the context: nothing resumes.
    "interop-no-ticket-keys": (
        "src/tls/endpoint.c",
        [("  cfg->ticket_keys = key_count ? keys : NULL;\n  cfg->ticket_key_count = key_count;",
          "  cfg->ticket_keys = NULL;\n  cfg->ticket_key_count = 0;\n  (void)keys;\n  (void)key_count;")],
        every(ALL_CASES, ["resume", "resume-tls12"], r"not resumed")),
}


def read_images():
    """IMAGES: name, image, version, image id, what it answers (tab-separated)."""
    images = {}
    with open(IMAGES_FILE) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 5:
                raise SystemExit("IMAGES: a line without five tab-separated fields: %r" % line)
            images[fields[0]] = {"image": fields[1], "version": fields[2], "id": fields[3]}
    for name in ("openssl", "gnutls"):
        if name not in images:
            raise SystemExit("IMAGES: no line for %s" % name)
    return images


VERSION_COMMAND = {"openssl": "openssl-version", "gnutls": "gnutls-version"}


def engine_is_docker():
    r = subprocess.run([ENGINE, "--version"], capture_output=True, text=True, timeout=120)
    return "docker" in r.stdout.lower()


def quiet_log_driver():
    """The log driver that keeps no log and passes every byte to the driver."""
    return "none" if engine_is_docker() else "passthrough"


def image_id(image):
    """The digest of the image's configuration, "" when it cannot be read.
    Podman calls it the image's ID. Docker's ID may be a manifest's digest
    instead, which the same image loaded from an archive does not keep, so
    under docker it is read from the image as `docker save` writes it."""
    if not engine_is_docker():
        r = subprocess.run([ENGINE, "image", "inspect", "--format", "{{.Id}}", image],
                           capture_output=True, text=True)
        return r.stdout.strip().replace("sha256:", "", 1)
    proc = subprocess.Popen([ENGINE, "save", image], stdout=subprocess.PIPE)
    found = ""
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for member in archive:
                if member.name == "manifest.json":
                    manifest = json.load(archive.extractfile(member))
                    found = manifest[0]["Config"].split("/")[-1].replace(".json", "")
        proc.stdout.read()
    except (tarfile.TarError, ValueError, LookupError, OSError):
        found = ""
    finally:
        proc.stdout.close()
        proc.wait()
    return found


def check_pin(name, pin):
    """None when the image is present and says the pinned version; else why not."""
    try:
        r = subprocess.run(podman_run(container_name(), False)
                           + in_image(pin["image"], [VERSION_COMMAND[name]]),
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "%s: cannot run %s: %s" % (name, pin["image"], e)
    said = r.stdout.strip()
    if r.returncode != 0:
        return "%s: %s did not run its version probe (status %d): %s" % (
            name, pin["image"], r.returncode, r.stderr.strip()[-300:])
    if said != pin["version"]:
        return "%s: drift: the image says %r, IMAGES pins %r" % (name, said, pin["version"])
    got = image_id(pin["image"])
    if got != pin["id"]:
        # The id names the exact build the recorded results came from; a
        # rebuild from the same pins gets another, which may differ in what
        # the version string does not say. So a different id is drift too:
        # rebuild and record the new id in IMAGES, deliberately.
        return "%s: drift: image id is %s, IMAGES records %s" % (
            name, got or "(none)", pin["id"])
    return None


class Server:
    """A toyline process, serving until its standard input is closed."""

    def __init__(self, toyline, starttls, nist):
        args = [toyline, "--pki", PKI, "--alpn", "toy", "--tls12", "--tickets", "--log"]
        if starttls:
            args.append("--starttls")
        if nist:
            args.append("--nist")
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        m = re.match(r"listening 127\.0\.0\.1:(\d+)$", line.strip())
        if not m:
            err = self.proc.stderr.read() if self.proc.poll() is not None else ""
            self.stop()
            raise RuntimeError("toyline did not start: %r %s" % (line, err.strip()))
        self.port = int(m.group(1))
        # The `end` lines --log prints, one per connection, read as they come.
        self.ends = queue.Queue()
        # And the `renegotiation` lines, each printed before its end line.
        self.renegotiations = []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if line.startswith("end "):
                self.ends.put(line)
            elif line == "renegotiation":
                self.renegotiations.append(line)

    def take_ends(self, n):
        """The next n end lines, waiting up to END_WAIT seconds for each."""
        got = []
        for _ in range(n):
            try:
                got.append(self.ends.get(timeout=END_WAIT))
            except queue.Empty:
                break
        return got

    def drain_ends(self):
        """Any end lines not yet taken (a connection a client left behind)."""
        got = []
        while True:
            try:
                got.append(self.ends.get_nowait())
            except queue.Empty:
                return got

    def stop(self):
        """Close its input and wait; returns its exit status and stderr."""
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            return -1, "toyline did not stop"
        self.reader.join(timeout=10)
        return self.proc.returncode, self.proc.stderr.read()


CONTAINER_SEQ = [0]
# Every container name this run created, so that what is left at the end can
# be found and removed by name, never by pattern.
CREATED = []


def container_name():
    """A name for one client's container, unique to this run."""
    CONTAINER_SEQ[0] += 1
    name = "gnio-interop-%d-%d" % (os.getpid(), CONTAINER_SEQ[0])
    CREATED.append(name)
    lifetime.register(name, ENGINE)
    return name


def podman_run(name, interactive=True):
    """The start of a client's container command. --log-driver=passthrough:
    the container's stdout and stderr are the driver's own pipes, which it
    caps (OUTPUT_CAP), and podman keeps no log of them (a client's debug
    output once went to its conmon log, which grew without bound when the
    client was left running). Not --log-driver=none, which keeps no log
    either but relays the output and now and then loses its end as the
    client exits: 3 of 940 refused gnutls-cli connections reached the
    driver cut short, where the default driver lost none of 900 and
    passthrough none of 900."""
    cmd = [ENGINE, "run", "--rm", "--log-driver=passthrough", "--name", name]  # lifetime: bounded
    cmd.append("--init")
    if engine_is_docker():
        # By value, so that a command without the option is left as it is.
        cmd = ["--log-driver=none" if a == "--log-driver=passthrough" else a
               for a in cmd]
    if interactive:
        cmd.append("-i")
    return cmd


def in_image(image, command):
    """The image and the command it runs, under the lifetime bound."""
    return [image] + lifetime.bound(LIFETIME) + command


def container_exists(name):
    r = subprocess.run([ENGINE, "container", "inspect", name], capture_output=True,
                       timeout=120)
    return r.returncode == 0


def remove_container(name):
    """Kill and remove a client's container; True when it is gone."""
    subprocess.run([ENGINE, "kill", name], capture_output=True, timeout=120)
    subprocess.run([ENGINE, "rm", "-f", "-t", "0", name], capture_output=True, timeout=120)
    return not container_exists(name)


class ContainerLeft(Exception):
    pass


def client_command(client, pin, mode, port, check, session=None, sess=None):
    """The container command for one connection of a check. For s_client's
    resumption, @p session is the host directory the session file is kept
    in and @p sess is "out" (save it) or "in" (resume it)."""
    base = podman_run(container_name()) + ["--network", "host", "-v", "%s:/pki:ro,z" % PKI]
    if session:
        base += ["-v", "%s:/sess:z" % session]
    name = {"unknown-name": "unknown.test", "absent-name": None}.get(check, "toy.test")
    tls12 = check in ("tls12", "resume-tls12", RENEGOTIATION)
    if client == "openssl":
        cmd = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port,
               "-CAfile", "/pki/root.pem", "-verify_return_error",
               "-msg", "-msgfile", "/dev/stderr"]
        # -ign_eof would also turn off the `R` command.
        if check != RENEGOTIATION:
            cmd += ["-ign_eof"]
        if mode == "starttls":
            cmd += ["-starttls", "smtp"]
        if name:
            cmd += ["-servername", name, "-verify_hostname", "toy.test"]
        else:
            cmd += ["-noservername", "-verify_hostname", "toy.test"]
        if check == "alpn":
            cmd += ["-alpn", "toy"]
        elif check == "alpn-mismatch":
            cmd += ["-alpn", "other"]
        if check == "nist-chacha":
            cmd += ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]
        elif check == "nist-aes":
            cmd += ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
        elif tls12:
            cmd += ["-tls1_2"]
        if sess == "out":
            cmd += ["-sess_out", "/sess/session.pem"]
        elif sess == "in":
            cmd += ["-sess_in", "/sess/session.pem"]
    else:
        # --debug=5 logs each alert record sent and received, the only
        # evidence of a close_notify: "Peer has closed the GnuTLS connection"
        # is printed for a bare end of stream as well.
        cmd = ["gnutls-cli", "-p", str(port), "--x509cafile", "/pki/root.pem",
               "--verify-hostname", "toy.test", "--debug=5"]
        if mode == "starttls":
            cmd += ["--starttls-proto=smtp"]
        if name:
            cmd += ["--sni-hostname", name]
        else:
            cmd += ["--disable-sni"]
        if check == "alpn":
            cmd += ["--alpn", "toy"]
        elif check == "alpn-mismatch":
            cmd += ["--alpn", "other"]
        if check == "nist-chacha":
            cmd += ["--priority", "NORMAL:-CIPHER-ALL:+CHACHA20-POLY1305:-VERS-ALL:+VERS-TLS1.3"]
        elif check == "nist-aes":
            cmd += ["--priority", "NORMAL:-CIPHER-ALL:+AES-128-GCM:-VERS-ALL:+VERS-TLS1.3"]
        elif tls12:
            cmd += ["--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.2"]
        if check.startswith("resume"):
            cmd += ["--resume", "--waitresumption"]
        cmd += ["127.0.0.1"]
    return base + in_image(pin["image"], cmd)


def echoed(out):
    return ("250 %s" % TOKEN) in out and "221 bye" in out


END_RE = re.compile(r"^end (.+) eof=([01]) version=([0-9a-f]+) alert=(\d+)$")


def parse_end(line):
    m = END_RE.match(line)
    if not m:
        return None
    return {"reason": m.group(1), "eof": m.group(2) == "1",
            "version": int(m.group(3), 16), "alert": int(m.group(4))}


GNUTLS_HELLO = "CLIENT HELLO was queued"


def connections(client, check, runs):
    """Each connection's own client log, in order: one per s_client run, and
    for gnutls-cli --resume its stderr cut at each ClientHello. None when
    the log does not split into the connections expected (a second
    ClientHello within one connection, for instance), which the judge
    reports rather than guesses past."""
    if client == "openssl":
        return [run["err"] for run in runs]
    err = runs[-1]["err"]
    want = 2 if check.startswith("resume") else 1
    parts = err.split(GNUTLS_HELLO)
    if len(parts) != want + 1:
        return None
    return [parts[0] + parts[1]] + parts[2:] if want == 2 else [err]


def received_close_notify(client, log):
    if client == "openssl":
        return re.search(r"^<<< TLS 1\.[23], Alert \[length 0002\], warning close_notify$",
                         log, re.M) is not None
    return "Alert[1|0] - Close notify - was received" in log


def sent_close_notify(client, log):
    if client == "openssl":
        return re.search(r"^>>> TLS 1\.[23], Alert \[length 0002\], warning close_notify$",
                         log, re.M) is not None
    return "REC: Sending Alert[1|0] - Close notify" in log


def judge_served(client, check, runs, ends):
    last = runs[-1]
    out = last["out"]
    # Resumption first: without it the second connection may not run at all
    # (s_client has no session to offer; gnutls-cli waits for a ticket).
    if check.startswith("resume"):
        if client == "openssl":
            first = re.search(r"^(New|Reused), TLSv", runs[0]["all"], re.M)
            second = re.search(r"^(New|Reused), TLSv", last["all"], re.M)
            if not first or first.group(1) != "New":
                return "the first connection was not a full handshake"
            if not second or second.group(1) != "Reused":
                return "not resumed: the second connection says %s" % (
                    second.group(1) if second else "nothing")
        elif "*** This is a resumed session" not in last["all"]:
            return "not resumed: gnutls-cli did not report a resumed session"
    if check == "big":
        got = sum(1 for line in out.splitlines() if line.rstrip("\r") == BIG_LINE)
        if got != BIG_LINES or "250 big done" not in out or "221 bye" not in out:
            return "%d of %d lines arrived, then %s (status %s)" % (
                got, BIG_LINES, "the end" if "250 big done" in out else "nothing", last["status"])
    elif not echoed(out):
        return "the line was not echoed (status %s)" % last["status"]
    if check == "alpn":
        said = (re.search(r"^ALPN protocol: (\S+)", last["all"], re.M) if client == "openssl"
                else re.search(r"^- Application protocol: (\S+)", last["all"], re.M))
        if not said or said.group(1) != "toy":
            return "the protocol chosen was %s, not toy" % (said.group(1) if said else "none")
    if client == "openssl":
        for run in runs:
            if "Verify return code: 0 (ok)" not in run["all"]:
                return "the certificate did not verify"
    logs = connections(client, check, runs)
    if logs is None:
        return "cannot tell the client's connections apart in its log"
    gnutls_resume = client == "gnutls" and check.startswith("resume")
    for i, log in enumerate(logs):
        # The first connection of gnutls-cli --resume is closed by the client
        # before the server's close_notify can arrive (see the module's notes).
        if not (gnutls_resume and i == 0) and not received_close_notify(client, log):
            return "the client saw no close_notify from the server"
    want = 0x0303 if check in ("tls12", "resume-tls12") else 0x0304
    if len(ends) != len(logs):
        return "the server saw the connection end %d times, for %d connections: %s" % (
            len(ends), len(logs), ends)
    for i, line in enumerate(ends):
        e = parse_end(line)
        if not e:
            return "the server's end line is unreadable: %r" % line
        if sent_close_notify(client, logs[i]):
            # A close_notify, then a FIN: the server must have seen a clean
            # end of stream. The first connection of gnutls-cli --resume
            # then meets the server's own close_notify with a reset.
            ok = ("closed", "transport error") if gnutls_resume and i == 0 else ("closed",)
            if e["reason"] not in ok or not e["eof"]:
                return ("the server saw the connection end as %r, where the client sent "
                        "close_notify and then a FIN" % line)
        elif e["reason"] != "TLS stream truncated" or e["eof"]:
            # A bare FIN (gnutls-cli, when the server's close_notify reaches
            # it before the end of its input): a truncation, never a clean end.
            return ("the server saw the connection end as %r, where the client sent a FIN "
                    "with no close_notify" % line)
        if e["version"] != want:
            return "the server negotiated version %x, not %x" % (e["version"], want)
    return None


def judge_refused(client, check, runs, ends):
    alert = REFUSED[check]
    run = runs[-1]
    if ("250 %s" % TOKEN) in run["out"]:
        return "served, where the handshake must be refused with alert %d" % alert
    if client == "openssl":
        seen = re.search(r"SSL alert number %d\b" % alert, run["all"])
    else:
        seen = re.search(r"Received alert \[%d\]" % alert, run["all"])
    if not seen:
        return "refused, but not with alert %d:\n%s" % (alert, run["all"].strip()[-400:])
    if len(ends) != 1:
        return "no connection ended at the server, or more than one: %s" % ends
    e = parse_end(ends[0])
    if not e or e["reason"] != "TLS failed" or e["alert"] != alert:
        return "the server saw the connection end as %r, not TLS failed with alert %d" % (
            ends[0], alert)
    return None


def judge_renegotiation(runs, ends, told):
    run = runs[-1]
    if ("250 %s" % TOKEN) not in run["out"]:
        return "the line was not echoed (status %s)" % run["status"]
    if not re.search(r"^RENEGOTIATING$", run["all"], re.M):
        return "s_client did not take the R command"
    if told != 1:
        return "the server was told of %d renegotiations, not 1" % told
    if not re.search(NO_RENEGOTIATION, run["all"], re.M):
        return "the client received no no_renegotiation warning"
    if len(ends) != 1:
        return "no connection ended at the server, or more than one: %s" % ends
    e = parse_end(ends[0])
    # s_client gives the connection up at the warning, with a fatal
    # handshake_failure: its alert, so the server sends none.
    if not re.search(GIVEN_UP, run["all"], re.M):
        return "the client did not give the connection up with handshake_failure"
    if not e or e["reason"] != "TLS failed" or e["alert"] != 0:
        return "the server saw the connection end as %r" % ends[0]
    return None


def judge(client, check, runs, ends, told):
    """None when the check passed; else why not."""
    if check == RENEGOTIATION:
        return judge_renegotiation(runs, ends, told)
    if check in REFUSED:
        return judge_refused(client, check, runs, ends)
    return judge_served(client, check, runs, ends)


def read_capped(stream, keep):
    """Read @p stream to its end, keeping at most OUTPUT_CAP bytes in
    keep["data"] and counting the rest in keep["dropped"]."""
    while True:
        chunk = stream.read(65536)
        if not chunk:
            return
        room = OUTPUT_CAP - len(keep["data"])
        if room > 0:
            keep["data"] += chunk[:room]
        keep["dropped"] += max(0, len(chunk) - max(room, 0))


def run_client(cmd, feed, timeout=CLIENT_TIMEOUT, while_running=None, must_be_gone=True):
    """Run one client's container with @p feed on its input; its stdout and
    stderr, each capped at OUTPUT_CAP. @p feed is a string, or a list of
    (text, pattern) steps: each text is written once the pattern before it
    has appeared in the output (or STEP_WAIT has passed), and the input is
    closed once the last one has. At the timeout the container is
    killed and removed by name. When @p must_be_gone, a container still
    there afterwards is ContainerLeft, which ends the run: nothing else
    removes it. @p while_running is called once the client has started."""
    name = cmd[cmd.index("--name") + 1]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    keep = {"out": {"data": b"", "dropped": 0}, "err": {"data": b"", "dropped": 0}}
    readers = [threading.Thread(target=read_capped, args=(proc.stdout, keep["out"]), daemon=True),
               threading.Thread(target=read_capped, args=(proc.stderr, keep["err"]), daemon=True)]
    for t in readers:
        t.start()
    extra = None
    try:
        for text, pattern in ([(feed, None)] if isinstance(feed, str) else feed):
            proc.stdin.write(text.encode())
            proc.stdin.flush()
            end = time.time() + STEP_WAIT
            while pattern and time.time() < end and proc.poll() is None:
                seen = (keep["out"]["data"] + keep["err"]["data"]).decode(errors="replace")
                if re.search(pattern, seen, re.M):
                    break
                time.sleep(0.05)
        proc.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    if while_running:
        extra = while_running(name)
    try:
        status = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        status = "timeout"
        remove_container(name)
        proc.kill()
        proc.wait()
    for t in readers:
        t.join(timeout=30)
    gone = not container_exists(name)
    if must_be_gone and not gone:
        raise ContainerLeft("container %s is still there after its client ended" % name)

    def text(k):
        t = keep[k]["data"].decode(errors="replace")
        if keep[k]["dropped"]:
            t += "\n[interop: %d bytes past the %d-byte cap discarded]\n" % (
                keep[k]["dropped"], OUTPUT_CAP)
        return t
    out, err = text("out"), text("err")
    return {"out": out, "err": err, "all": out + err, "status": status, "gone": gone,
            "kept": len(keep["out"]["data"]) + len(keep["err"]["data"]),
            "dropped": keep["out"]["dropped"] + keep["err"]["dropped"], "extra": extra}


def flood_command(images, seconds):
    """A client that prints without end, bounded at @p seconds. It ignores
    SIGPIPE, so that losing its reader does not end it."""
    line = "x" * 1000
    return podman_run(container_name()) + [images["openssl"]["image"]] + lifetime.bound(seconds) + [
        "sh", "-c", "trap '' PIPE; while :; do echo %s; done" % line]


def lifetime_checks():
    """A second driver holding the flood's container is killed: SIGKILL leaves
    the bound to end it, SIGTERM and SIGINT the driver's own removal."""
    child = [sys.executable, os.path.abspath(__file__), "--lifetime-child"]
    return {("driver", "lifetime", k): why for k, why in lifetime.control(ENGINE, child).items()}


def flood_checks(images):
    """The driver's own controls, against a client that prints without end
    (a shell loop in the openssl image): its output is capped and the rest
    counted, podman keeps no log of it, and at the timeout its container is
    killed and removed."""
    cmd = flood_command(images, LIFETIME)

    def log_driver(name):
        time.sleep(1)
        r = subprocess.run([ENGINE, "inspect", "--format", "{{.HostConfig.LogConfig.Type}}", name],
                           capture_output=True, text=True, timeout=120)
        return r.stdout.strip()
    run = run_client(cmd, "", timeout=FLOOD_SECONDS, while_running=log_driver,
                     must_be_gone=False)
    results = {}
    kept = run["kept"]
    if run["dropped"] == 0 or kept > 2 * OUTPUT_CAP or "[interop: " not in run["out"]:
        results[("driver", "flood", "capped")] = (
            "the flood's output was not capped: %d bytes kept, %d dropped" % (kept, run["dropped"]))
    else:
        results[("driver", "flood", "capped")] = None
    results[("driver", "flood", "no-log")] = (
        None if run["extra"] == quiet_log_driver()
        else "the client's output is not handed straight to the driver (log driver %r)"
        % run["extra"])
    results[("driver", "flood", "removed")] = (
        None if run["status"] == "timeout" and run["gone"]
        else "the flood's container was left after its timeout (status %s)" % run["status"])
    return results


def run_check(client, pin, mode, server, check):
    stale = server.drain_ends()
    del server.renegotiations[:]
    if stale:
        return "a connection from an earlier check ended late: %s" % stale
    if check == "big":
        feed = "BIG %d\r\nQUIT\r\n" % BIG_LINES
    elif check == RENEGOTIATION:
        # A line and its echo first, so that the R is read on its own.
        feed = [("ECHO %s\r\n" % TOKEN, "^250 %s" % TOKEN), ("R\n", NO_RENEGOTIATION)]
    else:
        feed = "ECHO %s\r\nQUIT\r\n" % TOKEN
    runs = []
    if client == "openssl" and check.startswith("resume"):
        session = tempfile.mkdtemp(prefix="gnio-interop-session.")
        try:
            for sess in ("out", "in"):
                runs.append(run_client(client_command(client, pin, mode, server.port, check,
                                                      session, sess), feed))
        finally:
            shutil.rmtree(session, ignore_errors=True)
    else:
        runs.append(run_client(client_command(client, pin, mode, server.port, check), feed))
    want = 2 if check.startswith("resume") else 1
    ends = server.take_ends(want)
    return judge(client, check, runs, ends, len(server.renegotiations))


PKI_SCRIPT = r"""set -e
cd /tmp
ec="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
openssl req -x509 $ec -keyout root.key -out root.pem -days 2 -subj "/CN=interop root" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -x509 $ec -CA root.pem -CAkey root.key -keyout leaf.key -out leaf.pem -days 2 \
  -subj /CN=localhost -addext basicConstraints=critical,CA:FALSE \
  -addext extendedKeyUsage=serverAuth \
  -addext subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1 2>/dev/null
for f in root.pem leaf.pem leaf.key; do echo "== $f"; cat $f; done
"""


def make_dial_pki(images, directory):
    """A root and a leaf for this run, written into @p directory."""
    run = run_client(podman_run(container_name())
                     + in_image(images["openssl"]["image"], ["sh", "-c", PKI_SCRIPT]), "")
    parts = re.split(r"^== (\S+)\n", run["out"], flags=re.M)
    if run["status"] != 0 or len(parts) != 7:
        raise RuntimeError("cannot make the dialing certificates: %s" % run["all"][-400:])
    for name, text in zip(parts[1::2], parts[2::2]):
        with open(os.path.join(directory, name), "w") as f:
            f.write(text)
        os.chmod(os.path.join(directory, name), 0o644)
    os.chmod(directory, 0o755)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PeerServer:
    """One reference server in a container, its output read as it comes."""

    def __init__(self, peer, image, pki):
        self.peer = peer
        self.port = free_port()
        self.name = container_name()
        if peer == "openssl":
            # Line-buffered, so that what it says is read as it says it; and
            # a port alone listens on both families (an address binds one).
            cmd = ["stdbuf", "-oL", "-eL", "openssl", "s_server", "-accept", str(self.port),
                   "-cert", "/pki/leaf.pem", "-key", "/pki/leaf.key", "-alpn", "toy",
                   "-rev", "-tlsextdebug"]
            ready, done = r"^ACCEPT", r"^CONNECTION CLOSED"
        else:
            # Line-buffered too: its report of a connection goes to stdout and
            # "Processing" to stderr, so a buffered report could come after
            # the line that says the connection is done.
            cmd = ["stdbuf", "-oL", "-eL", "gnutls-serv", "--echo", "-p", str(self.port),
                   "--x509certfile", "/pki/leaf.pem", "--x509keyfile", "/pki/leaf.key",
                   "--alpn", "toy"]
            ready, done = r"listening on IPv6 .*done", r"Processing \d+ bytes command"
        self.done = re.compile(done, re.M)
        self.text = ""
        self.lock = threading.Lock()
        self.proc = subprocess.Popen(
            podman_run(self.name) + ["--network", "host", "-v", "%s:/pki:ro,z" % pki]
            + in_image(image, cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        threading.Thread(target=self._read, daemon=True).start()
        if not self.wait_for(re.compile(ready, re.M)):
            text = self.text
            self.stop()
            raise RuntimeError("%s did not start: %s" % (peer, text[-400:]))

    def _read(self):
        for line in iter(self.proc.stdout.readline, b""):
            with self.lock:
                if len(self.text) < OUTPUT_CAP:
                    self.text += line.decode(errors="replace")

    def wait_for(self, pattern):
        end = time.time() + SERVER_WAIT
        while time.time() < end:
            with self.lock:
                if pattern.search(self.text):
                    return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def stop(self):
        remove_container(self.name)
        self.proc.kill()
        self.proc.wait()


def server_name_seen(peer, text):
    """The server_name the server says the client sent, or None."""
    if peer == "gnutls":
        m = re.search(r"Given server name\[1\]: (.*)$", text, re.M)
        return m.group(1).strip() if m else None
    m = re.search(r'^TLS client extension "server name" \(id=0\), len=\d+\n((?:[0-9a-f]{4} - .*\n)+)',
                  text, re.M)
    if not m:
        return None
    data = bytearray()
    for line in m.group(1).splitlines():
        # "0000 - 00 0c .. 09 6c 6f 63-61 6c ..   .....local": sixteen
        # bytes at most, each three columns, before the printable form.
        data += bytes.fromhex(line[7:7 + 48].replace("-", " "))
    # The list's length (2), the name's type (1) and length (2), the name.
    return data[5:].decode(errors="replace")


def run_dial_check(dial, pki, peer, image, check):
    server = PeerServer(peer, image, pki)
    try:
        cmd = [dial, "--ca", os.path.join(pki, "root.pem"), "--alpn", "toy",
               DIAL_HOSTS[check], str(server.port), TOKEN]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=CLIENT_TIMEOUT)
            out, err, status = r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            out, err, status = "", "", "timeout"
        want = TOKEN[::-1] if peer == "openssl" else TOKEN
        if check == "wrong-name":
            if status == 0 or want in out:
                return "served, where it must be refused: %s" % err.strip()[-300:]
            if "TLS failed" not in err:
                return "refused for another reason (status %s): %s" % (status,
                                                                       err.strip()[-300:])
            return None
        if want not in out or status != 0:
            return "the line was not echoed (status %s): %s" % (status, err.strip()[-300:])
        said = re.search(r"^dial: tls ([0-9a-f]+) alpn (\S*)$", err, re.M)
        if not said:
            return "dial reported no TLS: %s" % err.strip()[-300:]
        if said.group(2) != "toy":
            return "the protocol chosen was %s, not toy" % (said.group(2) or "none")
        if said.group(1) != "0304":
            return "TLS version %s, not 0304" % said.group(1)
        if not server.wait_for(server.done):
            return "the server did not report the connection: %s" % server.text[-300:]
        name = server_name_seen(peer, server.text)
        expect = "localhost" if check in ("name", "dot") else None
        if name != expect:
            return "the server received the server name %r, not %r" % (name, expect)
        return None
    finally:
        server.stop()


def run_dial(dial, images, results, pin_problems, drifts):
    pki = tempfile.mkdtemp(prefix="gnio-interop-pki.")
    try:
        make_dial_pki(images, pki)
        for peer, mode in DIAL_CASES:
            for check in DIAL_CHECKS:
                key = (peer, mode, check)
                if drifts[peer]:
                    results[key] = drifts[peer]
                else:
                    results[key] = run_dial_check(dial, pki, peer, images[peer]["image"], check)
    finally:
        shutil.rmtree(pki, ignore_errors=True)


def run_all(toyline, dial, images):
    """Every case; returns ({(client, mode, check): None or why it failed},
    the pin problems: a list, empty when both images are the pinned ones)."""
    results = {}
    pin_problems = []
    servers = {}
    try:
        results.update(flood_checks(images))
        results.update(lifetime_checks())
        for mode in ("implicit", "starttls"):
            for nist in (False, True):
                servers[(mode, nist)] = Server(toyline, mode == "starttls", nist)
        drifts = {}
        for client in ("openssl", "gnutls"):
            pin = images[client]
            drift = drifts[client] = check_pin(client, pin)
            if drift:
                pin_problems.append(drift)
            for mode in ("implicit", "starttls"):
                for check in checks_of(client):
                    key = (client, mode, check)
                    if drift:
                        results[key] = drift
                        continue
                    server = servers[(mode, check.startswith("nist"))]
                    results[key] = run_check(client, pin, mode, server, check)
        run_dial(dial, images, results, pin_problems, drifts)
    finally:
        # Whatever this run created and is still there is removed here, by
        # name, and reported: a check cannot pass while it leaves one.
        left = [n for n in CREATED if container_exists(n)]
        for n in left:
            subprocess.run([ENGINE, "rm", "-f", "-t", "0", n], capture_output=True, timeout=120)
        if left:
            results[("driver", "containers", "left")] = (
                "containers left at the end, now removed: %s" % ", ".join(left))
        for key, s in servers.items():
            status, err = s.stop()
            if status != 0:
                results[("toyline", "%s%s" % (key[0], "-nist" if key[1] else ""), "exit")] = (
                    "toyline exited %s: %s" % (status, err.strip()[-300:]))
    return results, pin_problems


def report(results):
    failed = 0
    for key in sorted(results):
        why = results[key]
        name = "/".join(key)
        if why is None:
            print("  ok    %s" % name)
        else:
            failed += 1
            print("  FAIL  %s: %s" % (name, why))
    return failed


def plant_texts(root, name):
    """The planted files' new texts, {path: text}; or why a pair is stale."""
    rel, edits = PLANTS[name][:2]
    texts = {}
    for edit in edits:
        old, new = edit[0], edit[1]
        where = edit[2] if len(edit) > 2 else rel
        if where not in texts:
            with open(os.path.join(root, where)) as f:
                texts[where] = f.read()
        n = texts[where].count(old)
        if n != 1:
            return "plant %s: its text occurs %d times in %s (a stale plant)" % (name, n, where)
        texts[where] = texts[where].replace(old, new)
    return texts


def apply_plant(root, name):
    texts = plant_texts(root, name)
    if isinstance(texts, str):
        return texts
    for rel, text in texts.items():
        with open(os.path.join(root, rel), "w") as f:
            f.write(text)
    return None


def anchors():
    bad = 0
    for name in sorted(PLANTS):
        texts = plant_texts(ROOT, name)
        if isinstance(texts, str):
            print("check-interop-anchors: %s" % texts)
            bad += 1
    for problem in lifetime.anchor_problems(ROOT):
        print("check-interop-anchors: %s" % problem)
        bad += 1
    if bad:
        return 1
    print("check-interop-anchors: each of the %d interop plants applies exactly once" % len(PLANTS))
    return 0


def plant_run(name, toyline, dial, images):
    if name not in PLANTS:
        print("unknown plant %r; the plants are: %s" % (name, ", ".join(sorted(PLANTS))))
        return 2
    if name == "interop-client-output-dropped" and engine_is_docker():
        print("interop plant %s: not run: under docker the none log driver is the one "
              "the driver uses (a podman defect)" % name)
        return 0
    rel_bin = os.path.relpath(os.path.abspath(toyline), ROOT)
    rel_dial = os.path.relpath(os.path.abspath(dial), ROOT)
    if rel_bin.startswith("..") or rel_dial.startswith(".."):
        print("plant %s: --toyline and --dial must be inside the tree, to be rebuilt in "
              "the copy" % name)
        return 2
    scratch = tempfile.mkdtemp(prefix="gnio-interop-plant.")
    try:
        files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"],
                               cwd=ROOT, capture_output=True, check=True).stdout.split(b"\0")
        for f in files:
            if not f:
                continue
            src = os.path.join(ROOT, f.decode())
            if not os.path.isfile(src):
                continue
            dst = os.path.join(scratch, f.decode())
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
        why = apply_plant(scratch, name)
        if why:
            print(why)
            return 1
        args = ["make", rel_bin, rel_dial, "-j2"]
        if os.environ.get("PREFIX"):
            args.append("PREFIX=%s" % os.environ["PREFIX"])
        build = subprocess.run(args, cwd=scratch, capture_output=True, text=True)
        planted = os.path.join(scratch, rel_bin)
        planted_dial = os.path.join(scratch, rel_dial)
        if (build.returncode != 0 or not os.path.exists(planted)
                or not os.path.exists(planted_dial)):
            print("plant %s: the planted copy did not build:\n%s" % (name, build.stderr[-800:]))
            return 1
        print("interop plant %s:" % name)
        # The planted copy's own driver runs the checks, so that a defect
        # planted in the driver is the one judged.
        out_json = os.path.join(scratch, "interop-results.json")
        r = subprocess.run([sys.executable, os.path.join(scratch, "tools", "oracle", "interop.py"),
                            "--toyline", planted, "--dial", planted_dial,
                            "--results-json", out_json],
                           cwd=scratch, capture_output=True, text=True)
        print(r.stdout[-4000:], end="")
        if not os.path.exists(out_json):
            print("interop plant %s: the planted driver wrote no results:\n%s"
                  % (name, r.stderr[-2000:]))
            return 1
        with open(out_json) as f:
            saved = json.load(f)
        results = {tuple(k.split("/")): v for k, v in saved["results"].items()}
        if saved["pin_problems"]:
            print("interop plant %s: nothing was tested: %s"
                  % (name, "; ".join(saved["pin_problems"])))
            return 1
        must = PLANTS[name][2]
        may = PLANTS[name][3] if len(PLANTS[name]) > 3 else {}
        bad = []
        for key in sorted(results):
            why = results[key]
            if key in must:
                if why is None:
                    bad.append("%s passed" % "/".join(key))
                elif not re.search(must[key], why):
                    bad.append("%s failed for another reason (wanted /%s/): %s"
                               % ("/".join(key), must[key], why))
            elif why is not None and key not in may:
                bad.append("%s, outside the plant's checks, failed: %s" % ("/".join(key), why))
            elif why is not None and not re.search(may[key], why):
                bad.append("%s failed for another reason (wanted /%s/): %s"
                           % ("/".join(key), may[key], why))
        missing = [k for k in [*must, *may] if k not in results]
        bad += ["%s was not run" % "/".join(k) for k in missing]
        if bad:
            print("interop plant %s: NOT shown:\n  %s" % (name, "\n  ".join(bad)))
            return 1
        failed = sum(1 for why in results.values() if why is not None)
        print("interop plant %s: caught by %d checks, each for its reason; the other %d passed"
              % (name, failed, len(results) - failed))
        return 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--toyline", help="the toyline program to serve with")
    p.add_argument("--plant", help="plant this defect in a scratch copy and require it be caught")
    p.add_argument("--dial", help="the dial program to dial with")
    p.add_argument("--anchors", action="store_true", help="check that every plant applies once")
    p.add_argument("--list", action="store_true", help="list the checks and plants")
    p.add_argument("--lifetime-child", type=int, help=argparse.SUPPRESS)
    p.add_argument("--results-json", help="also write the results here (for a plant run)")
    a = p.parse_args()
    if a.lifetime_child:
        # The bound goes in as the flood's own; its output is not read.
        cmd = flood_command(read_images(), a.lifetime_child)
        lifetime.hold(cmd)
        return 0
    if a.anchors:
        return anchors()
    if a.list:
        for client, mode in ALL_CASES:
            for check in checks_of(client):
                print("%s/%s/%s" % (client, mode, check))
        for client, mode in DIAL_CASES:
            for check in DIAL_CHECKS:
                print("%s/%s/%s" % (client, mode, check))
        for name in sorted(PLANTS):
            print("plant %s" % name)
        return 0
    if not a.toyline or not a.dial:
        p.error("--toyline and --dial are required")
    images = read_images()
    if a.plant:
        return plant_run(a.plant, a.toyline, a.dial, images)
    start = time.time()
    try:
        results, pin_problems = run_all(a.toyline, os.path.abspath(a.dial), images)
    except ContainerLeft as e:
        print("check-interop: STOPPED: %s; it was not removed" % e)
        return 1
    if a.results_json:
        with open(a.results_json, "w") as f:
            json.dump({"results": {"/".join(k): v for k, v in results.items()},
                       "pin_problems": pin_problems}, f)
    failed = report(results)
    total = len(results)
    print("check-interop: %d of %d checks passed (%.0fs)" % (total - failed, total, time.time() - start))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
