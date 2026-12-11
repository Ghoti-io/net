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
"""Interop: this library's TLS server against OpenSSL and GnuTLS clients.

    interop.py --toyline PATH [--plant NAME] [--anchors] [--list]

The server is examples/toyline, run on this side with the credentials in
tests/data/tls. The clients are not linked: each runs in a container (podman
by default, or $GHOTI_CONTAINER_ENGINE), on the host network, from the images
pinned in containers/IMAGES - `openssl s_client` and `gnutls-cli`.

Four cases: each client, with TLS from the first byte and with the upgrade
of an SMTP-shaped STARTTLS (`s_client -starttls smtp`,
`gnutls-cli --starttls-proto=smtp`). Each case makes five checks, each a
connection of its own:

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
                that offers AES-GCM, so the refusal is the suite's.

Before each case the client's own version string is read from the image and
compared with IMAGES; a difference fails the case, and so does a missing
image. Nothing is skipped.

--plant NAME builds a scratch copy of the tree with one defect planted (see
PLANTS), runs every case against the planted toyline, and succeeds only when
each check the plant names fails. --anchors checks that every plant still
applies exactly once, without building anything.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PKI = os.path.join(ROOT, "tests", "data", "tls")
IMAGES_FILE = os.path.join(HERE, "containers", "IMAGES")
ENGINE = os.environ.get("GHOTI_CONTAINER_ENGINE", "podman")
CLIENT_TIMEOUT = 40
TOKEN = "interop-line"

CHECKS = ["alpn", "unknown-name", "absent-name", "nist-chacha", "nist-aes"]

# Each plant: the file, the text, its replacement (as many pairs as needed),
# and the checks that must fail under it, as (client, mode, check).
STARTTLS_CASES = [("openssl", "starttls"), ("gnutls", "starttls")]
ALL_CASES = [(c, m) for c in ("openssl", "gnutls") for m in ("implicit", "starttls")]
PLANTS = {
    # The 220 is sent after the switch, under TLS, so a client waiting for
    # it in the clear never starts the handshake.
    "interop-starttls-plaintext": (
        "examples/toyline.c",
        [('      // The reply goes first, in the clear; the handshake follows it.\n'
          '      reply(t, "220 ready");\n'
          '      return true;',
          '      return true;'),
         ('  Line * t = ctx;\n  t->in_tls = true;\n}',
          '  Line * t = ctx;\n  t->in_tls = true;\n  reply(t, "220 ready");\n}')],
        [(c, m, "alpn") for c, m in STARTTLS_CASES]),
    # The listener's protocols never reach the TLS context.
    "interop-no-alpn": (
        "src/tls/endpoint.c",
        [("  cfg->alpn = s->alpn;\n  cfg->alpn_count = s->alpn_count;",
          "  cfg->alpn = NULL;\n  cfg->alpn_count = 0;")],
        [(c, m, "alpn") for c, m in ALL_CASES]),
    # Strict SNI off by default: an unknown name is served.
    "interop-sni-not-strict": (
        "src/tls/endpoint.c",
        [("  default:\n    return has_named_identity(s->config);",
          "  default:\n    return false;")],
        [(c, m, "unknown-name") for c, m in ALL_CASES]),
    # The NIST preset lets ChaCha20-Poly1305 through.
    "interop-nist-chacha": (
        "src/tls/endpoint.c",
        [("    GTLS_SUITE_AES_256_GCM_SHA384,\n};",
          "    GTLS_SUITE_AES_256_GCM_SHA384,\n    GTLS_SUITE_CHACHA20_POLY1305_SHA256,\n};")],
        [(c, m, "nist-chacha") for c, m in ALL_CASES]),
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


def check_pin(name, pin):
    """None when the image is present and says the pinned version; else why not."""
    try:
        r = subprocess.run([ENGINE, "run", "--rm", pin["image"], VERSION_COMMAND[name]],
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "%s: cannot run %s: %s" % (name, pin["image"], e)
    said = r.stdout.strip()
    if r.returncode != 0:
        return "%s: %s did not run its version probe (status %d): %s" % (
            name, pin["image"], r.returncode, r.stderr.strip()[-300:])
    if said != pin["version"]:
        return "%s: drift: the image says %r, IMAGES pins %r" % (name, said, pin["version"])
    r = subprocess.run([ENGINE, "image", "inspect", "--format", "{{.Id}}", pin["image"]],
                       capture_output=True, text=True)
    got = r.stdout.strip()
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
        args = [toyline, "--pki", PKI, "--alpn", "toy"]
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
        return self.proc.returncode, self.proc.stderr.read()


def client_command(client, pin, mode, port, check):
    """The container command for one check."""
    base = [ENGINE, "run", "--rm", "-i", "--network", "host",
            "-v", "%s:/pki:ro,z" % PKI, pin["image"]]
    name = {"unknown-name": "unknown.test", "absent-name": None}.get(check, "toy.test")
    chacha = check == "nist-chacha"
    if client == "openssl":
        cmd = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port,
               "-CAfile", "/pki/root.pem", "-verify_return_error", "-ign_eof"]
        if mode == "starttls":
            cmd += ["-starttls", "smtp"]
        if name:
            cmd += ["-servername", name, "-verify_hostname", "toy.test"]
        else:
            cmd += ["-noservername", "-verify_hostname", "toy.test"]
        if check == "alpn":
            cmd += ["-alpn", "toy"]
        if chacha:
            cmd += ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]
        elif check == "nist-aes":
            cmd += ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    else:
        cmd = ["gnutls-cli", "-p", str(port), "--x509cafile", "/pki/root.pem",
               "--verify-hostname", "toy.test"]
        if mode == "starttls":
            cmd += ["--starttls-proto=smtp"]
        if name:
            cmd += ["--sni-hostname", name]
        else:
            cmd += ["--disable-sni"]
        if check == "alpn":
            cmd += ["--alpn", "toy"]
        if chacha:
            cmd += ["--priority", "NORMAL:-CIPHER-ALL:+CHACHA20-POLY1305:-VERS-ALL:+VERS-TLS1.3"]
        elif check == "nist-aes":
            cmd += ["--priority", "NORMAL:-CIPHER-ALL:+AES-128-GCM:-VERS-ALL:+VERS-TLS1.3"]
        cmd += ["127.0.0.1"]
    return base + cmd


def echoed(out):
    return ("250 %s" % TOKEN) in out and "221 bye" in out


def judge(client, check, out, status):
    """None when the check passed; else why not."""
    if check in ("alpn", "absent-name", "nist-aes"):
        if not echoed(out):
            return "the line was not echoed (status %s)" % status
        if check == "alpn":
            said = (re.search(r"^ALPN protocol: (\S+)", out, re.M) if client == "openssl"
                    else re.search(r"^- Application protocol: (\S+)", out, re.M))
            if not said or said.group(1) != "toy":
                return "the protocol chosen was %s, not toy" % (said.group(1) if said else "none")
        if client == "openssl" and "Verify return code: 0 (ok)" not in out:
            return "the certificate did not verify"
        return None
    alert = 112 if check == "unknown-name" else 40
    if ("250 %s" % TOKEN) in out:
        return "served, where the handshake must be refused with alert %d" % alert
    if client == "openssl":
        seen = re.search(r"SSL alert number %d\b" % alert, out)
    else:
        seen = re.search(r"Received alert \[%d\]" % alert, out)
    if not seen:
        return "refused, but not with alert %d:\n%s" % (alert, out.strip()[-400:])
    return None


def run_check(client, pin, mode, server, check):
    cmd = client_command(client, pin, mode, server.port, check)
    feed = "ECHO %s\r\nQUIT\r\n" % TOKEN
    try:
        r = subprocess.run(cmd, input=feed, capture_output=True, text=True,
                           timeout=CLIENT_TIMEOUT)
        out, status = r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as e:
        def text(b):
            return b.decode(errors="replace") if isinstance(b, bytes) else (b or "")
        out, status = text(e.stdout) + text(e.stderr), "timeout"
    return judge(client, check, out, status)


def run_all(toyline, images):
    """Every case; returns ({(client, mode, check): None or why it failed},
    the pin problems: a list, empty when both images are the pinned ones)."""
    results = {}
    pin_problems = []
    servers = {}
    try:
        for mode in ("implicit", "starttls"):
            for nist in (False, True):
                servers[(mode, nist)] = Server(toyline, mode == "starttls", nist)
        for client in ("openssl", "gnutls"):
            pin = images[client]
            drift = check_pin(client, pin)
            if drift:
                pin_problems.append(drift)
            for mode in ("implicit", "starttls"):
                for check in CHECKS:
                    key = (client, mode, check)
                    if drift:
                        results[key] = drift
                        continue
                    server = servers[(mode, check.startswith("nist"))]
                    results[key] = run_check(client, pin, mode, server, check)
    finally:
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


def apply_plant(root, name):
    rel, edits, _ = PLANTS[name]
    path = os.path.join(root, rel)
    with open(path) as f:
        text = f.read()
    for old, new in edits:
        n = text.count(old)
        if n != 1:
            return "plant %s: its text occurs %d times in %s (a stale plant)" % (name, n, rel)
        text = text.replace(old, new)
    with open(path, "w") as f:
        f.write(text)
    return None


def anchors():
    bad = 0
    for name in sorted(PLANTS):
        rel, edits, _ = PLANTS[name]
        with open(os.path.join(ROOT, rel)) as f:
            text = f.read()
        for old, _new in edits:
            if text.count(old) != 1:
                print("check-interop-anchors: %s: its text occurs %d times in %s"
                      % (name, text.count(old), rel))
                bad += 1
            text = text.replace(old, _new)
    if bad:
        return 1
    print("check-interop-anchors: each of the %d interop plants applies exactly once" % len(PLANTS))
    return 0


def plant_run(name, toyline, images):
    if name not in PLANTS:
        print("unknown plant %r; the plants are: %s" % (name, ", ".join(sorted(PLANTS))))
        return 2
    rel_bin = os.path.relpath(os.path.abspath(toyline), ROOT)
    if rel_bin.startswith(".."):
        print("plant %s: --toyline must be inside the tree, to be rebuilt in the copy" % name)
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
        args = ["make", rel_bin, "-j2"]
        if os.environ.get("PREFIX"):
            args.append("PREFIX=%s" % os.environ["PREFIX"])
        build = subprocess.run(args, cwd=scratch, capture_output=True, text=True)
        planted = os.path.join(scratch, rel_bin)
        if build.returncode != 0 or not os.path.exists(planted):
            print("plant %s: the planted copy did not build:\n%s" % (name, build.stderr[-800:]))
            return 1
        print("interop plant %s:" % name)
        results, pin_problems = run_all(planted, images)
        report(results)
        if pin_problems:
            print("interop plant %s: nothing was tested: %s" % (name, "; ".join(pin_problems)))
            return 1
        must = PLANTS[name][2]
        missed = [k for k in must if results.get(k) is None]
        if missed:
            print("interop plant %s: NOT caught; these passed: %s"
                  % (name, ", ".join("/".join(k) for k in missed)))
            return 1
        print("interop plant %s: caught by %s" % (name, ", ".join("/".join(k) for k in must)))
        return 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--toyline", help="the toyline program to serve with")
    p.add_argument("--plant", help="plant this defect in a scratch copy and require it be caught")
    p.add_argument("--anchors", action="store_true", help="check that every plant applies once")
    p.add_argument("--list", action="store_true", help="list the checks and plants")
    a = p.parse_args()
    if a.anchors:
        return anchors()
    if a.list:
        for client, mode in ALL_CASES:
            for check in CHECKS:
                print("%s/%s/%s" % (client, mode, check))
        for name in sorted(PLANTS):
            print("plant %s" % name)
        return 0
    if not a.toyline:
        p.error("--toyline is required")
    images = read_images()
    if a.plant:
        return plant_run(a.plant, a.toyline, images)
    start = time.time()
    results, _ = run_all(a.toyline, images)
    failed = report(results)
    total = len(results)
    print("check-interop: %d of %d checks passed (%.0fs)" % (total - failed, total, time.time() - start))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
