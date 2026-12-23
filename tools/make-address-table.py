#!/usr/bin/env python3
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Net.
#
# Ghoti.io Net is free software: you can redistribute it and/or modify it under
# the terms of the GNU Lesser General Public License version 3 as published by
# the Free Software Foundation.
#
# Ghoti.io Net is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Write src/address/special.inc, the classes of the special-purpose addresses,
from IANA's two registries of them.

  make-address-table.py fetch DIR   download the registries into DIR
  make-address-table.py write DIR   write the table from DIR
  make-address-table.py check DIR   fail unless the table is what DIR gives

The registries are pinned by hash below. IANA changes them in place, so a
download that does not match is a registry to read: see what changed, give any
new block a class here if RESERVED is not the right one, and change the pin.
That is also why no other gate fetches them.

A block that IANA does not call globally reachable is RESERVED unless CLASSES
says otherwise. One that it does is public unless CLASSES says otherwise. A name
in CLASSES or CARRIED that the registries no longer have is an error.
"""

import csv
import hashlib
import ipaddress
import os
import re
import sys
import urllib.request

BASE = "https://www.iana.org/assignments/"
REGISTRIES = [
    (4, "iana-ipv4-special-registry-1.csv", "iana-ipv4-special-registry/",
     "eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b"),
    (6, "iana-ipv6-special-registry-1.csv", "iana-ipv6-special-registry/",
     "bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66"),
]

CLASSES = {
    "0.0.0.0/8": "UNSPECIFIED",
    "0.0.0.0/32": "UNSPECIFIED",
    "::/128": "UNSPECIFIED",
    "127.0.0.0/8": "LOOPBACK",
    "::1/128": "LOOPBACK",
    "169.254.0.0/16": "LINK_LOCAL",
    "fe80::/10": "LINK_LOCAL",
    "10.0.0.0/8": "PRIVATE",
    "100.64.0.0/10": "PRIVATE",
    "172.16.0.0/12": "PRIVATE",
    "192.168.0.0/16": "PRIVATE",
    "64:ff9b:1::/48": "PRIVATE",
    "fc00::/7": "PRIVATE",
    "255.255.255.255/32": "MULTICAST",
    # Globally reachable, says IANA, and anycast: what answers is a server of
    # the caller's own network, its address translator for one.
    "192.0.0.9/32": "RESERVED",
    "192.0.0.10/32": "RESERVED",
    "2001:1::1/128": "RESERVED",
    "2001:1::2/128": "RESERVED",
    "2001:1::3/128": "RESERVED",
}

# Blocks whose addresses carry an IPv4 one, which class.c judges instead.
CARRIED = {"::ffff:0:0/96", "64:ff9b::/96", "2002::/16"}

# What the registries do not hold.
OTHERS = [
    ("169.254.169.254/32", "METADATA", "cloud metadata"),
    ("169.254.170.2/32", "METADATA", "cloud metadata, for containers"),
    ("100.100.100.200/32", "METADATA", "cloud metadata"),
    ("168.63.129.16/32", "METADATA", "cloud metadata"),
    ("192.0.0.192/32", "METADATA", "cloud metadata"),
    ("fd00:ec2::254/128", "METADATA", "cloud metadata"),
    ("224.0.0.0/4", "MULTICAST", "Multicast, RFC 5771"),
    ("ff00::/8", "MULTICAST", "Multicast, RFC 4291"),
    ("fec0::/10", "PRIVATE", "Site-local, deprecated, RFC 3879"),
]

TABLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "src", "address", "special.inc")


def die(text):
    sys.exit("make-address-table.py: " + text)


def read(directory):
    rows, seen = [], set()
    for version, name, _, pin in REGISTRIES:
        path = os.path.join(directory, name)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            die("%s; the fetch command downloads it" % e)
        got = hashlib.sha256(data).hexdigest()
        if got != pin:
            die("%s hashes as %s, not as pinned: IANA changed it" % (path, got))
        for row in csv.DictReader(data.decode("utf-8").splitlines()):
            reach = re.sub(r"\s*\[\d+\]", "", row["Globally Reachable"]).strip()
            if reach not in ("True", "False", "N/A", ""):
                die("%s: %r is not a known answer" % (row["Address Block"], reach))
            for block in row["Address Block"].split(","):
                block = re.sub(r"\s*\[\d+\]", "", block).strip()
                net = ipaddress.ip_network(block)
                if net.version != version or block in seen:
                    die("%s is not expected in %s" % (block, name))
                seen.add(block)
                if block in CARRIED:
                    continue
                cls = CLASSES.get(block, None if reach == "True" else "RESERVED")
                rfc = ", ".join(re.findall(r"RFC \d+", row["RFC"]))
                rows.append((net, cls, row["Name"].strip('"')
                             + (", " + rfc if rfc else "")))
    gone = (set(CLASSES) | CARRIED) - seen
    if gone:
        die("not in the registries: " + ", ".join(sorted(gone)))
    for block, cls, note in OTHERS:
        if block in seen:
            die("%s is in the registries now" % block)
        rows.append((ipaddress.ip_network(block), cls, note))
    # The longest prefix first, so that the first match is the narrowest.
    rows.sort(key=lambda r: (r[0].version, -r[0].prefixlen, int(r[0].network_address)))
    return rows


def render(rows):
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        notice = f.read().split("\n#\n", 1)[1].split('\n"""', 1)[0]
    out = ["/*"]
    out += [(" *" + line[1:]).rstrip() for line in notice.split("\n")]
    out += [" */", "", "/**", " * @file", " *",
            " * The classes of the special-purpose addresses. Written by",
            " * tools/make-address-table.py from IANA's registries, of these SHA-256:", " *"]
    for _, name, _, pin in REGISTRIES:
        out += [" *   " + name, " *   " + pin]
    out += [" *", " * The longest prefix comes first. Class 0 is a public address.", " */", ""]
    for version in (4, 6):
        out.append("static const SpecialBlock SPECIAL_V%d[] = {" % version)
        for net, cls, note in rows:
            if net.version != version:
                continue
            octets = net.network_address.packed[:max(1, (net.prefixlen + 7) // 8)]
            out.append("  // %s: %s" % (net, note))
            text = ", ".join("0x%02x" % b if version == 6 else str(b) for b in octets)
            line = "  {{%s}, %d, %s}," % (
                text, net.prefixlen, "GNIO_ADDRESS_" + cls if cls else "0")
            if len(line) > 80:
                cut = line.rfind(", ", 0, 78) + 1
                line = line[:cut] + "\n    " + line[cut:]
            out.append(line)
        out += ["};", ""]
    return "\n".join(out[:-1]) + "\n"


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("fetch", "write", "check"):
        sys.exit(__doc__)
    what, directory = sys.argv[1:]
    if what == "fetch":
        os.makedirs(directory, exist_ok=True)
        for _, name, folder, _ in REGISTRIES:
            with urllib.request.urlopen(BASE + folder + name, timeout=60) as r:
                data = r.read()
            with open(os.path.join(directory, name), "wb") as f:
                f.write(data)
        read(directory)
        return
    text = render(read(directory))
    if what == "write":
        with open(TABLE, "w", encoding="utf-8") as f:
            f.write(text)
        return
    with open(TABLE, encoding="utf-8") as f:
        if f.read() != text:
            die("src/address/special.inc is not what the registries give; run write")
    print("make-address-table.py: the table agrees with the registries")


if __name__ == "__main__":
    main()
