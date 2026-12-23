#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Write the seed corpora of fuzz_net_stream, fuzz_net_proxy, fuzz_net_pool and
fuzz_net_tunnel.

Each fuzz_net_stream seed is a small scripted session in the harness's input format (see the
comment at the top of tests/fuzz/fuzz_net_stream.cpp), chosen so that the
corpus reaches every mechanism the harness checks: the output bound under a
slow reader, the holding read with a close and with a reset, the half-close,
a deadline, a progress rule, a budget too small for the read buffer, and a
line longer than the toy protocol's limit; and the protocol's own calls: a
write-progress rule, writes of chosen sizes, a close, a destroy from inside a
callback and from the test, a wall-clock jump, transport errors, and the
staged close ending each of its three ways.

Each fuzz_net_proxy seed is the first bytes of a connection behind the options
byte (see the comment at the top of tests/fuzz/fuzz_net_proxy.cpp): headers a
real sender wrote (HAProxy 3.0.11, with and without its checksum and unique
ID), each version 1 form, each version 2 command, family and transport, and
the malformed ones each invariant is about: a line too long, a field that
overruns, a wrong checksum, an undefined family, a unique ID one byte too
long, and bytes that are no header at all.

Each fuzz_net_pool seed is a walk over two pools (see step() in
tests/pool_walk.h): connections shared, waited for, refused, idle past their
time, closed for another pool's sake, and drained. Run from the library's root:

    tools/make-fuzz-seeds.py

It overwrites the seeds it names and leaves any other corpus file alone.
"""

import os

(SEND, ADVANCE, PEER_READ, FIN, RESET, PAUSE, RESUME, SHUT, DEADLINE,
 WRITE_RULE, CLOSE, DESTROY_IN_CALLBACK, WALL_JUMP, WRITE, DESTROY_BY_CALL,
 READ_ERROR, WRITE_ERROR, STAGED_CLOSE) = range(18)


def opt(hold=3, output=3, budget=3, slow_peer=False, progress=None):
    """The options byte, then the four progress bytes if a rule is set."""
    b = hold | (output << 2) | (budget << 4)
    b |= 0x40 if slow_peer else 0
    out = bytearray()
    if progress is not None:
        b |= 0x80
        out += bytes(progress)
    return bytearray([b]) + out


def send(data):
    out = bytearray()
    for i in range(0, len(data), 64):
        chunk = data[i:i + 64]
        out += bytes([SEND, len(chunk) - 1]) + chunk
    return out


def op(code, *args):
    return bytearray([code, *args])


SEEDS = {
    'session': opt() + send(b'EHLO a\r\nNOOP\r\nECHO hi\r\nSTARTTLS\r\n')
    + send(b'FROB\r\nQUIT\r\n') + op(FIN),
    'slow-reader': opt(hold=1, output=1, budget=2, slow_peer=True)
    + send(b'BIG 100\nBIG 20\nNOOP\nECHO x\n') + op(PEER_READ, 4)
    + op(PEER_READ, 20) + op(PEER_READ, 255) + op(FIN) + op(PEER_READ, 255),
    'pause-hangup': opt(hold=0) + op(PAUSE) + send(b'NOOP\nNOOP\nNOOP\n')
    + op(FIN) + op(RESUME),
    'pause-reset': opt() + op(PAUSE) + send(b'ECHO a\n') + op(RESET)
    + op(RESUME),
    'half-close': opt(slow_peer=True) + send(b'ECHO a\n') + op(SHUT)
    + send(b'ECHO b\n') + op(PEER_READ, 10) + op(FIN),
    'deadline': opt() + op(DEADLINE, 5) + send(b'NOOP\n') + op(ADVANCE, 4)
    + op(ADVANCE, 20) + send(b'NOOP\n'),
    'progress': opt(progress=[0, 10, 5, 20]) + send(b'NO')
    + op(ADVANCE, 15) + send(b'OP\n') + op(ADVANCE, 40),
    'tiny-budget': opt(hold=3, budget=0) + send(b'NOOP\n'),
    # One block larger than the whole budget, asked for by a connection that
    # fits in it.
    'block-past-budget': opt(hold=0, budget=0, slow_peer=True)
    + op(WRITE, 64, 0),
    'long-line': opt(hold=1) + send(b'ECHO ' + b'A' * 300 + b'\n'),
    'write-rule': opt(slow_peer=True) + op(WRITE_RULE, 0, 10, 5, 0)
    + op(WRITE, 2, 0) + op(ADVANCE, 15) + op(PEER_READ, 1)
    + op(ADVANCE, 40),
    'protocol-close': opt() + send(b'NOOP\n') + op(CLOSE, 5)
    + send(b'NOOP\n'),
    'destroy-in-callback': opt() + op(DESTROY_IN_CALLBACK)
    + send(b'NOOP\n') + send(b'NOOP\n'),
    'destroy-in-on-end': opt() + op(DESTROY_IN_CALLBACK) + op(RESET),
    'destroy-by-call': opt() + send(b'ECHO a\n') + op(DESTROY_BY_CALL)
    + send(b'NOOP\n'),
    'wall-jump': opt() + op(DEADLINE, 50) + op(WALL_JUMP, 255)
    + op(ADVANCE, 20) + op(WALL_JUMP, 0) + op(ADVANCE, 200),
    'sized-writes': opt(output=1, slow_peer=True) + op(WRITE, 1, 10)
    + op(WRITE, 0, 63) + op(PEER_READ, 255) + op(WRITE, 255, 63)
    + op(PEER_READ, 255),
    'small-output': opt(output=0) + op(WRITE, 0, 10),
    'read-error': opt() + send(b'NOOP\n') + op(READ_ERROR),
    'write-error': opt(slow_peer=True) + op(WRITE, 0, 30) + op(WRITE_ERROR)
    + op(PEER_READ, 10),
    'staged-close': opt(slow_peer=True) + send(b'ECHO a\n')
    + op(STAGED_CLOSE, 10, 4) + send(b'NOOP\n') + op(PEER_READ, 20)
    + op(ADVANCE, 2) + op(FIN),
    'staged-close-timeout': opt() + op(WRITE, 0, 20) + op(STAGED_CLOSE, 2, 4)
    + op(ADVANCE, 3) + op(ADVANCE, 3),
    'staged-close-limit': opt(hold=0) + op(PAUSE) + send(b'ECHO a\n')
    + op(STAGED_CLOSE, 50, 1) + send(b'A' * 40),
}


SIG2 = bytes([0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49,
              0x54, 0x0A])
TCP4 = bytes([192, 0, 2, 1, 198, 51, 100, 7, 0xD4, 0x31, 0x01, 0xBB])


def v2(cmd, fam, body):
    return SIG2 + bytes([cmd, fam]) + len(body).to_bytes(2, 'big') + body


def tlv(t, value):
    return bytes([t]) + len(value).to_bytes(2, 'big') + value


def raw(b):
    """Options byte 0: the bytes as they are."""
    return bytes([0]) + b


def fixed(b):
    """Options byte 4: any checksum field gets the right checksum."""
    return bytes([4]) + b


PROXY_SEEDS = {
    'haproxy-v1-tcp4': raw(bytes.fromhex(
        '50524f58592054435034203132372e302e302e31203132372e302e302e3120'
        '34303030332038303033') + b'\r\nhello\n'),
    'haproxy-v1-tcp6': raw(b'PROXY TCP6 ::1 ::1 40004 8004\r\nhello\n'),
    'haproxy-v2-tcp4': raw(bytes.fromhex(
        '0d0a0d0a000d0a515549540a2111000c7f0000017f0000019c451f45')
        + b'hello\n'),
    'haproxy-v2-crc-tcp4': raw(bytes.fromhex(
        '0d0a0d0a000d0a515549540a211100137f0000017f0000019c411f41'
        '0300045fa9d775') + b'hello\n'),
    'haproxy-v2-crc-tcp6': raw(bytes.fromhex(
        '0d0a0d0a000d0a515549540a2121002b' + '00' * 15 + '01' + '00' * 15
        + '01' + '9c421f420300049334a44e') + b'hello\n'),
    'haproxy-v2-crc-unique-id': raw(bytes.fromhex(
        '0d0a0d0a000d0a515549540a211100447f0000017f0000019c461f46'
        '0300041bf4d07d05002e37463030303030313a394334365f37463030'
        '303030313a314634365f36423141384535365f303030353a30303039')
        + b'hello\n'),
    'v1-unknown': raw(b'PROXY UNKNOWN\r\nGET /'),
    'v1-unknown-rest': raw(b'PROXY UNKNOWN ff::1 1.2.3.4 9 9\r\n'),
    'v1-tcp6-forms': raw(b'PROXY TCP6 2001:db8::1 ::ffff:192.0.2.1 1 65535'
                         b'\r\n'),
    'v1-longest': raw(b'PROXY UNKNOWN ' + b'x' * 91 + b'\r\n'),
    'v1-too-long': raw(b'PROXY UNKNOWN ' + b'x' * 104 + b'\r\n'),
    'v1-leading-zero': raw(b'PROXY TCP4 1.2.3.4 1.2.3.4 01 2\r\n'),
    'v1-lf-only': raw(b'PROXY TCP4 1.2.3.4 1.2.3.4 1 2\n'),
    'v1-prefix': bytes([1]) + b'TCP4 10.0.0.1 10.0.0.2 1 2\r\n',
    'v2-local': raw(v2(0x20, 0x00, b'')),
    'v2-local-junk': raw(v2(0x20, 0x47, b'\xab' * 9)),
    'v2-unspec': raw(v2(0x21, 0x00, b'\x01' * 5)),
    'v2-udp4': raw(v2(0x21, 0x12, TCP4)),
    'v2-unix': raw(v2(0x21, 0x31, bytes(216) + tlv(0x04, b'abc'))),
    'v2-tcp6': raw(v2(0x21, 0x21, bytes(36))),
    'v2-fields': fixed(v2(0x21, 0x11, TCP4 + tlv(0x01, b'h2')
                          + tlv(0x02, b'example.com') + tlv(0x03, bytes(4))
                          + tlv(0x05, b'u' * 128) + tlv(0x20, bytes(9)))),
    'v2-bad-checksum': raw(v2(0x21, 0x11, TCP4 + tlv(0x03, b'\0\0\0\1'))),
    'v2-short-checksum': raw(v2(0x21, 0x11, TCP4 + tlv(0x03, b'\0\0\0'))),
    'v2-two-checksums': fixed(v2(0x21, 0x11, TCP4 + tlv(0x03, bytes(4))
                                 + tlv(0x03, bytes(4)))),
    'v2-field-overrun': raw(v2(0x21, 0x11, TCP4 + tlv(0x04, b'abcd')[:-2])),
    'v2-field-cut': raw(v2(0x21, 0x11, TCP4 + b'\x04\x00')),
    'v2-unique-id-over': raw(v2(0x21, 0x11, TCP4 + tlv(0x05, b'u' * 129))),
    'v2-undefined-family': raw(v2(0x21, 0x41, TCP4)),
    'v2-undefined-family-long': raw(v2(0x21, 0x41, bytes(216))),
    'v2-undefined-transport': raw(v2(0x21, 0x13, TCP4)),
    'v2-short-block': raw(v2(0x21, 0x21, bytes(35))),
    'v2-bad-command': raw(v2(0x22, 0x11, TCP4)),
    'v2-prefix': bytes([3]) + bytes([0, 12]) + TCP4,
    'v1-protocol-refused': raw(b'PROXY Q'),
    'v1-field-refused': raw(b'PROXY TCP4 \x01'),
    'v1-tcp6-v4-tail': raw(b'PROXY TCP6 1:2:3:4:5:6:1.2.3.4 ::1 0 65535\r\n'),
    'v1-tcp6-v4-tail-late': raw(b'PROXY TCP6 1:2:3:4:5:6:7:1.2.3.4 ::1 1 2'
                                b'\r\n'),
    'v2-local-checksum': fixed(v2(0x20, 0x00, tlv(0x03, bytes(4)))),
    'v2-local-bad-checksum': raw(v2(0x20, 0x00, tlv(0x03, b'\0\0\0\1'))),
    'v2-local-tcp4-bad-checksum': raw(v2(0x20, 0x11, TCP4
                                         + tlv(0x03, b'\0\0\0\1'))),
    'v2-unspec-checksum': fixed(v2(0x21, 0x00, tlv(0x03, bytes(4)))),
    'v2-unspec-bad-checksum': raw(v2(0x21, 0x00, tlv(0x03, b'\0\0\0\1'))),
    'v2-unspec-transport-checksum': fixed(v2(0x21, 0x10, TCP4
                                             + tlv(0x03, bytes(4)))),
    'v2-unspec-not-fields': raw(v2(0x21, 0x00, b'\x01' * 9)),
    'v2-undefined-family-216': raw(v2(0x21, 0x51, bytes(300))),
    'no-header-http': raw(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n'),
    'no-header-tls': raw(bytes([0x16, 0x03, 0x01, 0x00, 0x05]) + b'hello'),
}


# The steps of fuzz_net_pool, as step() in tests/pool_walk.h numbers them.
P_ASK, P_OPENED, P_REMOVE, P_RELEASE, P_CANCEL, P_TIME, P_NEXT, P_OTHER = (
    0, 3, 5, 6, 8, 9, 10, 11)


def pool(first, *steps):
    out = bytes([first])
    for side, code, arg in steps:
        out += bytes([side & 0x81 | code << 1, arg])
    return out


# In a step, the side is 0 or 1; with 0x80 the pools take no turn after it.
# An argument of P_ASK is a target (0 to 4) with 0x80 for no limit of time; of
# P_OPENED 0x40 is room for three uses and 0x20 for none; of P_RELEASE 0x80
# gives the use back as room; of P_OTHER below 8 drains and below 64 lets go.
POOL_SEEDS = {
    'reuse': pool(0, (0, P_ASK, 0x80), (0, P_OPENED, 0), (0, P_RELEASE, 0x80),
        (0, P_ASK, 0x80), (0, P_RELEASE, 0x80)),
    'key-cap': pool(0, *[(0x80, P_ASK, 0x80)] * 4, (0, P_ASK, 0x80),
        (0, P_OPENED, 0), (0, P_OPENED, 0), *[(0, P_RELEASE, 0x80)] * 5),
    'total-shared': pool(0, *[(0, P_ASK, 0x80 + t) for t in (0, 0, 5, 1)],
        *[(0, P_OPENED, 0)] * 4, *[(1, P_ASK, 0x80 + t) for t in (1, 2)],
        *[(0, P_RELEASE, 0x80)] * 4, (1, P_OPENED, 0), (1, P_RELEASE, 0x80)),
    'closing-counts': pool(0, *[(0, P_ASK, 0x80 + t) for t in (0, 1, 2, 3)],
        *[(0, P_OPENED, 0)] * 4, *[(0, P_RELEASE, 0x80)] * 4,
        (1, P_ASK, 0x84), (1, P_ASK, 0x80), (0, P_REMOVE, 0), (0, P_REMOVE, 1)),
    'many-uses': pool(1, *[(0x80, P_ASK, 0x80)] * 5, (0, P_TIME, 10),
        (0, P_OPENED, 0x40), (0, P_TIME, 60), (0, P_OPENED, 0x40),
        *[(0, P_RELEASE, 0x80)] * 5),
    'no-room-yet': pool(1, (0, P_ASK, 0x80), (0, P_OPENED, 0x20), (0, P_ASK, 0x80),
        (0, P_OPENED, 0)),
    'times-out': pool(0, *[(0, P_ASK, 0x10)] * 4, (0, P_TIME, 11)),
    'cancel-hands-on': pool(0, (0, P_ASK, 0x80), (0, P_ASK, 0x80), (0, P_ASK, 0x80),
        (0, P_CANCEL, 0), (0, P_OPENED, 0), (0, P_CANCEL, 0)),
    'idle-and-aged': pool(0, (0, P_ASK, 0x80), (0, P_ASK, 0x81), (0, P_OPENED, 0),
        (0, P_OPENED, 0), (0, P_RELEASE, 0x80), (0, P_TIME, 200),
        *[(0, P_TIME, 255)] * 4, (0, P_RELEASE, 0x80), (0, P_ASK, 0x81)),
    'refused-and-failed': pool(0, (0, P_NEXT, 1), (0, P_ASK, 0x80), (0, P_ASK, 0x80),
        (0, P_ASK, 0x80), (0, P_REMOVE, 0), (0, P_REMOVE, 0)),
    'ends-at-once': pool(0, (0, P_NEXT, 0xC0), *[(0, P_ASK, 0x80 + t) for t in range(4)],
        *[(0, P_OPENED, 0)] * 4, *[(0, P_RELEASE, 0x80)] * 4,
        (1, P_ASK, 0x84), (1, P_ASK, 0x80), (0, P_OTHER, 32)),
    'shorter-idle': pool(0, (0, P_ASK, 0x80), (0, P_OPENED, 0), (0, P_RELEASE, 0x80),
        (0, P_OTHER, 80), (0, P_TIME, 17)),
    'drained': pool(0, *[(0, P_ASK, 0x80)] * 4, (0, P_OPENED, 0), (1, P_ASK, 0x80),
        (0, P_OTHER, 0), (0, P_ASK, 0x80), (0, P_RELEASE, 0x80)),
}


# fuzz_net_tunnel: SOCKS5 behind an even options byte. 2 is a user, 4 to 12 the
# place, and 16 to 112 how many octets come at once.
H_USER, H_V4, H_V6, H_LONG = 2, 4, 8, 12


def socks(options, *said):
    return bytes([options]) + b''.join(bytes.fromhex(s) for s in said)


BOUND4, BOUND6 = '05000001' + '7f000001' + '1234', '05000004' + '00' * 16 + '0000'


# A connection over a hop behind an odd one: how much the place sends with the
# proxy's answer, then steps of two bytes.
def carried(first, *steps):
    return bytes([1, first]) + b''.join(bytes(s) for s in steps)


(H_SEND, H_TAKE, H_PAUSE, H_RESUME, H_WRITE, H_FINISH, H_FIN, H_RESET, H_CLOSE,
    H_DESTROY) = range(10)

HOP_SEEDS = {
    'socks-name': socks(0, '0500', BOUND4, 'aabb'),
    'socks-octet-by-octet': socks(16 | H_V4, '0500', BOUND4, 'aabb'),
    'socks-ipv6': socks(48 | H_V6, '0500', BOUND6, 'aabb'),
    'socks-long-name': socks(H_LONG, '0500', '0500000304686f73740050', '01'),
    'socks-password': socks(32 | H_USER, '0502', '0100', BOUND4, 'ff'),
    'socks-password-not-asked': socks(H_USER, '0500', BOUND4),
    'socks-password-refused': socks(H_USER, '0502', '0101'),
    'socks-password-version': socks(H_USER, '0502', '0500'),
    'socks-method-not-offered': socks(0, '0502', '0100'),
    'socks-no-method': socks(0, '05ff'),
    'socks-refused-short': socks(0, '0500', '0505'),
    'socks-refused-whole': socks(16, '0500', '0504000100000000000000'),
    'socks-version': socks(0, '0500', '0400'),
    'socks-address-type': socks(0, '0500', '05000002'),
    'socks-unfinished': socks(0, '0500', '050000030a61'),
    'carry-alone': carried(0, (H_TAKE, 255), (H_WRITE, 5), (H_FIN, 0)),
    'carry-both-ways': carried(9, (H_WRITE, 200), (H_TAKE, 90), (H_SEND, 250),
        (H_TAKE, 255), (H_WRITE, 3), (H_FINISH, 0), (H_TAKE, 255), (H_SEND, 5),
        (H_FIN, 0)),
    'carry-paused': carried(0, (H_PAUSE, 0), *[(H_SEND, 250)] * 9, (H_RESUME, 0),
        (H_PAUSE, 0), (H_SEND, 100), (H_FIN, 0), (H_RESUME, 0)),
    'carry-first-in-pieces': carried(255, (H_PAUSE, 0), (H_SEND, 255), (H_SEND, 1),
        (H_FIN, 0)),
    'carry-blocked': carried(0, *[(H_WRITE, 250)] * 8, (H_TAKE, 10), (H_WRITE, 250),
        *[(H_TAKE, 200)] * 6, (H_FINISH, 0)),
    'carry-reset': carried(3, (H_WRITE, 100), (H_SEND, 9), (H_RESET, 0), (H_WRITE, 1)),
    'carry-closed': carried(3, (H_WRITE, 100), (H_CLOSE, 0), (H_TAKE, 200)),
    'carry-end-behind-output': carried(0, (H_WRITE, 1), (H_FINISH, 0), (H_FIN, 0)),
    'carry-end-behind-pause': carried(9, (H_PAUSE, 0), (H_FINISH, 0), (H_FIN, 0)),
    'carry-destroyed': carried(200, (H_PAUSE, 0), (H_SEND, 200), (H_DESTROY, 0)),
}


def write(corpus, seeds):
    root = os.path.join('tests', 'fuzz', 'corpus', corpus)
    os.makedirs(root, exist_ok=True)
    for name, data in sorted(seeds.items()):
        with open(os.path.join(root, name), 'wb') as f:
            f.write(data)


def main():
    write('net_stream', SEEDS)
    write('net_proxy', PROXY_SEEDS)
    write('net_pool', POOL_SEEDS)
    write('net_tunnel', HOP_SEEDS)


if __name__ == '__main__':
    main()
