#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Write the seed corpus of fuzz_net_stream.

Each seed is a small scripted session in the harness's input format (see the
comment at the top of tests/fuzz/fuzz_net_stream.cpp), chosen so that the
corpus reaches every mechanism the harness checks: the output bound under a
slow reader, the holding read with a close and with a reset, the half-close,
a deadline, a progress rule, a budget too small for the read buffer, and a
line longer than the toy protocol's limit; and the protocol's own calls: a
write-progress rule, writes of chosen sizes, a close, a destroy from inside a
callback and from the test, a wall-clock jump, transport errors, and the
staged close ending each of its three ways. Run from
the library's root:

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


def main():
    root = os.path.join('tests', 'fuzz', 'corpus', 'net_stream')
    os.makedirs(root, exist_ok=True)
    for name, data in sorted(SEEDS.items()):
        with open(os.path.join(root, name), 'wb') as f:
            f.write(data)


if __name__ == '__main__':
    main()
