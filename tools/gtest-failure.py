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
"""The assertions that failed, as check-defects records them.

    gtest-failure.py LOG TEST         the failed assertions of TEST
    gtest-failure.py --fuzz LOG       the fuzz invariants that fired

For a unit test, LOG is a GoogleTest run's output and TEST a full test name
(Suite.Test). Each failure GoogleTest printed inside that test's section
(from its `[ RUN      ]` line, or under --gtest_brief the status line
before it, to its `[  FAILED  ]` line) is printed as one line, `FILE: TEXT`, where FILE is the source file GoogleTest names and TEXT
is the assertion in a form that does not change with the values the run
happened to see or the line the assertion is on:

    EXPECT_EQ(a, b) and its kind   `a == b`, the two expressions as written
    EXPECT_TRUE(x), EXPECT_FALSE   `Value of: x`
    EXPECT_LT(a, b) and the rest   `Expected: (a) < (b)`, without the values
    FAIL() << message               `Failed: message`, its first line
    anything else                  the failure's first line

For --fuzz, each `fuzz_net_*: invariant: NAME` line, as printed.

check-defects.sh records one such line for each plant and requires that it
be among these: the plant fails the assertion written for it, not merely the
test that holds it.
"""

import re
import sys

FAILURE = re.compile(r"^(.+?):(\d+): Failure$")
# GoogleTest's own status lines; `[  DEATH   ]` is not one: a death test
# prints it inside its failure.
STATUS = re.compile(r"^\[( RUN      |       OK |  FAILED  |  SKIPPED |  PASSED  |==========|----------)\]")


def blocks(lines):
    """[(file, [lines after the Failure line])] for each failure."""
    out = []
    cur = None
    for line in lines:
        m = FAILURE.match(line)
        if m:
            cur = (m.group(1), [])
            out.append(cur)
        elif STATUS.match(line):
            cur = None
        elif cur is not None:
            cur[1].append(line)
    return out


def canonical(body):
    if not body:
        return "(no text)"
    first = body[0].rstrip()
    if first == "Expected equality of these values:":
        operands = [l.strip() for l in body[1:]
                    if l.startswith("  ") and not l.startswith("    ")]
        return " == ".join(operands[:2])
    if first.startswith("Value of: "):
        return first
    m = re.match(r"^(Expected: \(.*\) (?:<|<=|>|>=|!=|==) \(.*\)), actual: ", first)
    if m:
        return m.group(1)
    if first == "Failed" and len(body) > 1 and body[1].strip():
        # FAIL() says nothing but its message.
        return "Failed: " + body[1].strip()
    return first


def section(lines, test):
    """TEST's own output: from its `[ RUN      ]` line, or (under
    --gtest_brief, which prints no RUN lines) from the status line before
    it, to its `[  FAILED  ]` line."""
    start = "[ RUN      ] %s" % test
    end = "[  FAILED  ] %s (" % test
    got = []
    for line in lines:
        if line.startswith(end):
            return got
        if line == start or STATUS.match(line):
            got = []
            continue
        got.append(line)
    return []


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--fuzz":
        with open(args[1], errors="replace") as f:
            for line in f:
                m = re.search(r"(fuzz_net_[a-z_]+: invariant: .*)$", line.rstrip("\n"))
                if m:
                    print(m.group(1))
        return 0
    if len(args) != 2:
        sys.stderr.write(__doc__)
        return 2
    with open(args[0], errors="replace") as f:
        lines = [l.rstrip("\n") for l in f]
    for path, body in blocks(section(lines, args[1])):
        print("%s: %s" % (path, canonical(body)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
