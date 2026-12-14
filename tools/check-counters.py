#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Fail if a count can be changed or read other than atomically.

Each count is a GNIO_Counter (src/observe/counter_internal.h), whose one
member is `value`. This requires that

  - no file under src/ names `.value` or `->value` outside the three
    functions that add, subtract and read one;
  - no file that includes a counter's declaration copies, sets or compares
    a counter's memory, or casts one to a plain integer pointer, which would
    change or read it without naming the member;
  - each of those three calls its atomic operation on it;
  - the member is declared with the explicit 8-byte alignment the atomics
    need on a 32-bit host, where no compiler error would say it was gone.

A plain `counter.value++` is a data race no test is sure to see, which is why
this reads the source instead.

Usage: check-counters.py [library root]
"""

import re
import sys
from pathlib import Path

HEADER = Path("src/observe/counter_internal.h")
HELPERS = {
    "gnio_counter_add": "gcu_atomic_fetch_add_u64(&c->value, n)",
    "gnio_counter_sub": "gcu_atomic_fetch_sub_u64(&c->value, n)",
    "gnio_counter_read": "gcu_atomic_load_relaxed_u64(&c->value)",
}
DECLARATION = "GNIO_ALIGNAS8 uint64_t value;"
ACCESS = re.compile(r"(\.|->)\s*value\b")
# The names a counter, or a set of them, goes by, and whatever a file
# declares as a pointer to one.
NAMES = {"counts", "conns", "counters", "GNIO_Counter", "GNIO_ConnCounters"}
POINTER = re.compile(r"\bGNIO_(?:Conn)?Counters?\s*\*\s*(?:const\s+)?(\w+)")
MEMORY = re.compile(r"\bmem(?:cpy|move|set|cmp)\s*\(")
PLAIN_CAST = re.compile(r"\(\s*(?:const\s+)?u?int(?:64|32)?_t\s*\*\s*\)")
# Files that name a counter's declaration, directly or through another.
INCLUDES = re.compile(r'#include "[^"]*(?:counter|conn|server)_internal\.h"')


def arguments(text, start):
    """The text of the call's arguments, from just after its parenthesis."""
    depth, i = 1, start
    while i < len(text) and depth:
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        i += 1
    return text[start:i - 1]


def without_comments(text):
    """The text with comments blanked, the lines where they were."""
    return re.sub(r"/\*.*?\*/|//[^\n]*",
                  lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)


def by_memory(path, text):
    """Where a counter is reached without its member's name."""
    if not INCLUDES.search(text):
        return
    code = without_comments(text)
    names = NAMES | set(POINTER.findall(code))
    word = re.compile(r"\b(?:%s)\b" % "|".join(sorted(names)))
    for m in MEMORY.finditer(code):
        if word.search(arguments(code, m.end())):
            yield code.count("\n", 0, m.start()) + 1
    for m in PLAIN_CAST.finditer(code):
        statement = code[m.end():code.find(";", m.end())]
        if word.search(statement):
            yield code.count("\n", 0, m.start()) + 1


def body_of(text, name):
    """The span of the braces of the function `name`, or None."""
    m = re.search(r"\b%s\([^)]*\)\s*\{" % name, text)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        i += 1
    return m.end(), i


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    header = (root / HEADER).read_text()
    problems = []
    spans = []
    for name, call in HELPERS.items():
        span = body_of(header, name)
        if span is None:
            problems.append("%s: no function %s" % (HEADER, name))
            continue
        spans.append(span)
        if call not in header[span[0]:span[1]]:
            problems.append("%s: %s does not call %s" % (HEADER, name, call))
    if DECLARATION not in header:
        problems.append(
            "%s: the counter's member is not declared `%s`" % (HEADER, DECLARATION))
    sources = sorted(p for p in (root / "src").rglob("*") if p.suffix in (".c", ".h"))
    if not sources:
        problems.append("no source files under src/")
    for path in sources:
        text = path.read_text()
        for m in ACCESS.finditer(text):
            if path == root / HEADER and any(a <= m.start() < b for a, b in spans):
                continue
            problems.append(
                "%s:%d: a counter's value is touched outside its functions"
                % (path.relative_to(root), text.count("\n", 0, m.start()) + 1))
        for line in by_memory(path, text):
            if path != root / HEADER:
                problems.append(
                    "%s:%d: a counter is reached other than by its functions"
                    % (path.relative_to(root), line))
    for p in problems:
        print("check-counters: %s" % p, file=sys.stderr)
    if not problems:
        print("check-counters: every count goes through the atomic functions")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
