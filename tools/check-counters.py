#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Fail if a count can be changed or read other than atomically.

Each count is a GNIO_Counter (src/observe/counter_internal.h), whose one
member is `value`. This requires that

  - no file under src/ names `.value` or `->value` outside the three
    functions that add, subtract and read one;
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
    for p in problems:
        print("check-counters: %s" % p, file=sys.stderr)
    if not problems:
        print("check-counters: every count goes through the atomic functions")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
