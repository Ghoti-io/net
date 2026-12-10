#!/bin/sh
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Net.
#
# Ghoti.io Net is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# check-defects: show that the tests turn red for each planted defect.
#
# A gate that has never been seen to fail is not known to be a gate. This
# copies the tree, plants one defect in the copy by an exact textual edit,
# builds it and runs the one test program (or the fuzz replay) written to
# catch it, and requires that the run FAIL and that the failure name the test
# (or the fuzz invariant) written for that defect. It first runs the unpatched
# copy, which must pass: if the control fails, every "caught" below would only
# be a build broken for another reason.
#
# The edit is checked, not assumed. A patch whose anchor text has been
# re-wrapped or renamed matches nothing and would leave a pristine copy that
# passes - reported as a surviving defect, which looks like a gap in the tests
# and is a stale patch - so an anchor that does not match exactly once is its
# own error, named as such.
#
# This file is the library's plant list: each `plant` line below is one defect
# the tests are known to catch. documentation/design.md, "Plants", says what
# each one stands for.
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> [make arguments...]
# The make arguments (PREFIX=...) are passed to every nested make.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> [make args]}"
shift 2
# Kept in a variable: inside a function "$@" is the function's own arguments.
MARGS="-j${GHOTI_CHECK_JOBS:-$(n=$(nproc 2>/dev/null || echo 4); [ "$n" -gt 4 ] && n=4; echo "$n")} $*"

# The parent make's flags (a jobserver whose descriptors this shell does not
# have, -j, variable overrides) would only confuse the nested makes; what they
# need is passed in MARGS.
unset MAKEFLAGS MFLAGS

ROOT=$(pwd)
SCRATCH="$ROOT/build/defects"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

# A copy of everything the build reads, and NOT of the build tree: this gate
# runs as a prerequisite of `make test`, so under -j the original tree can be
# half written while it is copied. The control builds from nothing in its own
# directory, and each defect copies the finished control.
copy_tree() {
  dest=$1
  mkdir -p "$dest"
  for d in src include tests tools pkgconfig documentation examples; do
    [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$dest/"
  done
  cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$dest/"
}

fail=0

copy_tree "$SCRATCH/control"
if ! ( cd "$SCRATCH/control" && "$MAKE_CMD" --no-print-directory test TEST_GATES= $MARGS \
    && "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests, so no\n' >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

# plant <name> <file> <program> <expected failure> <old> <new>
#
# <program> is a unit-test executable, whose <expected failure> is the name of
# the test that must fail, or `fuzz-replay`, whose <expected failure> is the
# invariant message the fuzz harness prints before it aborts. Only that one
# program is run: `make test` stops at the first executable that fails, so a
# defect that breaks an earlier one as well would otherwise never reach the
# test named for it.
plant() {
  name=$1 file=$2 exe=$3 expect=$4 old=$5 new=$6
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  python3 - "$dir/$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
    sys.exit(3)
open(path, "w").write(text.replace(old, new))
PY
  rc=$?
  if [ $rc -ne 0 ]; then
    printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
    fail=1
    return
  fi
  if cmp -s "$ROOT/$file" "$dir/$file"; then
    printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
    fail=1
    return
  fi
  # A fresh timestamp, so that make rebuilds the object whatever the clock.
  touch "$dir/$file"
  # The control's programs came along in the copy. One whose path did not
  # match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$dir/$BUILD_DIR"/apps/test* "$dir/$BUILD_DIR"/apps/*.a \
    "$dir/$BUILD_DIR"/apps/*.so* "$dir/$BUILD_DIR"/apps/fuzz
  if [ "$exe" = fuzz-replay ]; then
    ( cd "$dir" && "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="fuzz_net_stream: invariant: $expect"
  else
    ( cd "$dir" && "$MAKE_CMD" --no-print-directory test TEST_GATES= \
        TEST_EXECUTABLES="$BUILD_DIR/apps/$exe" $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="FAILED.*$expect"
  fi
  if [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$exe" >&2
    fail=1
  elif grep -q "$pattern" "$dir.log"; then
    printf 'check-defects: %s: caught by %s\n' "$name" "$expect"
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
    trap - EXIT
    fail=1
  fi
}

# _default() forgets a field: the field keeps whatever the struct held.
plant default-field-unset src/core/core.c testLimits \
  'LimitsDefault.SetsEveryFieldWhateverTheStructHeldBefore' \
  '  limits->max_handshakes_per_loop = 256;
' \
  ''

# A free is not counted: the bytes stay "held" and the budget refuses room
# it has.
plant free-not-counted src/memory/budget.c testBudget \
  'Budget.FreeingEveryBlockReturnsTheCountToZero' \
  '  size_t old = size_of(ptr);
  release(budget, old + HEADER);' \
  '  size_t old = size_of(ptr);
  (void)old;'

# The output bound checks each write alone, not what is already held, so a
# peer that does not read can make the connection hold without limit.
plant write-past-output-bound src/conn/conn.c testConn \
  'Conn.AWritePastTheOutputBoundIsRefusedWhole' \
  '  if (len > c->out_max - c->out_len) {' \
  '  if (len > c->out_max) {'

# Closing the sending side stops reading too: the half-close becomes a full
# close, and what the peer sends afterwards is lost (RFC 9293, section 3.6).
plant half-close-stops-reading src/conn/conn.c testConn \
  'Conn.HalfCloseSendsFinAfterTheQueuedBytesAndKeepsReading' \
  '  c->shut_requested = true;
  enter(c);' \
  '  c->shut_requested = true;
  c->eof_pending = true;
  enter(c);'

# B5: no read stays posted while the protocol has paused reading, so a peer's
# close goes unseen until the protocol resumes.
plant peer-close-not-reported-while-paused src/conn/conn.c testConn \
  'Conn.APeerCloseWhilePausedIsReportedBeforeReadingResumes' \
  '    if (space == 0) {
      return false;
    }' \
  '    if (space == 0 || c->paused) {
      return false;
    }'

# The rate window restarts at every byte, so a peer that sends one byte just
# before each window would close keeps the connection forever.
plant rate-from-last-call src/conn/conn.c testProgress \
  'ReadProgress.TheRateIsMeasuredOverAWindowFromItsStart' \
  '    t->window_bytes = sat_add(t->window_bytes, n);' \
  '    t->window_bytes = sat_add(t->window_bytes, n);
    t->window_start = now;'

# The deadline is compared with the wall clock, so setting the system clock
# fires (or delays) it.
plant deadline-on-wall-clock src/conn/conn.c testProgress \
  'Deadline.IsKeptOnTheMonotonicClockNotTheWallClock' \
  '  uint64_t deadline_now = now;' \
  '  uint64_t deadline_now = (uint64_t)c->clock.unix_s(c->clock.ctx) * 1000u;'

# The fuzz harness's invariants, each seen to fail on the committed corpus.
plant fuzz-output-bound src/conn/conn.c fuzz-replay 'output bound' \
  '  if (len > c->out_max - c->out_len) {' \
  '  if (len > c->out_max) {'

plant fuzz-write-after-end src/conn/conn.c fuzz-replay 'use after close' \
  '  if (!c->started || c->ended || c->shut_requested) {' \
  '  if (!c->started || c->shut_requested) {'

plant fuzz-budget-unchecked src/memory/budget.c fuzz-replay 'budget exceeded' \
  '    if (n > budget->limit || current > budget->limit - n) {' \
  '    if (false) {'

plant fuzz-hold-buffer-leaked src/conn/conn.c fuzz-replay 'allocation not freed' \
  '  conn_free(c, c->hold);
  c->hold = NULL;' \
  '  c->hold = NULL;'

if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED\033[0m\n' >&2
  exit 1
fi
printf '\033[0;32mEvery planted defect turns the tests red.\033[0m\n'
