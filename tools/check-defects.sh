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
# catch it, and requires that the run FAIL, that the failure name the test
# (or the fuzz invariant) written for that defect, and that the assertion
# recorded for the plant be among those that failed in that test: a plant
# that turns its test red at some other assertion has shown something else. It first runs the unpatched
# copy, which must pass: if the control fails, every "caught" below would only
# be a build broken for another reason.
#
# The edit is checked, not assumed. A patch whose anchor text has been
# re-wrapped or renamed matches nothing and would leave a pristine copy that
# passes - reported as a surviving defect, which looks like a gap in the tests
# and is a stale patch - so an anchor that does not match exactly once is its
# own error, named as such.
#
# The verdict is the last thing in this file, and tools/check-defects-selftest.sh
# (one of `make test`'s gates) shows the ways it turns red.
#
# This file is the library's plant list: each `plant` line below is one defect
# the tests are known to catch. documentation/design.md, "Plants", says what
# each one stands for.
#
# The plants run on parallel workers. Each plant gets a copy of the finished
# control, build directory included, so no two share a file, and the copy is
# deleted as soon as its run ends (its log is kept until the gate ends): the
# gate holds the control and one tree per worker on disk, never one per plant.
# The `plant` lines below only queue; the queue runs after the last of them.
# Results are printed whole, in the order the plants are listed. A plant with no
# result (its worker died, or its result was lost) did not run, and that is a
# failure. With more than one worker the unpatched copy is also run again for
# each test program, in among the plants and so under the same load: a test
# that fails there is one that could have "caught" a defect it cannot see.
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> <exe-extension> [make arguments...]
# The make arguments (PREFIX=..., BUILD=...) are passed to every nested make.
#
# Environment:
#   GHOTI_PLANT_WORKERS   plants run at once. Default: half the CPUs this
#                         process may use, fewer if the memory available (the
#                         machine's, or a control group's limit) does not hold
#                         that many at GHOTI_PLANT_WORKER_MIB each with 1 GiB
#                         to spare; at least 1. Set 1 to run one at a time.
#                         A cap this script cannot read, such as one enforced
#                         by watching resident sizes, needs it set by hand.
#   GHOTI_PLANT_WORKER_MIB  memory one worker is allowed for, default 1024.
#   GHOTI_CHECK_JOBS      the nested makes' -j; `make check-defects` passes
#                         the outer make's own -j. Capped at 4; a plant's
#                         make is also held to the CPUs divided by the
#                         workers (never below 1).
#   GHOTI_PLANT_TIMEOUT   seconds one run (the control, or one plant) may
#                         take; default 900. A run that takes longer is a
#                         failure of this gate, never a pass: a plant that
#                         makes the code hang has not been shown to turn the
#                         tests red, and a hung control proves nothing.
#   GHOTI_PLANT_ONLY      an extended regular expression: only the plants
#                         whose names match it are run (the control always
#                         is), and the run says that it was partial. For
#                         working on a few plants; the gate runs them all.
#                         One that matches no plant is an error.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
EXE="${3?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
shift 3
JOBS=${GHOTI_CHECK_JOBS:-1}
case $JOBS in
  ''|*[!0-9]*) JOBS=1 ;;
esac
[ "$JOBS" -gt 4 ] && JOBS=4
[ "$JOBS" -lt 1 ] && JOBS=1
# Kept in a variable: inside a function "$@" is the function's own arguments.
EXTRA="$*"
LIMIT=${GHOTI_PLANT_TIMEOUT:-900}

# Run a command with the time limit, where the platform has `timeout`; exit
# status 124 means it was stopped at the limit.
bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 "$LIMIT" "$@"
  else
    "$@"
  fi
}

# The CPUs this process may use: its affinity, cut to a control group's quota.
cpu_count() {
  n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
  if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max
    case $quota in
      ''|*[!0-9]*) ;;
      *) q=$((quota / period)); [ "$q" -lt "$n" ] && n=$q ;;
    esac
  fi
  [ "$n" -ge 1 ] || n=1
  echo "$n"
}

# MiB that can still be allocated: the machine's MemAvailable, or less if a
# control group above this process has less room (its limit, less what it
# holds that cannot be reclaimed). Prints 0 when neither can be read.
available_mib() {
  have=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null)
  have=${have:-0}
  group=$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
  dir="/sys/fs/cgroup${group%/}"
  while :; do
    if [ -r "$dir/memory.max" ]; then
      limit=$(cat "$dir/memory.max")
      if [ "$limit" != max ]; then
        used=$(cat "$dir/memory.current")
        idle=$(awk '$1 == "inactive_file" { print $2 }' "$dir/memory.stat")
        room=$(( (limit - used + ${idle:-0}) / 1048576 ))
        [ "$room" -lt "$have" ] && have=$room
      fi
    fi
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=${dir%/*}
    case $dir in /sys/fs/cgroup*) ;; *) break ;; esac
  done
  echo "$have"
}

CPUS=$(cpu_count)
WORKERS=${GHOTI_PLANT_WORKERS:-}
if [ -z "$WORKERS" ]; then
  per=${GHOTI_PLANT_WORKER_MIB:-1024}
  case $per in
    ''|*[!0-9]*|0*)
      printf 'check-defects: GHOTI_PLANT_WORKER_MIB is not a positive number: %s\n' "$per" >&2
      exit 2 ;;
  esac
  WORKERS=$((CPUS / 2))
  fit=$(( ($(available_mib) - 1024) / per ))
  [ "$fit" -lt "$WORKERS" ] && WORKERS=$fit
  [ "$WORKERS" -ge 1 ] || WORKERS=1
fi
case $WORKERS in
  ''|*[!0-9]*|0*)
    printf 'check-defects: GHOTI_PLANT_WORKERS is not a positive number: %s\n' "$WORKERS" >&2
    exit 2 ;;
esac
# The control runs alone, so it is not held to a worker's share.
CARGS="-j$JOBS $EXTRA"
share=$((CPUS / WORKERS))
[ "$share" -ge 1 ] || share=1
[ "$JOBS" -gt "$share" ] && JOBS=$share
MARGS="-j$JOBS $EXTRA"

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

# The record of what each plant fails, kept after the scratch copies are
# removed: one line per plant caught, "<plant> <program> <named test> <every
# test that failed> <the assertion recorded>", tab-separated.
RECORD="$ROOT/$BUILD_DIR/check-defects.txt"
mkdir -p "$ROOT/$BUILD_DIR"
: > "$RECORD"

copy_tree "$SCRATCH/control"
if ! ( cd "$SCRATCH/control" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= $CARGS \
    && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $CARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests (or\n' >&2
  printf 'passed the %ss limit), so no\n' "$LIMIT" >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

# plant <name> <file> <program> <expected failure> 'assert: <assertion>' \
#   <old> <new> [<old> <new>]...
#
# <assertion> is one line of what tools/gtest-failure.py prints for the
# planted run: `FILE: TEXT` for a unit test (the source file and the failed
# assertion, without its values or line number), or the fuzz harness's
# `fuzz_net_*: invariant: NAME` line. Every row carries one; a row without
# it is an error even in a partial run, so the table cannot hold a plant
# whose failing assertion nobody recorded.
#
# Each <old> must occur exactly once in <file> when its edit is applied; the
# edits are applied in order, so one plant can add a field and use it.
#
# <program> is `check-counters`, the source gate, whose <expected failure> is
# the message it prints and whose assertion is `assert: ` and that message; or
# a unit-test executable, whose <expected failure> is the name of the test that
# must fail; or `fuzz-replay`, whose <expected failure> is the
# invariant message the fuzz harness prints before it aborts. Only that one
# program is run: `make test` stops at the first executable that fails, so a
# defect that breaks an earlier one as well would otherwise never reach the
# test named for it.
QUEUE="$SCRATCH/.queue"
mkdir "$QUEUE"
queued=0
controlled=''
skipped=0
total=0
caught=0
failed_plants=0
plant() {
  name=$1 file=$2 exe=$3 expect=$4 assertion=${5:-}
  total=$((total + 1))
  case $assertion in
    'assert: '?*) ;;
    *)
      printf '\033[0;31mcheck-defects: %s: NO FAILING ASSERTION RECORDED: the fifth field must be `assert: ...`, the assertion the plant fails (tools/gtest-failure.py prints the candidates from a run)\033[0m\n' \
        "$name" >&2
      failed_plants=$((failed_plants + 1)); fail=1
      return
      ;;
  esac
  shift 5
  if [ -n "${GHOTI_PLANT_ONLY:-}" ] \
      && ! printf '%s\n' "$name" | grep -Eq -- "$GHOTI_PLANT_ONLY"; then
    skipped=$((skipped + 1))
    return
  fi
  # A plant's tree and log carry its name, and two can be on the go at once.
  if [ -e "$QUEUE/name.$name" ]; then
    printf 'check-defects: %s: two plants have this name\n' "$name" >&2
    failed_plants=$((failed_plants + 1)); fail=1
    return
  fi
  : > "$QUEUE/name.$name"
  # With several workers, the unpatched copy also runs each test program
  # once, just ahead of the first plant that needs it.
  if [ "$WORKERS" -gt 1 ]; then
    case " $controlled " in
      *" $exe "*) ;;
      *)
        controlled="$controlled $exe"
        enqueue "control-load-$exe" "" "$exe" "" ""
        ;;
    esac
  fi
  enqueue "$name" "$file" "$exe" "$expect" "${assertion#assert: }" "$@"
}

# enqueue <name> <file> <program> <expected failure> <assertion> [<old> <new>]...
# Each edit goes to a file of its own, byte for byte.
enqueue() {
  queued=$((queued + 1))
  q="$QUEUE/$queued"
  mkdir "$q"
  printf '%s\n' "$1" "$2" "$3" "$4" "$5" > "$q/meta"
  shift 5
  edits=0
  for edit in "$@"; do
    edits=$((edits + 1))
    printf '%s' "$edit" > "$q/edit.$edits"
  done
  echo "$edits" >> "$q/meta"
}

# Run queued item $1 in a tree of its own. Status 0: the plant was caught (or
# the unpatched copy passed); 1: anything else, said on stderr.
run_one() {
  { IFS= read -r name; IFS= read -r file; IFS= read -r exe
    IFS= read -r expect; IFS= read -r want; IFS= read -r edits; } < "$QUEUE/$1/meta"
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  if [ -n "$file" ]; then
    python3 - "$dir/$file" "$QUEUE/$1" "$edits" <<'PY'
import sys
path, queued, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
if not count or count % 2:
    sys.stderr.write("edits come in <old> <new> pairs\n")
    sys.exit(3)
edits = [open("%s/edit.%d" % (queued, n), newline="").read()
         for n in range(1, count + 1)]
text = open(path).read()
for old, new in zip(edits[0::2], edits[1::2]):
    if text.count(old) != 1:
        sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
        sys.exit(3)
    text = text.replace(old, new)
open(path, "w").write(text)
PY
    rc=$?
    if [ $rc -ne 0 ]; then
      printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    if cmp -s "$ROOT/$file" "$dir/$file"; then
      printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    # A fresh timestamp, so that make rebuilds the object whatever the clock.
    touch "$dir/$file"
  fi
  if [ "$exe" = check-counters ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory check-counters $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="check-counters: .*$expect"
  elif [ "$exe" = fuzz-replay ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="fuzz_net_[a-z_]*: invariant: $expect"
  else
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= \
        TEST_EXECUTABLES="$BUILD_DIR/apps/$exe$EXE" $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="FAILED.*$expect"
  fi
  ok=1
  if [ -z "$file" ]; then
    if [ $rc -eq 0 ]; then
      printf 'check-defects: control under load: %s passes\n' "$exe"
      ok=0
    else
      printf '\033[0;31mcheck-defects: control under load: %s fails with no defect planted (exit %s), so what it "catches" proves nothing\033[0m\n' \
        "$exe" "$rc" >&2
      tail -40 "$dir.log" >&2
    fi
  elif [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    printf '\033[0;31mcheck-defects: %s: %s did not finish in %ss; a hang is not a caught defect\033[0m\n' \
      "$name" "$exe" "$LIMIT" >&2
  elif [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$exe" >&2
  elif ! grep -q "$pattern" "$dir.log"; then
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
    touch "$QUEUE/keep"
  else
    if [ "$exe" = check-counters ]; then
      # Without the line number, which an edit above moves.
      got=$(sed -n 's/^check-counters: //p' "$dir.log" | sed 's/:[0-9]*:/:/')
    elif [ "$exe" = fuzz-replay ]; then
      got=$(python3 "$ROOT/tools/gtest-failure.py" --fuzz "$dir.log")
    else
      got=$(python3 "$ROOT/tools/gtest-failure.py" "$dir.log" "$expect")
    fi
    if ! printf '%s\n' "$got" | grep -Fxq -- "$want"; then
      printf '\033[0;31mcheck-defects: %s: %s failed, but not at its recorded assertion\n  recorded: %s\n  failed:   %s\033[0m\n' \
        "$name" "$expect" "$want" "$(printf '%s\n' "$got" | sed '2,$s/^/            /')" >&2
      rm -rf "$dir"
      return 1
    fi
    # Every test the plant fails in that program, not only the one named for
    # it: what else turns red is part of what the plant shows.
    if [ "$exe" = check-counters ]; then
      all=check-counters
    elif [ "$exe" = fuzz-replay ]; then
      all=$(grep -o 'fuzz_net_[a-z_]*: invariant: .*' "$dir.log" | sort -u \
        | sed 's/^fuzz_net_[a-z_]*: invariant: //' | paste -sd ';' -)
    else
      all=$(sed -n 's/.*\[  FAILED  \] \([A-Za-z0-9_./]*\).*/\1/p' "$dir.log" \
        | sort -u | paste -sd ' ' -)
    fi
    printf 'check-defects: %s: caught by %s at %s; fails: %s\n' "$name" "$expect" "$want" "$all"
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$exe" "$expect" "$all" "$want" \
      > "$QUEUE/$1/record"
    ok=0
  fi
  rm -rf "$dir"
  return $ok
}

# A worker takes queued items until none is left unclaimed; mkdir makes the
# claim, so that each item goes to one worker. Its output is kept whole, and
# the status file, renamed into place last, is what says the item ran.
worker() {
  exec < /dev/null
  item=0
  while [ "$item" -lt "$queued" ] && [ ! -e "$QUEUE/stop" ]; do
    item=$((item + 1))
    [ -d "$QUEUE/$item/claim" ] && continue
    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue
    run_one "$item" > "$QUEUE/$item/out" 2> "$QUEUE/$item/err"
    echo $? > "$QUEUE/$item/status.new"
    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"
  done
}

# Print item $1's output and count its result.
collect() {
  { IFS= read -r name; IFS= read -r file; } < "$QUEUE/$1/meta"
  verdict=lost
  if [ -f "$QUEUE/$1/status" ]; then
    cat "$QUEUE/$1/out"
    cat "$QUEUE/$1/err" >&2
    read -r verdict < "$QUEUE/$1/status"
  else
    printf '\033[0;31mcheck-defects: %s: DID NOT RUN: there is no result (its worker was lost, or never reached it)\033[0m\n' \
      "$name" >&2
  fi
  if [ -z "$file" ]; then
    [ "$verdict" = 0 ] || fail=1
  elif [ "$verdict" = 0 ]; then
    caught=$((caught + 1))
    cat "$QUEUE/$1/record" >> "$RECORD"
  else
    failed_plants=$((failed_plants + 1)); fail=1
  fi
}

run_queued() {
  [ "$queued" -gt 0 ] || return 0
  # The control's programs would come along in every copy. One whose path did
  # not match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$SCRATCH/control/$BUILD_DIR"/apps/test* "$SCRATCH/control/$BUILD_DIR"/apps/*.a \
    "$SCRATCH/control/$BUILD_DIR"/apps/*.so* "$SCRATCH/control/$BUILD_DIR"/apps/fuzz
  printf 'check-defects: %s plants on %s workers, make -j%s each\n' \
    "$((total - skipped))" "$WORKERS" "$JOBS"
  # An interrupted gate lets each worker finish the plant it is on.
  trap 'touch "$QUEUE/stop"; wait; exit 130' INT TERM HUP
  pids=''
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &
    pids="$pids $w:$!"
  done
  next=1
  while [ "$next" -le "$queued" ]; do
    if [ -f "$QUEUE/$next/status" ]; then
      collect "$next"
      next=$((next + 1))
      continue
    fi
    alive=0
    for p in $pids; do
      [ -f "$QUEUE/exit.${p%:*}" ] && continue
      kill -0 "${p#*:}" 2>/dev/null && alive=1
    done
    [ $alive -eq 1 ] || break
    sleep 1
  done
  wait
  # No worker is left: what has no result now did not run.
  while [ "$next" -le "$queued" ]; do
    collect "$next"
    next=$((next + 1))
  done
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    status=none
    [ -f "$QUEUE/exit.$w" ] && read -r status < "$QUEUE/exit.$w"
    if [ "$status" != 0 ]; then
      printf '\033[0;31mcheck-defects: worker %s was lost (exit status %s)\033[0m\n' "$w" "$status" >&2
      fail=1
    fi
  done
  trap - INT TERM HUP
  # A log the lines above say to read outlives the gate.
  [ -e "$QUEUE/keep" ] && trap - EXIT
}

# _default() forgets a field: the field keeps whatever the struct held.
plant default-field-unset src/core/core.c testLimits \
  'LimitsDefault.SetsEveryFieldWhateverTheStructHeldBefore' \
  'assert: tests/unit/test_limits.cpp: std::memcmp(&a, &b, sizeof a) == 0' \
  '  limits->max_handshakes_per_loop = 256;
' \
  ''

# A free is not counted: the bytes stay "held" and the budget refuses room
# it has.
plant free-not-counted src/memory/budget.c testBudget \
  'Budget.FreeingEveryBlockReturnsTheCountToZero' \
  'assert: tests/unit/test_budget.cpp: Expected: (p) != (nullptr)' \
  '  size_t old = size_of(ptr);
  release(budget, old + HEADER);' \
  '  size_t old = size_of(ptr);
  (void)old;'

# The reservation is a check and a separate add. Two threads meet in the gap too
# seldom for a gate, so the plant holds the gap open; the split itself changes
# nothing that one thread can see.
plant budget-reservation-split src/memory/budget.c testBudget \
  'Budget.ConcurrentAllocationsNeverPassTheLimit' \
  'assert: tests/unit/test_budget.cpp: Expected: (ghotiio_net_0_gnio_budget_peak(b.b)) <= (limit)' \
  '    if (gcu_atomic_size_compare_exchange(&budget->reserved, &current,
            current + n)) {
      return true;
    }' \
  '    extern int sched_yield(void);
    sched_yield();
    gcu_atomic_size_fetch_add(&budget->reserved, n);
    return true;'

# The output bound checks each write alone, not what is already held, so a
# peer that does not read can make the connection hold without limit.
plant write-past-output-bound src/conn/conn.c testConn \
  'Conn.AWritePastTheOutputBoundIsRefusedWhole' \
  'assert: tests/unit/test_conn.cpp: ghotiio_net_0_gnio_conn_write(n.conn, u8("bb"), 2) == GNIO_ERR_LIMIT' \
  '  if (buffered > c->out_max || len > c->out_max - buffered) {' \
  '  if ((void)buffered, len > c->out_max) {'

# Closing the sending side stops reading too: nothing more is read once the
# protocol has asked for the half-close, so what the peer sends afterwards is
# never delivered (RFC 9293, section 3.6), with no end of stream invented.
plant half-close-stops-reading src/conn/conn.c testConn \
  'Conn.HalfCloseSendsFinAfterTheQueuedBytesAndKeepsReading' \
  'assert: tests/unit/test_conn.cpp: r.data == "still talking"' \
  '  if (c->read_eof || c->eof_pending) {
    return false;
  }' \
  '  if (c->read_eof || c->eof_pending || c->shut_requested) {
    return false;
  }'

# No read stays posted while the protocol has paused reading, so a peer's
# close goes unseen until the protocol resumes.
plant peer-close-not-reported-while-paused src/conn/conn.c testConn \
  'Conn.APeerCloseWhilePausedIsReportedBeforeReadingResumes' \
  'assert: tests/unit/test_conn.cpp: Value of: has(r.events, "hangup:3")' \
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
  'assert: tests/unit/test_progress.cpp: t.fired.size() == 1u' \
  '    t->window_bytes = sat_add(t->window_bytes, n);' \
  '    t->window_bytes = sat_add(t->window_bytes, n);
    t->window_start = now;'

# The deadline is also kept as a wall-clock second, a cautious-looking second
# check that fires at whichever comes first. While neither clock is set it
# never fires early (the wall second is rounded up past the monotonic time),
# so only the wall clock being set forward shows it.
plant deadline-on-wall-clock src/conn/conn.c testProgress \
  'Deadline.IsKeptOnTheMonotonicClockNotTheWallClock' \
  'assert: tests/unit/test_progress.cpp: Value of: t.fired.empty()' \
  '  uint64_t deadline; // monotonic ms, or GNIO_NEVER' \
  '  uint64_t deadline; // monotonic ms, or GNIO_NEVER
  int64_t deadline_wall;' \
  '  c->deadline = at_ms;' \
  '  c->deadline = at_ms;
  c->deadline_wall = c->clock.unix_s(c->clock.ctx)
      + (int64_t)((at_ms - now_ms(c)) / 1000u) + 2;' \
  '  if (c->deadline != GNIO_NEVER && deadline_now >= c->deadline
      && !fired_once(c, GNIO_TIMEOUT_DEADLINE)) {' \
  '  if (c->deadline != GNIO_NEVER && (deadline_now >= c->deadline
      || c->clock.unix_s(c->clock.ctx) >= c->deadline_wall)
      && !fired_once(c, GNIO_TIMEOUT_DEADLINE)) {'

# A timer fires again within the same call when the protocol re-arms it for
# now from on_timeout: the call never returns. The test bounds the re-arming,
# so the plant fails it rather than hanging it.
plant timer-refires-in-one-call src/conn/conn.c testProgress \
  'Deadline.ReArmedForNowFiresOncePerCall' \
  'assert: tests/unit/test_progress.cpp: t.fired == 1' \
  '  if (c->deadline != GNIO_NEVER && deadline_now >= c->deadline
      && !fired_once(c, GNIO_TIMEOUT_DEADLINE)) {' \
  '  if (c->deadline != GNIO_NEVER && deadline_now >= c->deadline) {'

# A rule starts only at the end of the call that made it active, so bytes
# moved within that call (output taken by the write that queued it, bytes
# waiting at start or on resume) are lost from its first window.
plant bytes-before-tracker-start-lost src/conn/conn.c testProgress \
  'WriteProgress.BytesTakenByTheWriteThatQueuedThemCount' \
  'assert: tests/unit/test_progress.cpp: t.fired[0].second == t0 + 2000' \
  '    tracker_start(t, now);
  }
  if (now > t->last_byte) {' \
  '    return;
  }
  if (now > t->last_byte) {'

# The scripted transport is the instrument every test above reads through,
# so its own promises are planted too. A read that joins two cuts: the cuts a
# test writes would no longer be the cuts the connection sees.
plant script-joins-cuts src/script/script.c testScript \
  'Script.EachCutIsReadAlone' \
  'assert: tests/unit/test_script.cpp: r.deliveries == (std::vector<size_t>{2, 1, 3})' \
  '    if (s->cut_off == a->len) {
      s->first_cut = i + 1;
      s->cut_off = 0;
    } else {' \
  '    if (s->cut_off == a->len) {
      s->first_cut = i + 1;
      s->cut_off = 0;
      size_t j = next_sent_cut(s, i + 1);
      if (j != SIZE_MAX && n < cap) {
        size_t m = s->actions[j].len < cap - n ? s->actions[j].len : cap - n;
        memcpy(buf + n, s->actions[j].data, m);
        n += m;
        s->first_cut = m == s->actions[j].len ? j + 1 : j;
        s->cut_off = m == s->actions[j].len ? 0 : m;
      }
    } else {'

# Timers fired only at the end of an advance, not each at its own time.
plant script-ticks-only-at-the-end src/script/script.c testProgress \
  'Deadline.FiresAtItsTimeAndNotBefore' \
  'assert: tests/unit/test_progress.cpp: t.fired[0].second == t0 + 3000' \
  '    if (wake > target) {
      break;
    }' \
  '    if (wake >= now) {
      break;
    }'

# Bytes the peer sent before a reset still delivered after it.
plant script-reads-past-a-reset src/script/script.c testScript \
  'Script.AResetLosesTheBytesNotYetRead' \
  'assert: tests/unit/test_script.cpp: r.data == ""' \
  '  GNIO_Script * s = ctx;
  if (s->reset) {
    return GNIO_IO_RESET;
  }
  size_t i = next_sent_cut(s, s->first_cut);' \
  '  GNIO_Script * s = ctx;
  size_t i = next_sent_cut(s, s->first_cut);' \
  '  s->first_cut = s->cursor;
  if (s->read_error) {' \
  '  s->first_cut = s->cursor;
  if (s->reset) {
    return GNIO_IO_RESET;
  }
  if (s->read_error) {'

# The staged close's time bound counted from the call rather than from the
# FIN: a peer slow to take the answer loses the wait meant for after it.
plant staged-close-time-from-the-call src/conn/conn.c testStaged \
  'StagedClose.TheTimeBoundRunsFromTheFin' \
  'assert: tests/unit/test_staged.cpp: Value of: before.ended_then' \
  '  c->linger_until = GNIO_NEVER;
  c->ack_waiting = false;' \
  '  c->linger_until = sat_add(now_ms(c), linger_ms);
  c->ack_waiting = false;'

# The staged close's time bound starts at the FIN even where the transport
# tells that the peer has not acknowledged it: an answer still crossing to
# the peer uses up the time it has to read it.
plant staged-close-time-from-the-fin src/conn/conn.c testStaged \
  'StagedClose.TheTimeBoundRunsFromThePeersAcknowledgment' \
  'assert: tests/unit/test_staged.cpp: Value of: from_ack.ended_then' \
  '  c->ack_waiting = unacked(c) != 0;' \
  '  c->ack_waiting = false && unacked(c) != 0;'

# After a staged close's FIN, the protocol's deadline still calls its
# on_timeout, though it has closed.
plant staged-close-timeout-after-fin src/conn/conn.c testStaged \
  'StagedClose.NoTimeoutReachesTheProtocolAfterTheFin' \
  'assert: tests/unit/test_staged.cpp: Expected: (e.rfind("timeout:", 0)) != (0u)' \
  '  if (protocol_closed(c)) {
    return false;
  }' \
  ''

# Output the transport has taken but not passed on counted as sent: the FIN
# can overtake the last bytes, and a peer reads a truncated stream as whole.
plant fin-ahead-of-unsent src/conn/conn.c testStaged \
  'Unsent.TheFinWaitsForTheBytesTheTransportStillHolds' \
  'assert: tests/unit/test_staged.cpp: h->held == 0u' \
  '  if (c->ended || output_waiting(c)) {
    return progressed;
  }' \
  '  if (c->ended || c->out_len > 0) {
    return progressed;
  }'

# An IPv4-mapped IPv6 address keyed apart from its IPv4 address: one client
# reaching a dual-stack listener both ways gets the per-address cap twice.
plant mapped-keyed-separately src/caps/caps.c testCaps \
  'ClientKey.AnIPv4MappedAddressIsKeyedAsItsIPv4Address' \
  'assert: tests/unit/test_caps.cpp: key("::ffff:192.0.2.1") == key("192.0.2.1")' \
  '    if (ipv4_mapped(a->bytes)) {' \
  '    if (false && ipv4_mapped(a->bytes)) {'

# IPv6 keyed per address: one subscriber's /64 holds 2^64 addresses, each
# its own client, and the per-address cap bounds nothing.
plant ipv6-keyed-per-address src/caps/caps.c testCaps \
  'ClientKey.IPv6IsKeyedPerSlash64' \
  'assert: tests/unit/test_caps.cpp: key("2001:db8:1:2::1") == key("2001:db8:1:2:ffff:ffff:ffff:ffff")' \
  '      memcpy(out->b + 1, a->bytes, 8); // the /64' \
  '      memcpy(out->b + 1, a->bytes, 16);'

# The table's split forgets to raise a level: the tree still answers, but
# its depth is no longer bounded, and chosen keys make every lookup linear.
plant cap-table-unbalanced src/caps/caps.c testCaps \
  'CapTable.StaysBalancedAndExactUnderManyKeys' \
  'assert: tests/unit/test_caps.cpp: Value of: ghotiio_net_0_gnio_cap_table_valid(&t)' \
  '    r->left = n;
    r->level++;' \
  '    r->left = n;'

# The fuzz harness's invariants, each seen to fail on the committed corpus.
plant fuzz-output-bound src/conn/conn.c fuzz-replay 'output bound' \
  'assert: fuzz_net_stream: invariant: output bound' \
  '  if (buffered > c->out_max || len > c->out_max - buffered) {' \
  '  if ((void)buffered, len > c->out_max) {'

plant fuzz-write-after-end src/conn/conn.c fuzz-replay 'use after close' \
  'assert: fuzz_net_stream: invariant: use after close' \
  '  if (!c->started || c->ended || c->shut_requested) {' \
  '  if (!c->started || c->shut_requested) {'

# The end reported again by a later call: a callback after on_end.
plant fuzz-callback-after-end src/conn/conn.c fuzz-replay 'use after close' \
  'assert: fuzz_net_stream: invariant: use after close' \
  '  if (!c->ended || c->end_reported) {' \
  '  if (!c->ended) {'

# The output buffer grown past the bound while the bytes queued stay within
# it: only the allocation shows it.
plant fuzz-output-buffer-oversized src/conn/conn.c fuzz-replay 'output bound' \
  'assert: fuzz_net_stream: invariant: output bound' \
  '      if (cap > c->out_max && need <= c->out_max) {
        cap = c->out_max;
      }' \
  ''

plant fuzz-budget-unchecked src/memory/budget.c fuzz-replay 'budget exceeded' \
  'assert: fuzz_net_stream: invariant: budget exceeded' \
  '    if (n > limit || current > limit - n) {' \
  '    if (current > limit - n) {'

plant fuzz-hold-buffer-leaked src/conn/conn.c fuzz-replay 'allocation not freed' \
  'assert: fuzz_net_stream: invariant: allocation not freed' \
  '  conn_free(c, c->hold);
  c->hold = NULL;' \
  '  c->hold = NULL;'

# fuzz_net_proxy's invariants, each seen to fail on the committed corpus.
plant fuzz-proxy-guessed src/proxy/proxy.c fuzz-replay 'guessed' \
  'assert: fuzz_net_proxy: invariant: guessed' \
  '    // Not a header, and never taken for a connection without one.
    r = GNIO_ERR_FORMAT;' \
  '    r = NEED_MORE;'
plant fuzz-proxy-line-unbounded src/proxy/proxy.c fuzz-replay 'decision changed' \
  'assert: fuzz_net_proxy: invariant: decision changed' \
  '  size_t limit = len < GNIO_PROXY_V1_MAX ? len : GNIO_PROXY_V1_MAX;' \
  '  size_t limit = len;'
plant fuzz-proxy-line-never-refused src/proxy/proxy.c fuzz-replay 'line unbounded' \
  'assert: fuzz_net_proxy: invariant: line unbounded' \
  '  return len >= GNIO_PROXY_V1_MAX ? GNIO_ERR_FORMAT : NEED_MORE;' \
  '  (void)len;
  return NEED_MORE;'
plant fuzz-proxy-checksum-unchecked src/proxy/proxy.c fuzz-replay 'checksum not checked' \
  'assert: fuzz_net_proxy: invariant: checksum not checked' \
  '    if (crc != got) {' \
  '    if (crc != got && got == 0) {'
plant fuzz-proxy-field-overrun src/proxy/proxy.c fuzz-replay 'field overrun' \
  'assert: fuzz_net_proxy: invariant: field overrun' \
  '    if (tlen > end - at - 3) {' \
  '    if (tlen > end - at) {'
plant fuzz-proxy-unique-id-unbounded src/proxy/proxy.c fuzz-replay 'field overrun' \
  'assert: fuzz_net_proxy: invariant: field overrun' \
  '    } else if (type == PP2_TYPE_UNIQUE_ID && tlen > PP2_UNIQUE_ID_MAX) {' \
  '    } else if (type == PP2_TYPE_UNIQUE_ID && tlen > PP2_UNIQUE_ID_MAX + 1) {'
plant fuzz-proxy-undefined-family src/proxy/proxy.c fuzz-replay 'unknown family accepted' \
  'assert: fuzz_net_proxy: invariant: unknown family accepted' \
  '      && (family > PP2_FAM_UNIX || proto > PP2_PROTO_DGRAM)) {' \
  '      && (family > 0xFu || proto > PP2_PROTO_DGRAM)) {'
plant fuzz-proxy-length-short src/proxy/proxy.c fuzz-replay 'not reparsed' \
  'assert: fuzz_net_proxy: invariant: not reparsed' \
  '  *out = h;
  *out_used = total;' \
  '  *out = h;
  *out_used = total - 1;'

# The server, each over real sockets on the loopback interface.

# The accepting loop uses a socket it hands to another loop (a read,
# cancelled at once) before the hand-off: the socket is then bound to the
# accepting loop, and the loop it is handed to cannot read it. Only sockets
# handed to another loop are touched; one the accepting loop keeps is not.
plant socket-handed-over-after-use src/server/server.c testServer \
  'ServerHandOff.TheLeastLoadedLoopTakesTheNextConnection' \
  'assert: tests/unit/test_server.cpp: c.read_exactly(got, text.size()) == Got::DATA' \
  'static bool accept_one(GNIO_Listener * l, GCU_Socket * sock,
    const GCU_Socket_Address * peer) {' \
  'static void probe_done(GCU_Loop_Op * op, void * ud) {
  (void)op;
  (void)ud;
}
static GCU_Loop_Op probe_op;
static uint8_t probe_byte;
static bool accept_one(GNIO_Listener * l, GCU_Socket * sock,
    const GCU_Socket_Address * peer) {' \
  '  st.loop = pick_loop(s);' \
  '  st.loop = pick_loop(s);
  if (st.loop && st.loop != l->loop && !gcu_loop_op_is_pending(&probe_op)) {
    gcu_loop_op_init(&probe_op, probe_done, NULL);
    if (gcu_loop_read(l->loop->gcu, &probe_op, sock, &probe_byte, 1)
        == GCU_LOOP_OK) {
      (void)gcu_loop_cancel(l->loop->gcu, &probe_op);
    }
  }'

# A hand-off cancelled by its loop's destroy leaves its socket open: the
# client is never told.
plant cancelled-handoff-socket-left-open src/server/link.c testServer \
  'ServerHandOff.ACancelledHandOffClosesItsSocketAndReturnsItsCap' \
  'assert: tests/unit/test_server.cpp: c2.read_to_end(got) == Got::RESET' \
  '    gnio_server_reset_socket(link->sock);
    gnio_server_link_gone(s, loop, link->table, &link->key, false, true);' \
  '    gnio_server_link_gone(s, loop, link->table, &link->key, false, true);'

# A hand-off cancelled by its loop's destroy keeps its client's cap: that
# client is refused from then on.
plant cancelled-handoff-cap-kept src/server/link.c testServer \
  'ServerHandOff.ACancelledHandOffClosesItsSocketAndReturnsItsCap' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return stats_of(f.s).connections == 2; })' \
  '    gnio_server_link_gone(s, loop, link->table, &link->key, false, true);' \
  '    gnio_server_link_gone(s, loop, NULL, &link->key, false, true);'

# The total cap lets one more in than it says.
plant total-cap-unenforced src/server/server.c testServer \
  'ServerCaps.TheTotalCapRefusesAndTheListenerGoesOn' \
  'assert: tests/unit/test_server.cpp: refused(c2, a) == Got::RESET' \
  '  return open - s->lingering >= s->limits.max_connections;' \
  '  return open - s->lingering > s->limits.max_connections;'

# A refused connection stops the listener: it is never armed again.
plant listener-stops-on-cap src/server/server.c testServer \
  'ServerCaps.TheTotalCapRefusesAndTheListenerGoesOn' \
  'assert: tests/unit/test_server.cpp: c.read_exactly(got, text.size()) == Got::DATA' \
  '    accept_one(l, r->accepted, &r->peer);
    arm_accept(l);' \
  '    if (!accept_one(l, r->accepted, &r->peer)) {
      return;
    }
    arm_accept(l);'

# Out of descriptors, the listener accepts again at once: a spin.
plant emfile-spins src/server/server.c testServer \
  'ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets' \
  'assert: tests/unit/test_server.cpp: Value of: nine' \
  '  case GNIO_ACCEPT_BACKOFF:
    backoff(l, e, r->status == GCU_LOOP_ERR_OOM);' \
  '  case GNIO_ACCEPT_BACKOFF:
    arm_accept(l);'

# An accept refused for memory leaves the connection in the backlog: its
# client is connected and answered by nothing while memory stays short.
plant accept-oom-left-in-backlog src/server/server.c testServer \
  'ServerBackoff.AConnectionWaitingOnMemoryIsResetNotLeftSilent' \
  'assert: tests/unit/test_server.cpp: g == Got::RESET' \
  '  if (r->status == GCU_LOOP_ERR_OOM) {
    shed_backlog(l);
  }' \
  '  if (r->status == GCU_LOOP_ERR_OOM) {
  }'

# A pause whose timer cannot be started for memory closes the listener, as
# if the loop were going away: it never accepts again.
plant pause-timer-oom-closes-listener src/server/server.c testServer \
  'ServerBackoff.APauseWhoseTimerCannotStartKeepsTheListener' \
  'assert: tests/unit/test_server.cpp: starve::listener_failed.load() == 0' \
  '  if (r == GCU_LOOP_ERR_OOM && shed) {' \
  '  if (r == GCU_LOOP_ERR_OOM && shed && false) {'

# Descriptors short and the pause's timer refused: the listener accepts again
# at once, as after a memory shed, with the connection still in the backlog,
# and spins.
plant emfile-timer-oom-spins src/server/server.c testServer \
  'ServerBackoff.ADescriptorShortageWhosePauseCannotBeTimedFailsTheListener' \
  'assert: tests/unit/test_server.cpp: Value of: failed' \
  '    backoff(l, e, r->status == GCU_LOOP_ERR_OOM);' \
  '    backoff(l, e, true);'

# A listener is reported failed before its socket is closed: a client that
# connects on the event is taken into a backlog nobody will accept.
plant listener-failed-before-close src/server/server.c testServer \
  'ServerBackoff.AnAcceptThatCannotStartOnABadSocketFailsTheListener' \
  'assert: tests/unit/test_server.cpp: during.load() == 0' \
  '  listener_close(l);
  if (report) {
    event(l->server, GNIO_SERVER_EVENT_LISTENER_FAILED, l, os_error, 0);
  }' \
  '  if (report) {
    event(l->server, GNIO_SERVER_EVENT_LISTENER_FAILED, l, os_error, 0);
  }
  listener_close(l);'

# The tests' refusal helper reads after a send that reported the reset, and
# so takes a reset that beat the client's text for an orderly end.
plant refusal-reset-read-as-end tests/unit/test_server.cpp testServer \
  'ServerLimits.AResetBeforeTheClientSendsIsAReset' \
  'assert: tests/unit/test_server.cpp: answer(c, "x") == Got::RESET' \
  '  if (!text.empty() && !c.send_text(text) && client_reset_error()) {
    return Got::RESET;
  }' \
  '  if (!text.empty()) {
    (void)c.send_text(text);
  }'

# One shed takes a single connection: a backlog is reset one per pause.
plant shed-takes-one src/server/server.c testServer \
  'ServerBackoff.AShedTakesSixtyFourAtOnceAndResetsEachCounted' \
  'assert: tests/unit/test_server.cpp: Value of: all' \
  '#define SHED_MAX 64' \
  '#define SHED_MAX 1'

# A shed connection is closed without SO_LINGER: its client sees a FIN, as
# if it had been served.
plant shed-closes-without-reset src/server/server.c testServer \
  'ServerBackoff.AShedTakesSixtyFourAtOnceAndResetsEachCounted' \
  'assert: tests/unit/test_server.cpp: reset == N' \
  '  int c = (int)handle;
  (void)setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);' \
  '  int c = (int)handle;
  (void)lg;'

# A shed connection is counted only after it is reset, so a client can see
# the reset before an operator sees the count.
plant shed-counted-after-reset src/server/server.c testServer \
  'ServerBackoff.AShedTakesSixtyFourAtOnceAndResetsEachCounted' \
  'assert: tests/unit/test_server.cpp: shedseen::counted_late.load() == 0u' \
  '    shed_one(s);
    s->shed_close(s, (intptr_t)c);
    errno = saved;' \
  '    s->shed_close(s, (intptr_t)c);
    shed_one(s);
    errno = saved;'

# A shed descriptor is open to a child's exec while it is held.
plant shed-inheritable src/server/server.c testServer \
  'ServerBackoff.AShedTakesSixtyFourAtOnceAndResetsEachCounted' \
  'assert: tests/unit/test_server.cpp: shedseen::inheritable.load() == 0u' \
  '    int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);' \
  '    int c = accept4(ls, NULL, NULL, 0);'

# The socket transport counts a write the loop has not finished as passed
# on: the FIN can overtake the last part of a large answer.
plant socket-fin-ahead-of-write src/server/link.c testServer \
  'ServerStagedClose.TheFinFollowsALargeWriteStillInFlight' \
  'assert: tests/unit/test_server.cpp: c.read_exactly(got, size, 20000) == Got::DATA' \
  '  return gcu_loop_op_is_pending(&link->write_op) ? link->tx_len : 0;' \
  '  (void)link;
  return 0;'

# The socket transport reports everything acknowledged: a staged close's
# time bound runs from the FIN while the client has not read its answer.
plant socket-unacked-unreported src/server/link.c testServer \
  'ServerStagedClose.TheTimeBoundWaitsForThePeersAcknowledgment' \
  'assert: tests/unit/test_server.cpp: Expected: (lasted.count()) >= (2000)' \
  '  return (size_t)n;
}
#endif' \
  '  return 0;
}
#endif'

# A prefix's bits past its last whole byte are not compared, so a source
# sharing a /9's first byte but not its ninth bit is taken as listed. Only
# sources that close to a listed prefix get through; the rest stay refused.
plant proxy-from-unlisted-source src/server/server.c testServer \
  'ServerProxy.ASourceOneBitOutsideItsPrefixIsRefused' \
  'assert: tests/unit/test_server.cpp: refused(c, a, "PROXY TCP4 192.0.2.1 198.51.100.2 5000 80\r\nhi") == Got::RESET' \
  '  unsigned rest = bits % 8;
  if (rest == 0) {' \
  '  unsigned rest = bits % 8;
  if (rest < 8) {'

# An IPv4 prefix no longer matches the IPv4-mapped form of its addresses, so
# a proxy reaching a dual-stack listener over IPv4 is not on its own list.
plant prefix-mapped-not-matched src/server/server.c testCaps \
  'PrefixMatch.AnIPv4PrefixMatchesItsAddressesAndTheirMappedForm' \
  'assert: tests/unit/test_caps.cpp: Value of: in(p, "::ffff:192.0.2.200")' \
  '  if (a->family == GCU_SOCKET_IPV6 && memcmp(a->bytes, mapped, 12) == 0) {' \
  '  if (false && memcmp(a->bytes, mapped, 12) == 0) {'

# An IPv6 prefix takes an IPv4 client that came to a dual-stack listener.
plant prefix-ipv6-takes-mapped src/server/server.c testCaps \
  'PrefixMatch.AnIPv6PrefixDoesNotMatchAnIPv4Address' \
  'assert: tests/unit/test_caps.cpp: Value of: in(prefix("::", bits), "::ffff:192.0.2.1")' \
  '    } else if (!is_v4 && p->address.family == GCU_SOCKET_IPV6' \
  '    } else if (p->address.family == GCU_SOCKET_IPV6'

# A prefix of mapped addresses matches those alone, as an IPv6 one.
plant prefix-mapped-not-ipv4 src/server/server.c testCaps \
  'PrefixMatch.APrefixOfMappedAddressesIsTheIPv4Prefix' \
  'assert: tests/unit/test_caps.cpp: Value of: in(p, "192.0.2.200")' \
  '    if (p->bits + 32 >= width && v4_bytes(&p->address, net)) {' \
  '    if (width == 32 && v4_bytes(&p->address, net)) {'

# A caller's prefix longer than an address compares bytes past it.
plant prefix-length-unchecked src/server/server.c testCaps \
  'PrefixMatch.WhatCannotBeAPrefixMatchesNothing' \
  'assert: tests/unit/test_caps.cpp: Value of: ghotiio_net_0_gnio_prefix_match(&too_long, 1, &a)' \
  '    if (p->bits > width) {' \
  '    if (p->bits > 4096) {'

# A header naming no client (UNKNOWN, LOCAL, a Unix-socket address) is
# counted against the proxy's address under the per-address cap, so a proxy
# sending more than 256 such connections is refused.
plant proxy-unnamed-client-per-address src/server/link.c testServer \
  'ServerProxy.HeadersNamingNoClientAreCountedAgainstTheProxy' \
  'assert: tests/unit/test_server.cpp: cs.back()->read_exactly(got, 1) == Got::DATA' \
  '  bool by_proxy = hdr.local;' \
  '  bool by_proxy = false;'

# Bytes that are not a header are taken for a client that sent none.
plant proxy-sniffed src/server/link.c testServer \
  'ServerProxy.ANoHeaderConnectionIsRefusedNotGuessed' \
  'assert: tests/unit/test_server.cpp: c.read_to_end(got) == Got::RESET' \
  '  GNIO_Result r = gnio_proxy_parse(link->rx, link->rx_len, &hdr, &used);
  if (r != GNIO_OK) {' \
  '  GNIO_Result r = gnio_proxy_parse(link->rx, link->rx_len, &hdr, &used);
  if (r == GNIO_ERR_FORMAT) {
    begin_protocol(link);
    return;
  }
  if (r != GNIO_OK) {'

# A closed link leaves its timer running, and is kept until it fires.
plant timer-leaked-per-connection src/server/link.c testServer \
  'ServerTimers.AnEndedConnectionLeavesNoTimer' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return stats_of(f.s).connections == 0; }, 3000ms)' \
  '  if (gcu_loop_op_is_pending(&link->timer_op)) {
    (void)gcu_loop_timer_cancel(gcu, &link->timer_op);
  }
  if (link->depth > 0 || busy(link)) {' \
  '  if (gcu_loop_op_is_pending(&link->timer_op) && link->timer_at == GNIO_NEVER) {
    (void)gcu_loop_timer_cancel(gcu, &link->timer_op);
  }
  if (link->depth > 0 || busy(link)) {'

# The drain time passes and nothing is ended: the stop waits on the
# connection.
plant stop-waits-on-connection src/server/server.c testServer \
  'ServerStop.TheDrainTimeEndsEveryConnection' \
  'assert: tests/unit/test_server.cpp: Value of: f.wait_ended(0, 3000ms)' \
  '  if (op->result.status == GCU_LOOP_OK) {
    end_links(loop);
  }' \
  '  (void)op;'

# The drain timer cannot start, and nothing else ends what is open: the stop
# never finishes.
plant drain-timer-failure-unbounded src/server/server.c testServer \
  'ServerStop.StopFinishesWhenItsDrainTimerCannotStart' \
  'assert: tests/unit/test_server.cpp: Value of: f.wait_ended(0, 3000ms)' \
  '      // Without the timer nothing would end what is still open, and a stop
      // must finish: end it now, as the drain time'"'"'s end would.
      end_links(loop);' \
  ''

# A listener that cannot start closes the socket the caller passed to adopt,
# which the caller still owns.
plant adopt-closes-callers-socket src/server/server.c testServer \
  'ServerAdopt.ARefusalLeavesTheSocketOpenAndTheCallers' \
  'assert: tests/unit/test_server.cpp: Value of: still_open(fd)' \
  '    (void)gcu_socket_close(sock); // the copy
  }
  return r;' \
  '    (void)gcu_socket_close(sock); // the copy
    close_native(native);
  }
  return r;'

# Inherited descriptors.

# Variables a parent left set are taken as this process's.
plant inherited-pid-unchecked src/inherit/inherit.c testInherit \
  'Inherited.MeantForAnotherProcessIsNone' \
  'assert: tests/unit/test_inherit.cpp: in_child([]() -> int { if (!place_descriptors()) { return 1; } ghotiio_cutil_0_gcu_env_set("LISTEN_PID", std::to_string(static_cast<long>(getppid())).c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "2"); ghotiio_net_0_GNIO_InheritedSockets s; if (ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK) { return 2; } if (s.count != 0 || cloexec(3)) { return 3; } if (!environment_clear()) { return 4; } return 0; }) == 0' \
  '  if (pid != (uint64_t)getpid()) {' \
  '  if (pid == 0) {'

# The count is read before the process ID: variables meant for another
# process, malformed, are reported as this process's broken environment.
plant inherited-read-before-pid src/inherit/inherit.c testInherit \
  'Inherited.MeantForAnotherProcessIsNoneEvenWhenMalformed' \
  'assert: tests/unit/test_inherit.cpp: in_child([]() -> int { if (!place_descriptors()) { return 1; } ghotiio_cutil_0_gcu_env_set("LISTEN_PID", std::to_string(static_cast<long>(getppid())).c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "2x"); ghotiio_cutil_0_gcu_env_set("LISTEN_FDNAMES", "one"); ghotiio_cutil_0_gcu_env_set("LISTEN_PIDFDID", "not a number"); ghotiio_net_0_GNIO_InheritedSockets s; if (ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK) { return 2; } return s.count == 0 && !cloexec(3) && environment_clear() ? 0 : 3; }) == 0' \
  '  } else if (pid_text && fds_text) {
    r = for_this_process(pid_text, pidfd_text, &mine);' \
  '  } else if (pid_text && fds_text
      && !parse_number(fds_text, (uint64_t)INT_MAX, &count)) {
    r = GNIO_ERR_FORMAT;
  } else if (pid_text && fds_text) {
    r = for_this_process(pid_text, pidfd_text, &mine);'

# Any failure to make a pidfd is taken for a system without pidfds, so the
# check passes on the process ID alone.
plant inherited-pidfd-error-passes src/inherit/inherit.c testInherit \
  'Inherited.APidfdThatCannotBeMadeIsAnError' \
  'assert: tests/unit/test_inherit.cpp: in_child([]() -> int { if (!place_descriptors()) { return 1; } uint64_t own = 0; if (!have_pidfd(&own)) { return 2; } ghotiio_cutil_0_gcu_env_set("LISTEN_PID", own_pid().c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_PIDFDID", std::to_string(own).c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "2"); struct rlimit rl; rl.rlim_cur = 32; rl.rlim_max = 32; if (setrlimit(RLIMIT_NOFILE, &rl) != 0) { return 3; } while (dup(0) >= 0) { } ghotiio_net_0_GNIO_InheritedSockets s; ghotiio_net_0_GNIO_Result r = ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s); if (r != GNIO_ERR_IO || s.count != 0) { return 4; } return !cloexec(3) ? 0 : 5; }) == 0' \
  '    return errno == ENOSYS || errno == EINVAL ? PIDFD_UNSUPPORTED
                                              : PIDFD_ERROR;' \
  '    return PIDFD_UNSUPPORTED;'

# The count is not bounded by the descriptors the process may hold.
plant inherited-count-unbounded src/inherit/inherit.c testInherit \
  'Inherited.ACountPastTheDescriptorLimitIsRefused' \
  'assert: tests/unit/test_inherit.cpp: in_child([]() -> int { if (!place_descriptors()) { return 1; } struct rlimit rl; rl.rlim_cur = 64; rl.rlim_max = 64; if (setrlimit(RLIMIT_NOFILE, &rl) != 0) { return 2; } ghotiio_cutil_0_gcu_env_set("LISTEN_PID", own_pid().c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "62"); ghotiio_net_0_GNIO_InheritedSockets s; if (ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_FORMAT || s.count != 0) { return 3; } ghotiio_cutil_0_gcu_env_set("LISTEN_PID", own_pid().c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "61"); if (ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_IO || s.count != 0) { return 4; } return 0; }) == 0' \
  '        || count > bound - FDS_START) {' \
  '        || bound == 0) {'

# Descriptors are changed one by one as they are checked, and a later one
# not open leaves the earlier ones changed.
plant inherited-changed-before-checked src/inherit/inherit.c testInherit \
  'Inherited.ADescriptorNotOpenChangesNone' \
  'assert: tests/unit/test_inherit.cpp: in_child([]() -> int { if (!place_descriptors()) { return 1; } close(5); ghotiio_cutil_0_gcu_env_set("LISTEN_PID", own_pid().c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "3"); ghotiio_net_0_GNIO_InheritedSockets s; if (ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s) != GNIO_ERR_IO || s.count != 0) { return 2; } return !cloexec(3) && !cloexec(4) ? 0 : 3; }) == 0' \
  '  for (uint64_t i = 0; i < count; i++) {
    if (fcntl((int)(FDS_START + i), F_GETFD) < 0) {
      return GNIO_ERR_IO; // not open
    }
  }' \
  '' \
  '    for (uint64_t i = 0; i < set; i++) {
      (void)fcntl((int)(FDS_START + i), F_SETFD, before[i]);
    }' \
  ''

# The descriptors are left inheritable, and pass on to every child.
plant inherited-left-inheritable src/inherit/inherit.c testInherit \
  'Inherited.DescriptorsAreFoundNamedAndCloseOnExec' \
  'assert: tests/unit/test_inherit.cpp: in_child([]() -> int { if (!place_descriptors()) { return 1; } ghotiio_cutil_0_gcu_env_set("LISTEN_PID", own_pid().c_str()); ghotiio_cutil_0_gcu_env_set("LISTEN_FDS", "2"); ghotiio_cutil_0_gcu_env_set("LISTEN_FDNAMES", "web:admin"); uint64_t inode = 0; if (have_pidfd(&inode)) { ghotiio_cutil_0_gcu_env_set("LISTEN_PIDFDID", std::to_string(inode).c_str()); } ghotiio_net_0_GNIO_InheritedSockets s; if (ghotiio_net_0_gnio_inherited_from_environment(nullptr, true, &s) != GNIO_OK) { return 2; } if (s.count != 2 || s.sockets[0].native != 3 || s.sockets[1].native != 4) { return 3; } if (std::strcmp(s.sockets[0].name, "web") != 0 || std::strcmp(s.sockets[1].name, "admin") != 0) { return 4; } if (!cloexec(3) || !cloexec(4)) { return 5; } if (!environment_clear()) { return 6; } ghotiio_net_0_gnio_inherited_free(&s); return 0; }) == 0' \
  '    if (before[set] < 0
        || fcntl(fd, F_SETFD, before[set] | FD_CLOEXEC) != 0) {' \
  '    if (before[set] < 0) {'

# The PROXY parser.

# A version 1 line's protocol name is checked only once its CRLF arrives.
plant proxy-v1-protocol-at-crlf src/proxy/proxy.c testProxy \
  'ProxyV1.ALineIsRefusedAtTheFirstByteNoLineCouldHave' \
  'assert: tests/unit/test_proxy.cpp: parse(text(line)).r == GNIO_ERR_FORMAT' \
  '    if (!proto_viable(d + start, i - start + 1)) {' \
  '    if (!proto_viable(d + start, i - start + 1) && i - start + 1 > 7) {'

# A version 1 line's addresses and ports are checked only once whole.
plant proxy-v1-fields-at-their-end src/proxy/proxy.c testProxy \
  'ProxyV1.ALineIsRefusedAtTheFirstByteNoLineCouldHave' \
  'assert: tests/unit/test_proxy.cpp: parse(text(line)).r == GNIO_ERR_FORMAT' \
  '      if (!ok) {
        return GNIO_ERR_FORMAT;
      }' \
  '      (void)ok;'

# A checksum after a LOCAL or UNSPEC-transport header's block goes unread.
plant proxy-checksum-only-with-addresses src/proxy/proxy.c testProxy \
  'ProxyV2.ChecksTheChecksumWhenNoAddressesAreTaken' \
  'assert: tests/unit/test_proxy.cpp: parse(bad).r == GNIO_ERR_CORRUPT' \
  '    if (tlvs(d, 16 + block, total) == GNIO_ERR_CORRUPT) {' \
  '    if (total == 0) {'

# An UNSPEC family's bytes are discarded when they are not fields, so a
# family byte changed to UNSPEC hides the checksum that would refuse it.
plant proxy-unspec-family-discards src/proxy/proxy.c testProxy \
  'ProxyV2.AChangedCommandFamilyOrLengthBitIsNeverTaken' \
  'assert: tests/unit/test_proxy.cpp: Value of: q.r != GNIO_OK || q.used == 0' \
  '  if (listed || (proxy && family == PP2_FAM_UNSPEC)) {' \
  '  if (listed) {'

# The checksum is read least significant byte first: the headers a
# real sender wrote are refused.
plant fuzz-proxy-checksum-little-endian src/proxy/proxy.c fuzz-replay \
  'refused when valid' \
  'assert: fuzz_net_proxy: invariant: refused when valid' \
  '    uint32_t got = ((uint32_t)d[crc_at] << 24) | ((uint32_t)d[crc_at + 1] << 16)
        | ((uint32_t)d[crc_at + 2] << 8) | (uint32_t)d[crc_at + 3];' \
  '    uint32_t got = ((uint32_t)d[crc_at + 3] << 24) | ((uint32_t)d[crc_at + 2] << 16)
        | ((uint32_t)d[crc_at + 1] << 8) | (uint32_t)d[crc_at];'

# Every header is refused: a parser that takes nothing breaks no
# invariant that only judges what it takes.
plant fuzz-proxy-refuses-everything src/proxy/proxy.c fuzz-replay \
  'refused when valid' \
  'assert: fuzz_net_proxy: invariant: refused when valid' \
  '  if (r == NEED_MORE) {
    *out_used = 0;
    return GNIO_OK;
  }
  return r;' \
  '  if (r == NEED_MORE) {
    *out_used = 0;
    return GNIO_OK;
  }
  return r == GNIO_OK ? GNIO_ERR_FORMAT : r;'

# A backoff whose timer is 0 ms: the listener retries a failing accept at
# once, which spins while the descriptors stay used up.
plant accept-backoff-no-pause src/server/server.c testServer \
  'ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets' \
  'assert: tests/unit/test_server.cpp: Expected: (gap.count() + 1) >= (static_cast<long long>(want[i]))' \
  '      s->timer_start(l->loop->gcu, &l->backoff_op, l->backoff_ms);' \
  '      s->timer_start(l->loop->gcu, &l->backoff_op, 0);'

# The pause is not reset by a taken connection: after one bad spell every
# later one starts at the longest pause.
plant accept-backoff-never-resets src/server/server.c testServer \
  'ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets' \
  'assert: tests/unit/test_server.cpp: f.events[before].delay_ms == 10u' \
  '    l->backoff_ms = 0;
    accept_one(' \
  '    accept_one('

# The pause doubles without a ceiling: a long spell leaves a listener
# paused for minutes after the descriptors come back.
plant accept-backoff-no-ceiling src/server/server.c testServer \
  'ServerBackoff.AnAcceptOutOfDescriptorsPausesDoublesToASecondAndResets' \
  'assert: tests/unit/test_server.cpp: f.events[i].delay_ms == want[i]' \
  ': l->backoff_ms >= BACKOFF_MAX_MS / 2 ? BACKOFF_MAX_MS' \
  ': false ? BACKOFF_MAX_MS'

# An accept that cannot start is not counted as a failed accept.
plant accept-start-failure-uncounted src/server/server.c testServer \
  'ServerBackoff.AnAcceptThatCannotStartIsCountedAndPausedOn' \
  'assert: tests/unit/test_server.cpp: st.accept_errors == 2u' \
  '  int e = r == GCU_LOOP_ERR_OS ? gcu_error_last() : 0;
  lock(s);
  COUNT_FIELD(s, accept_errors);
  unlock(s);' \
  '  int e = r == GCU_LOOP_ERR_OS ? gcu_error_last() : 0;'

# The drain time is not waited: a stop ends every connection at once.
plant drain-time-ignored src/server/server.c testServer \
  'ServerStop.ADrainStillServesAndEndsAtItsTime' \
  'assert: tests/unit/test_server.cpp: Value of: c.send_text(text)' \
  '            gcu_clock_ms_until((int64_t)(until > INT64_MAX ? INT64_MAX : until)))' \
  '            ((void)until, 0))'

# A hand-off reaching its loop after the stop is taken and served.
plant handoff-after-stop-taken src/server/link.c testServer \
  'ServerHandOff.AHandOffArrivingAfterTheStopIsRefused' \
  'assert: tests/unit/test_server.cpp: c2.read_to_end(got) == Got::RESET' \
  '  bool stopping = link->loop->stopping;
  if (!stopping) {' \
  '  bool stopping = false;
  if (false) {'

# A listening socket the system calls unusable is paused on instead of
# closed: the listener retries it for ever.
plant fatal-accept-error-backs-off src/server/server.c testServer \
  'ServerAcceptErrors.EachErrorIsClassifiedAsListed' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_accept_classify_posix(r.e) == r.want' \
  '  case EFAULT:
    return GNIO_ACCEPT_FATAL;' \
  '  case EFAULT:
    return GNIO_ACCEPT_BACKOFF;'

# A connection that was aborted before its accept pauses the listener, so any
# client can keep the others waiting.
plant accept-aborted-pauses src/server/server.c testServer \
  'ServerAcceptErrors.AConnectionAbortedBeforeItsAcceptDelaysNobody' \
  'assert: tests/unit/test_server.cpp: st.backoffs == 0u' \
  '  case GNIO_ACCEPT_RETRY:
    arm_accept(l);
    break;' '  case GNIO_ACCEPT_RETRY:
    backoff(l, e, false);
    break;'

# ... or closes it, so any client can stop the service.
plant accept-aborted-closes-the-listener src/server/server.c testServer \
  'ServerAcceptErrors.AConnectionAbortedBeforeItsAcceptDelaysNobody' \
  'assert: tests/unit/test_server.cpp: st.accept_errors == 1000u' \
  '  case GNIO_ACCEPT_RETRY:
    arm_accept(l);
    break;' '  case GNIO_ACCEPT_RETRY:
    listener_fail(l, true, e);
    break;'

# What wine says of a connection aborted before its accept is not known for
# that, and pauses.
plant accept-not-connected-pauses src/server/server.c testServer \
  'ServerAcceptErrors.EachErrorIsClassifiedAsListed' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_accept_classify_winsock(r.e) == r.want' \
  '  case 10057: // WSAENOTCONN: the same, as wine'\''s AcceptEx reports it
' ''

# A listener that another completion port has is paused on for ever: it
# never accepts, and nobody is told.
plant accept-taken-listener-backs-off src/server/server.c testServer \
  'ServerAcceptErrors.EachErrorIsClassifiedAsListed' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_accept_classify_winsock(r.e) == r.want' \
  '  case 87:    // ERROR_INVALID_PARAMETER: it is another completion port'\''s
' ''

# An accept error not listed is retried at once rather than paused on, a
# spin for any error that repeats.
plant unknown-accept-error-retried src/server/server.c testServer \
  'ServerAcceptErrors.EachErrorIsClassifiedAsListed' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_accept_classify_posix(r.e) == r.want' \
  '  default:
    return GNIO_ACCEPT_BACKOFF;
  }
#endif' \
  '  default:
    return GNIO_ACCEPT_RETRY;
  }
#endif'

# A version 2 header longer than the read buffer is never given room: the
# buffer stays at its size and the header is refused.
plant proxy-v2-buffer-not-grown src/server/link.c testServer \
  'ServerProxy.AVersion2HeaderLongerThanTheBufferIsTaken' \
  'assert: tests/unit/test_server.cpp: c.read_exactly(got, 2) == Got::DATA' \
  '        need = 16 + (((size_t)link->rx[14] << 8) | link->rx[15]);' \
  '        need = link->rx_cap;'

# An adopted socket is taken as a stream socket whether it listens or not.
plant adopt-takes-a-non-listener src/server/server.c testServer \
  'ServerAdopt.ANonListenerOrABadConfigurationIsRefusedAndLeftOpen' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_adopt_listener(f.s, static_cast<ghotiio_cutil_0_GCU_Socket_Native>(idle), ghotiio_cutil_0_GCU_SOCKET_IPV4, &lc, nullptr) == GNIO_ERR_INVALID' \
  '      gcu_socket_adopt(&sock, copy, GCU_SOCKET_ADOPT_LISTENER, s->alloc));' \
  '      gcu_socket_adopt(&sock, copy, GCU_SOCKET_ADOPT_STREAM, s->alloc));'

# A pressed budget does not stop the listener: new connections take the
# memory the open ones need to finish.
plant pressure-not-refused src/server/server.c testServer \
  'ServerLimits.APressedBudgetRefusesNewConnectionsAndServesOpenOnes' \
  'assert: tests/unit/test_server.cpp: refused(c2, a, "x") == Got::RESET' \
  '  } else if (gnio_budget_pressed(s->budget)) {' \
  '  } else if (false) {'

# The share is truncated, not rounded up: a budget short of its share by
# less than a byte reads as pressed.
plant pressure-share-truncated src/memory/budget.c testBudget \
  'Budget.PressureIsReachedAtTheShareRoundedUp' \
  'assert: tests/unit/test_budget.cpp: Value of: ghotiio_net_0_gnio_budget_pressed(b.b)' \
  '(rest * permille + 999) / 1000' \
  '(rest * permille) / 1000'

# The share is computed as one product, which wraps for a large limit.
plant pressure-product-overflows src/memory/budget.c testBudget \
  'Budget.PressureIsComputedWithoutOverflow' \
  'assert: tests/unit/test_budget.cpp: Value of: ghotiio_net_0_gnio_budget_pressed(b.b)' \
  '  return thousands * permille + (rest * permille + 999) / 1000;' \
  '  (void)thousands;
  (void)rest;
  return limit * permille / 1000;'

# The budget takes any share, 0 (always pressed) and past 1000 (never).
plant pressure-range-unchecked src/memory/budget.c testBudget \
  'Budget.PressureOutsideOneToAThousandIsRefused' \
  'assert: tests/unit/test_budget.cpp: ghotiio_net_0_gnio_budget_set_pressure(b.b, 0) == GNIO_ERR_INVALID' \
  '  if (!budget || permille == 0 || permille > 1000) {' \
  '  if (!budget) {'

# The server takes any share in its limits.
plant pressure-limit-unvalidated src/server/server.c testServer \
  'ServerLimits.APressureShareOverAThousandIsRefused' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_create(&cfg, &s) == GNIO_ERR_INVALID' \
  '      && l->budget_pressure_permille <= 1000;' \
  ';'

# A zero share is refused rather than selecting the default.
plant pressure-zero-not-default src/server/server.c testServer \
  'ServerLimits.AZeroPressureShareSelectsTheDefault' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_create(&sc, &s) == GNIO_OK' \
  '      && l->budget_pressure_permille <= 1000;' \
  '      && l->budget_pressure_permille >= 1
      && l->budget_pressure_permille <= 1000;'

# Destroy frees the server's own blocks before it learns that the budget is
# held elsewhere: the refused destroy has freed them, and the next frees them
# again.
plant destroy-frees-before-refusing src/server/server.c testServer \
  'ServerTls.ADestroyRefusedForItsBudgetLeavesTheServerWhole' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_destroy(s, &out) == GNIO_ERR_REFUSED' \
  '  // once nothing is, any memory the budget still holds is someone else'"'"'s.
  if (outstanding == 0 && foreign_bytes(s) > 0) {' \
  '  // once nothing is, any memory the budget still holds is someone else'"'"'s.
  if (false) {'

# The configured share never reaches the budget at creation.
plant pressure-not-set-at-create src/server/server.c testServer \
  'ServerLimits.ThePressureShareIsTheBudgets' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_budget_pressure(ghotiio_net_0_gnio_server_budget(f.s)) == 640u' \
  '  (void)gnio_budget_set_pressure(s->budget,
      pressure_of(&config->limits)); // validated above' \
  ''

# A changed share never reaches the budget.
plant pressure-not-changed-by-set-limits src/server/server.c testServer \
  'ServerLimits.ThePressureShareIsTheBudgets' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_budget_pressure(ghotiio_net_0_gnio_server_budget(f.s)) == 320u' \
  '    (void)gnio_budget_set_pressure(s->budget,
        pressure_of(limits)); // validated above' \
  ''

# A refused change has applied its limits before the timeouts are checked.
plant reconfigure-applies-half src/server/server.c testServer \
  'ServerReconfigure.AppliesBothOrNeither' \
  'assert: tests/unit/test_server.cpp: Value of: same(is_l, was_l)' \
  '  if (!s || (limits && !limits_valid(limits))
      || (timeouts && !timeouts_valid(timeouts))
      || (settings && !settings->data)) {
    return GNIO_ERR_INVALID;
  }' \
  '  if (!s || (limits && !limits_valid(limits))
      || (settings && !settings->data)) {
    return GNIO_ERR_INVALID;
  }
  if (timeouts && !timeouts_valid(timeouts)) {
    lock(s);
    if (limits) {
      s->limits = *limits;
    }
    unlock(s);
    return GNIO_ERR_INVALID;
  }'

# The timeouts are written without the lock an accept reads them under.
plant reconfigure-timeouts-unlocked src/server/server.c testServer \
  'ServerReconfigure.IsAppliedUnderTheServersLock' \
  'assert: tests/unit/test_server.cpp: f.s->timeouts.handshake_ms == 10000u' \
  '  lock(s);
  if (limits) {' \
  '  if (timeouts) {
    s->timeouts = *timeouts;
  }
  lock(s);
  if (limits) {'

# A connection already open is held to the time in force now, not its own.
plant open-connection-takes-new-proxy-time src/server/link.c testServer \
  'ServerReconfigure.AnOpenConnectionKeepsItsProxyHeaderTime' \
  'assert: tests/unit/test_server.cpp: old_one.read_to_end(got, 5000) == Got::RESET' \
  'now_ms() >= link->proxy_until) {' \
  'now_ms() >= link->accepted_ms + link->server->timeouts.proxy_header_ms) {'

# The two structs change in two holds of the lock, and an accept between them
# takes one of each change.
plant reconfigure-in-two-steps src/server/server.c testServer \
  'ServerReconfigure.NoAcceptSeesPartOfAChange' \
  'assert: tests/unit/test_server.cpp: mixed == 0u' \
  '  if (timeouts) {
    s->timeouts = *timeouts;
  }' \
  '  unlock(s);
  lock(s);
  if (timeouts) {
    s->timeouts = *timeouts;
  }'

# The budget changes outside the lock its limits change under.
plant reconfigure-budget-outside-the-lock src/server/server.c testServer \
  'ServerReconfigure.NoAcceptSeesPartOfAChange' \
  'assert: tests/unit/test_server.cpp: budget_mixed == 0u' \
  '    gnio_budget_set_limit(s->budget, limits->budget_bytes);
' \
  '    unlock(s);
    gnio_budget_set_limit(s->budget, limits->budget_bytes);
    lock(s);
'

# What is in force is copied out while a change is being written.
plant limits-read-unlocked src/server/server.c testServer \
  'ServerReconfigure.WhatIsInForceIsReadWhole' \
  'assert: tests/unit/test_server.cpp: torn_limits == 0u' \
  '  lock(s);
  *out = s->limits;
  unlock(s);' \
  '  *out = s->limits;'

plant timeouts-read-unlocked src/server/server.c testServer \
  'ServerReconfigure.WhatIsInForceIsReadWhole' \
  'assert: tests/unit/test_server.cpp: torn_timeouts == 0u' \
  '  lock(s);
  *out = s->timeouts;
  unlock(s);' \
  '  *out = s->timeouts;'

# No limits to set is taken for a change of nothing.
plant set-no-limits-taken src/server/server.c testServer \
  'ServerReconfigure.SettingNoLimitsIsRefused' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_set_limits(f.s, nullptr) == GNIO_ERR_INVALID' \
  '  if (!limits) {
    return GNIO_ERR_INVALID;
  }
  return gnio_server_reconfigure' \
  '  return gnio_server_reconfigure'

# An accept reads the limits in one hold of the lock and takes the
# application's settings in another. The lock is left free for a moment
# between the two, so that a change does come between them.
plant accept-in-two-holds src/server/server.c testServer \
  'ServerReconfigure.AConnectionTakesOneChangeWhole' \
  'assert: tests/unit/test_server.cpp: mixed == 0u' \
  '  st.handshake_ms = s->timeouts.handshake_ms;' \
  '  st.handshake_ms = s->timeouts.handshake_ms;
  unlock(s);
  for (uint64_t until = now_ms() + 2; now_ms() < until;) {
  }
  lock(s);'

# A connection whose TLS starts after its PROXY header takes the handshake
# time in force then.
plant handshake-time-read-late src/server/link.c testServer \
  'ServerReconfigure.AWaitingConnectionKeepsItsHandshakeTime' \
  'assert: tests/unit/test_server.cpp: Expected: (old_one.read_to_end(got, 5000)) != (Got::TIMEOUT)' \
  '  d.handshake_ms = link->handshake_ms;' \
  '  d.handshake_ms = link->server->timeouts.handshake_ms;'

# on_accept is told the settings in force when it is called.
plant settings-read-late src/server/link.c testServer \
  'ServerReconfigure.AConnectionIsToldTheSettingsItWasAcceptedUnder' \
  'assert: tests/unit/test_server.cpp: f.peer(1)->info.settings == &first' \
  '  link->info.settings = link->settings ? link->settings->given.data : NULL;' \
  '  link->info.settings = link->server->settings
      ? link->server->settings->given.data : NULL;'

# The connection goes on naming settings that may have been released.
plant settings-named-after-accept src/server/link.c testServer \
  'ServerReconfigure.AConnectionIsToldTheSettingsItWasAcceptedUnder' \
  'assert: tests/unit/test_server.cpp: Value of: f.peer(1)->settings_gone' \
  '  link->info.settings = NULL;
' \
  ''

# A connection that ends before its protocol is asked keeps them for good.
plant settings-kept-by-a-refused-link src/server/link.c testServer \
  'ServerReconfigure.AConnectionIsToldTheSettingsItWasAcceptedUnder' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return first.released == 1; })' \
  '  settings_done(link);
  // Before' \
  '  // Before'

# A change refused for want of memory has applied its limits.
plant settings-refused-half-applied src/server/server.c testServer \
  'ServerReconfigure.SettingsThatCannotBeHeldChangeNothing' \
  'assert: tests/unit/test_server.cpp: f.s->limits.max_connections == cfg.limits.max_connections' \
  '    if (!held) {
      return GNIO_ERR_OOM;' \
  '    if (!held) {
      s->limits = *limits;
      return GNIO_ERR_OOM;'

# A connection not started counts its age from the clock's zero.
plant conn-age-before-start src/conn/conn.c testEnd_hook \
  'EndHook.TheAccessorsSayWhatTheReportSays' \
  'assert: tests/unit/test_end_hook.cpp: ghotiio_net_0_gnio_conn_age_ms(d.n.conn) == 0u' \
  '  if (!c || !c->started) {
    return 0;
  }
  uint64_t now = c->end_reported' \
  '  if (!c) {
    return 0;
  }
  uint64_t now = c->end_reported'

# The cutil loop handed back is the first loop's, whichever was asked for.
plant loop-cutil-wrong-loop src/server/server.c testServer \
  'ServerLoops.TheCutilLoopOfARunThreadsLoopRunsWorkOnItsThread' \
  'assert: tests/unit/test_server.cpp: Expected: (p[0]->cutil_at_open) != (p[1]->cutil_at_open)' \
  '  return loop ? loop->gcu : NULL;' \
  '  return loop ? loop->server->loops->gcu : NULL;'

# The outstanding count leaves out what is not a connection.
plant outstanding-counts-connections-only src/server/server.c testServer \
  'ServerDestroy.OutstandingIsTheCountDestroyRefusesWith' \
  'assert: tests/unit/test_server.cpp: Failed: nothing outstanding; destroy would free the server' \
  '  size_t outstanding = outstanding_locked(s);
  unlock(s);
  if (outstanding == 0 && foreign_bytes(s) > 0) {' \
  '  size_t outstanding = (size_t)READ_FIELD(s, connections);
  unlock(s);
  if (outstanding == 0 && foreign_bytes(s) > 0) {'

# ---- TLS as a client ------------------------------------------------------

# The dialed name's trailing dot is left on the name TLS is given.
plant trailing-dot-to-tls src/dial/dial.c testDial_tls \
  'DialTls.TrailingDotIsDroppedForTls' \
  'assert: tests/unit/test_dial_tls.cpp: dial(dialer.get(), loop, c, client.ep, nullptr, server.port, "toy.test.") == GNIO_OK' \
  '  if (len && host[len - 1] == '\''.'\'') {
    len--;' \
  '  if (false) {
    len--;'

# A client's upgrade carries on with what followed the server's go-ahead.
plant client-starttls-carries-plaintext src/conn/conn.c testDial_tls \
  'DialTls.ClientUpgradeRefusesInjectedServerBytes' \
  'assert: tests/unit/test_dial_tls.cpp: u.upgraded == GNIO_ERR_REFUSED' \
  '    if (start->trailing > 0 || c->held > 0
        || (c->buffered && c->buffered(c->buffered_ctx))) {' \
  '    if (!client && (start->trailing > 0 || c->held > 0
        || (c->buffered && c->buffered(c->buffered_ctx)))) {'

# A client's upgrade is taken without a server's name.
plant client-host-unchecked src/conn/conn.c testDial_tls \
  'DialTls.TheRoleDecidesWhetherAHostIsGiven' \
  'assert: tests/unit/test_dial_tls.cpp: ghotiio_net_0_gnio_conn_start_tls(u.conn, client.ep, nullptr) == GNIO_ERR_INVALID' \
  '  if (client ? !host_ok(start->host, start->host_len)' \
  '  if (client ? start->host && !host_ok(start->host, start->host_len)'

# A server's upgrade is taken with a name.
plant server-host-accepted src/conn/conn.c testDial_tls \
  'DialTls.TheRoleDecidesWhetherAHostIsGiven' \
  'assert: tests/unit/test_dial_tls.cpp: ghotiio_net_0_gnio_conn_start_tls(u.conn, server_side.ep, &s) == GNIO_ERR_INVALID' \
  '             : start->host != NULL || start->host_len != 0
                 || start->session || start->offer_early_data) {' \
  '             : start->session != NULL || start->offer_early_data) {'

# A client handshake takes a place under the loop's cap.
plant client-handshake-counted src/conn/conn.c testDial_tls \
  'DialTls.AClientHandshakeIsNotCountedAgainstTheLoop' \
  'assert: tests/unit/test_dial_tls.cpp: u.results[1] == GNIO_OK' \
  '  } else if (d && d->handshakes && !client) {' \
  '  } else if (d && d->handshakes) {'

# A dial takes a server's endpoint.
plant server-endpoint-dials src/dial/dial.c testDial_tls \
  'DialTls.WhatDoesNotFitIsRefused' \
  'assert: tests/unit/test_dial_tls.cpp: dial(dialer.get(), loop, c, server_side.ep, "toy.test", 443) == GNIO_ERR_INVALID' \
  '      && (gnio_tls_endpoint_role(options->tls) != GTLS_ROLE_CLIENT
          || !gnio_dial_tls_name(' \
  '      && (!gnio_dial_tls_name('

# A listener takes a client's endpoint.
plant listener-takes-client-endpoint src/server/server.c testDial_tls \
  'DialTls.AListenerTakesNoClientEndpoint' \
  'assert: tests/unit/test_dial_tls.cpp: ghotiio_net_0_gnio_server_listen(server, &a, &c, nullptr) == GNIO_ERR_INVALID' \
  '      && (!c->tls || gnio_tls_endpoint_role(c->tls) == GTLS_ROLE_SERVER);' \
  ';'

# A client's settings keep a server's.
plant client-strict-accepted src/tls/endpoint.c testDial_tls \
  'DialTls.AClientEndpointTakesNoServerSettings' \
  'assert: tests/unit/test_dial_tls.cpp: ghotiio_net_0_gnio_tls_settings_problem(&e.settings, GTLS_ROLE_CLIENT) == "strict_server_name is a server'\''s setting"' \
  '    if (s->strict_server_name != GNIO_SNI_STRICT_AUTO) {' \
  '    if (false) {'
plant client-ticket-keys-accepted src/tls/endpoint.c testDial_tls \
  'DialTls.AClientEndpointTakesNoServerSettings' \
  'assert: tests/unit/test_dial_tls.cpp: ghotiio_net_0_gnio_tls_settings_problem(&e.settings, GTLS_ROLE_CLIENT) == "ticket keys are a server'\''s"' \
  '    if (s->config->ticket_key_count || s->config->ticket_keys) {' \
  '    if (false) {'
plant client-status-store-accepted src/tls/endpoint.c testDial_tls \
  'DialTls.AClientEndpointTakesNoServerSettings' \
  'assert: tests/unit/test_dial_tls.cpp: e.make() == GNIO_ERR_INVALID' \
  '      || (config->role == GTLS_ROLE_CLIENT && config->status_store)) {' \
  ') {'

# A dial does not hold its endpoint.
plant dial-endpoint-not-held src/dial/dial.c testDial_tls \
  'DialTls.ADialHoldsItsEndpoint' \
  'assert: tests/unit/test_dial_tls.cpp: r == GNIO_ERR_REFUSED' \
  '    gnio_tls_endpoint_hold(d->options.tls);' \
  '' \
  '    gnio_tls_endpoint_unhold(d->options.tls);' \
  ''

# A session made under settings since replaced resumes, with their trust.
plant session-of-old-settings src/tls/endpoint.c testDial_tls \
  'TlsSession.OneOfOtherSettingsIsPassedOver' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: elsewhere.resumed' \
  '  if (s->number != t->number) {' \
  '  if (t->number == 0) {'

# A swap keeps the number of the settings before.
plant session-contexts-unnumbered src/tls/endpoint.c testDial_tls \
  'TlsSession.OneOfOtherSettingsIsPassedOver' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: after.resumed' \
  '  t->number = gcu_atomic_fetch_add_u64(&last_number, 1) + 1;' \
  '  t->number = ep->current ? ep->current->number
                         : gcu_atomic_fetch_add_u64(&last_number, 1) + 1;'

# A TLS 1.3 ticket is offered as often as it is given.
plant session-ticket-twice src/tls/endpoint.c testDial_tls \
  'TlsSession.ATls13OneIsOfferedOnce' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: third.resumed' \
  '  if (s->once
      && ' \
  '  if (false && '

# A TLS 1.2 session is spent by its first use.
plant session-tls12-spent src/tls/endpoint.c testDial_tls \
  'TlsSession.ATls12OneServesAgain' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: again.resumed' \
  '  s->once = info.version == 0x0304;' \
  '  s->once = true;'

# A dial forgets the session it was given.
plant session-not-offered src/dial/dial.c testDial_tls \
  'TlsSession.OneIsResumed' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: second.resumed' \
  '    start.session = d->options.session;' \
  ''

# A dial does not hold the session it was given.
plant session-not-held src/dial/dial.c testDial_tls \
  'TlsSession.ADialHoldsTheOneItIsGiven' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: second.resumed' \
  '    gnio_tls_session_retain(d->options.session);' \
  '' \
  '    gnio_tls_session_release(d->options.session);' \
  ''

# A session is told once nothing else is left to do.
plant session-after-data src/conn/conn.c testTls_wrap \
  'TlsSession.OneThatComesWithDataIsToldFirst' \
  'assert: tests/unit/test_tls_wrap.cpp: p.r.events[1] == "session"' \
  '    if (tls_session(c)) {
      continue;
    }
' '' \
  '    if (!progressed) {
      break;' \
  '    if (tls_session(c)) {
      continue;
    }
    if (!progressed) {
      break;'

# A session without TLS is taken and forgotten.
plant session-without-tls src/dial/dial.c testDial_tls \
  'TlsSession.OneThatHasNoPlaceIsRefused' \
  'assert: tests/unit/test_dial_tls.cpp: r == GNIO_ERR_INVALID' \
  '
      || ((options->session || options->offer_early_data) && !options->tls)) {' \
  ') {'

# The alert the peer sent is told as the one this end did.
plant peer-alert-is-ours src/conn/conn.c testTls_wrap \
  'TlsEnd.ThePeersAlertIsTold' \
  'assert: tests/unit/test_tls_wrap.cpp: Expected: (r.theirs) != (0u)' \
  '  return c && c->tls ? gtls_conn_peer_alert(c->tls) : 0;' \
  '  return c && c->tls ? gtls_conn_alert(c->tls) : 0;'

# A dial with TLS hands over a connection in plaintext.
plant dial-tls-not-started src/dial/dial.c testDial_tls \
  'DialTls.CompletesAgainstAListener' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: c.open' \
  '  if (d->options.tls) {
    // The handshake follows' \
  '  if (false) {
    // The handshake follows'

# A dialed connection whose timer cannot start inside a call into it is left
# for the posted record, which does nothing: it is never told.
plant dialed-timer-failure-untold src/server/link.c testDial_loop \
  'DialLoop.ATimerThatCannotStartInsideACallbackEndsTheConnection' \
  'assert: tests/unit/test_dial_loop.cpp: Value of: loop.until([&] { return c.ended != GNIO_END_OPEN; })' \
  '  if (link->phase == PHASE_RUNNING) {
    (void)gnio_conn_close(link->conn, link->end_as);' \
  '  if (false) {
    (void)gnio_conn_close(link->conn, link->end_as);'

# Outside one, the link is closed under the connection instead.
plant dialed-timer-failure-closes-the-link src/server/link.c testDial_loop \
  'DialLoop.AConnectionWhoseTimerCannotStartIsEnded' \
  'assert: tests/unit/test_dial_loop.cpp: Value of: loop.until([&] { return c.ended != GNIO_END_OPEN; })' \
  '  // Last: the link may be freed inside.
  (void)gnio_conn_close(link->conn, link->end_as);' \
  '  // Last: the link may be freed inside.
  link_close(link, true);'

# A STARTTLS goes ahead over plaintext the fiber adapter holds.
plant fiber-buffer-unseen-by-upgrade src/fiber/fiber.c testDial_tls \
  'DialTls.AFiberAdaptersUnreadBytesRefuseTheUpgrade' \
  'assert: tests/unit/test_dial_tls.cpp: ghotiio_net_0_gnio_conn_start_tls(conn, client.ep, &start) == GNIO_ERR_CANCELLED' \
  '    gnio_conn_set_buffered(conn, buffered, fc);' \
  '    (void)buffered;'

# A fiber parked for room across a STARTTLS is never woken.
plant fiber-upgrade-not-told src/fiber/fiber.c testFiber \
  'Fiber.ParkedForRoomAcrossAnUpgradeIsWoken' \
  'assert: tests/unit/test_fiber.cpp: Value of: r.done' \
  '  out_handler->on_tls_ready = on_tls_ready;' \
  '  (void)on_tls_ready;'

# A parked fiber hears of a server's stop only at the drain time's end.
plant fiber-stop-not-told src/fiber/fiber.c testFiber \
  'Fiber.AStopWakesTheWaitingPark' \
  'assert: tests/unit/test_fiber.cpp: Value of: r.done' \
  '  fc->stopping = true;
  announce(fc, first);' \
  '  fc->stopping = true;
  (void)first;'

# Every park after a stop says so, and none waits.
plant fiber-stop-told-again src/fiber/fiber.c testFiber \
  'Fiber.AServersStopIsSaidOnce' \
  'assert: tests/unit/test_fiber.cpp: whys.size() == 2u' \
  '    if (fc->stopping && !fc->stop_told) {' \
  '    if (fc->stopping) {'

# The dialer's own resolver keeps cutil's queue, which holds half the lookups
# the limit allows.
plant dialer-resolver-queue-default src/dial/dial.c testDial_loop \
  'DialLoop.TheDialersOwnResolverHoldsEveryLookupItsLimitAllows' \
  'assert: tests/unit/test_dial_loop.cpp: dialer.dial(*clients.back(), "held.test", 80) == GNIO_OK' \
  '      resolving.max_queued = need;' \
  '      (void)need;'

# A resolver's refusal at its own limit is not counted.
plant resolver-limit-uncounted src/dial/dial.c testDial_loop \
  'DialLoop.AResolversOwnLimitIsCounted' \
  'assert: tests/unit/test_dial_loop.cpp: st.refused_lookups == 1u' \
  '    if (r == GNIO_ERR_LIMIT) {
      COUNT(dialer, refused_lookups);' \
  '    if (r == GNIO_ERR_LIMIT) {'

# A scripted start that runs out of memory part way leaves answers naming the
# lookup the dialer frees.
plant script-answers-outlive-failed-start src/script/dial_script.c testResolver \
  'Resolver.AScriptedStartThatFailsLeavesNothingDue' \
  'assert: tests/unit/test_resolver.cpp: due == (18446744073709551615UL)' \
  '      while (*mine) {' \
  '      while (*mine && !mine) {'

# A dial made from an outcome runs in the tick that made it.
plant dial-made-in-a-tick-runs-in-it src/dial/dial.c testDial_engine \
  'Dial.ADialMadeFromAnOutcomeWaitsForTheNextTick' \
  'assert: tests/unit/test_dial_engine.cpp: again->calls == 0' \
  '    d->ticked = dialer->tick;' \
  '    d->ticked = 0;'

# The two families share one bound, so many IPv4 answers drop IPv6 ones.
plant address-bound-shared src/dial/dial.c testDial_engine \
  'Dial.EachFamilyHasItsOwnBoundOnAddresses' \
  'assert: tests/unit/test_dial_engine.cpp: tried[1] == 128u' \
  '    if (d->count_of[f] >= MAX_ADDRESSES) {' \
  '    if (d->count >= MAX_ADDRESSES) {'

# The bound lets one more in than it says.
plant address-bound-off-by-one src/dial/dial.c testDial_engine \
  'Dial.AddressesPastTheBoundAreIgnored' \
  'assert: tests/unit/test_dial_engine.cpp: ghotiio_net_0_gnio_script_connector_attempts(w.sc) == 128u' \
  '    if (d->count_of[f] >= MAX_ADDRESSES) {' \
  '    if (d->count_of[f] > MAX_ADDRESSES) {'

# A socket the system would not make is reported without its error.
plant socket-error-dropped src/dial/connector.c testDial_loop \
  'DialLoop.ASocketTheHostWillNotGiveIsALocalFailure' \
  'assert: tests/unit/test_dial_loop.cpp: c.report.os_error == 24' \
  '    int why = made == GCU_SOCKET_ERR_OS ? gcu_error_last() : 0;' \
  '    int why = 0;'

# A host out of descriptors reads as an unreachable destination.
plant local-failure-reads-unreachable src/dial/dial.c testDial_loop \
  'DialLoop.ASocketTheHostWillNotGiveIsALocalFailure' \
  'assert: tests/unit/test_dial_loop.cpp: c.report.failure == GNIO_DIAL_LOCAL' \
  '      d->last_failure = a->result == GNIO_ERR_LIMIT' \
  '      d->last_failure = a->result == GNIO_ERR_OOM'

# A failed connect's error is not passed on.
plant connect-error-dropped src/dial/connector.c testDial_loop \
  'DialLoop.AConnectThatFailsAtOnceSaysWhy' \
  'assert: tests/unit/test_dial_loop.cpp: c.report.os_error == 101' \
  '        op->result.status == GCU_LOOP_ERR_OS ? op->result.os_error : 0, t);' \
  '        0, t);'

# A name with an empty label is dialed.
plant empty-label-dialed src/dial/dial.c testDial_engine \
  'DialOptions.ANameWithAnEmptyLabelIsRefused' \
  'assert: tests/unit/test_dial_engine.cpp: ghotiio_net_0_gnio_dial_name(w.dialer, nullptr, name, std::strlen(name), 80, &o, nullptr) == GNIO_ERR_INVALID' \
  '  return memchr(text, '\'':'\'', len) || !labels_ok(name, len) ? GNIO_ERR_INVALID' \
  '  return memchr(text, '\'':'\'', len) ? GNIO_ERR_INVALID'

# A pool key keeps the TLS name as written, its trailing dot with it.
plant pool-key-tls-name-raw src/dial/dial.c testDial_engine \
  'PoolKey.HoldsTheNameTlsIsGiven' \
  'assert: tests/unit/test_dial_engine.cpp: b.tls_host == "sni.example"' \
  '    lower_copy(out_key->tls_host, tls_host, tls_len);' \
  '    lower_copy(out_key->tls_host, options->tls_host, options->tls_host_len);'

# The caller's policy table is kept and not used.
plant policy-table-unused src/dial/dial.c testDial_engine \
  'DialOptions.ACallersPolicyTableOrdersTheAddresses' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "192.0.2.1@0 2001:db8::1@250 198.51.100.1@500"' \
  '  gnio_dial_sort(d->dialer->policy, d->dialer->policy_count, d->entries, all,' \
  '  gnio_dial_sort(NULL, 0, d->entries, all,'

# An IPv4 row is read as a prefix of the unmapped address.
plant policy-ipv4-row-unmapped src/dial/sort.c testDial_engine \
  'DialOptions.ACallersPolicyTableOrdersTheAddresses' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "192.0.2.1@0 2001:db8::1@250 198.51.100.1@500"' \
  '    bits += 96; // of the mapped form' \
  '    bits += 0;'

# A table that leaves some address without a row is taken.
plant policy-without-default-taken src/dial/dial.c testDial_engine \
  'DialOptions.APolicyTableThatCannotBeUsedIsRefused' \
  'assert: tests/unit/test_dial_engine.cpp: w.create() == GNIO_ERR_INVALID' \
  '  return all;
}' \
  '  return all || count;
}'

# Every IPv6 connect fails.
plant ipv6-never-connects src/dial/connector.c testDial_loop \
  'DialLoopback.AnIpv6AddressIsConnectedTo' \
  'assert: tests/unit/test_dial_loop.cpp: c.result == GNIO_OK' \
  '  GCU_Loop_Result r = gcu_loop_connect(loop, &c->op, c->sock, address);' \
  '  if (address->family == GCU_SOCKET_IPV6) {
    finish(c, GNIO_ERR_IO, 0, none);
    return;
  }
  GCU_Loop_Result r = gcu_loop_connect(loop, &c->op, c->sock, address);'

# The loop's timer is never set for the next attempt.
plant stagger-timer-unset src/dial/dial.c testDial_loop \
  'DialLoop.TheNextAddressIsTriedWhenTheStaggerIsDue' \
  'assert: tests/unit/test_dial_loop.cpp: Value of: loop.until([&] { return c.calls; })' \
  'next = d->attempting ? attempt_due(d) : d->resolution_at;' \
  'next = d->attempting ? GNIO_NEVER : d->resolution_at;'

# The loop's timer is never set for the dial's deadline.
plant deadline-timer-unset src/dial/dial.c testDial_loop \
  'DialLoop.ADialNothingAnswersEndsAtItsDeadline' \
  'assert: tests/unit/test_dial_loop.cpp: Value of: loop.until([&] { return c.calls; })' \
  '  uint64_t at = d->deadline;
' \
  '  uint64_t at = GNIO_NEVER;
'

# A dialed connection's timer is never started.
plant dialed-timers-never-start src/server/link.c testDial_loop \
  'DialLoop.ADialedConnectionsDeadlinePasses' \
  'assert: tests/unit/test_dial_loop.cpp: Value of: loop.until([&] { return c.ended != GNIO_END_OPEN; })' \
  '  if (gcu_loop_op_is_pending(&link->timer_op)) {
    if (want < link->timer_at) {' \
  '  if (link->dialed) {
    return;
  }
  if (gcu_loop_op_is_pending(&link->timer_op)) {
    if (want < link->timer_at) {'

# A dialed connection's handshake does not take the dialer's time.
plant dialer-handshake-time-ignored src/dial/dial.c testDial_tls \
  'DialTls.TheDialersHandshakeTimeEndsASilentHandshake' \
  'assert: tests/unit/test_dial_tls.cpp: Expected: (std::chrono::steady_clock::now() - from) < (std::chrono::milliseconds(unasked.handshake_ms / 2))' \
  'start.handshake_ms = dialer->timeouts.handshake_ms;' \
  'start.handshake_ms = 0;' \
  'dialer->timeouts.handshake_ms, dialer->clock, dialer->budget);' \
  '0, dialer->clock, dialer->budget);'

# A dial by name verifies the dialed name whatever host is given.
plant tls-host-override-ignored src/dial/dial.c testDial_tls \
  'DialTls.AGivenTlsHostIsTheNameVerified' \
  'assert: tests/unit/test_dial_tls.cpp: Value of: c.open' \
  '          || !gnio_dial_tls_name(
              options->tls_host ? options->tls_host : n.host,
              options->tls_host ? options->tls_host_len : n.host_len,' \
  '          || !gnio_dial_tls_name(
              n.host,
              n.host_len,'

# The system connector is not asked for source addresses.
plant system-sources-never-asked src/dial/connector.c testDial_loop \
  'DialLoop.AnAddressWithNoSourceIsTriedLast' \
  'assert: tests/unit/test_dial_loop.cpp: c.report.attempts == 1u' \
  'out_connector->sources = sources;' \
  'out_connector->sources = NULL;
  (void)sources;'

# A client's context is built without the revocation store.
plant client-revocation-store-withheld src/tls/endpoint.c testDial_tls \
  'DialTls.AClientContextHasTheRevocationStore' \
  'assert: tests/unit/test_dial_tls.cpp: revocation == store' \
  '  bool checks_peer = !server
      || ' \
  '  bool checks_peer = false
      || '

# The dialer's counts leave out its handshakes.
plant dialer-handshake-counts-missing src/dial/dial.c testDial_tls \
  'DialTls.TheDialersCountsHoldHandshakesAndBytes' \
  'assert: tests/unit/test_dial_tls.cpp: st.handshakes_completed == 1u' \
  '  out->handshakes_completed = gnio_counter_read(&c->handshakes_completed);
' \
  ''

# The dialer's counts leave out what was read.
plant dialer-byte-counts-missing src/dial/dial.c testDial_tls \
  'DialTls.TheDialersCountsHoldHandshakesAndBytes' \
  'assert: tests/unit/test_dial_tls.cpp: Expected: (st.bytes_in) > (7u)' \
  '  out->bytes_in = gnio_counter_read(&c->bytes_in);
' \
  ''

# A progress rule's end is not reported as a timeout.
plant rule-ends-not-timeouts src/conn/conn.c testEnd_hook \
  'EndHook.ReportsTheStallAndRateRules' \
  'assert: tests/unit/test_end_hook.cpp: Value of: d.reports[0].timed_out' \
  'reason >= GNIO_END_DEADLINE && reason <= GNIO_END_WRITE_RATE' \
  'reason >= GNIO_END_DEADLINE && reason <= GNIO_END_DEADLINE'

# The end report does not say which timer.
plant report-timer-dropped src/conn/conn.c testEnd_hook \
  'EndHook.ReportsTheStallAndRateRules' \
  'assert: tests/unit/test_end_hook.cpp: d.reports[0].timer == row.timer' \
  '  r->timer = c->timer;
' \
  ''

# An attempt's lack of memory is forgotten.
plant attempt-oom-read-as-network src/dial/dial.c testDial_engine \
  'DialEngine.AnAttemptOutOfMemoryIsNotANetworkFailure' \
  'assert: tests/unit/test_dial_engine.cpp: out->result == GNIO_ERR_OOM' \
  '      if (a->result == GNIO_ERR_OOM) {
        d->lost = true;
      }
' \
  ''

# A dial that could not try everything says the network refused it.
plant dial-resolver-oom-read-as-refusal src/dial/dial.c testDial_engine \
  'DialEngine.ARefusalBesideAResolverOutOfMemoryIsNoMemory' \
  'assert: tests/unit/test_dial_engine.cpp: out->result == GNIO_ERR_OOM' \
  'return d->walking ? false : d->stalled || d->lost || d->status[V6] == GNIO_RESOLVE_OOM
      || d->status[V4] == GNIO_RESOLVE_OOM;' \
  'return d->walking ? false : d->stalled || d->lost;'

plant dial-dropped-addresses-read-as-refusal src/dial/dial.c testDial_engine \
  'DialEngine.ARefusalAfterAddressesWereDroppedIsNoMemory' \
  'assert: tests/unit/test_dial_engine.cpp: out->result == GNIO_ERR_OOM' \
  '      d->lost = true;
      return;' \
  '      return;'

# The connection is not held over on_open and on_dialed.
plant on-open-destroy-unheld src/dial/dial.c testDial_loop \
  'DialLoop.OnOpenMayDestroyTheConnection' \
  'assert: tests/unit/test_dial_loop.cpp: seen.reason == GNIO_END_LOCAL' \
  '  gnio_conn_hold(conn);
' \
  '' \
  '    gnio_conn_destroy(conn);
    gnio_conn_unhold(conn);
' \
  '    gnio_conn_destroy(conn);
' \
  '  finish(d, GNIO_OK, GNIO_DIAL_NONE, conn);
  gnio_conn_unhold(conn);
' \
  '  finish(d, GNIO_OK, GNIO_DIAL_NONE, conn);
'

# Canceling the system resolver's lookup does nothing.
plant system-resolver-cancel-does-nothing src/dial/resolver_system.c testDial_loop \
  'DialLoop.ACanceledDialGivesUpItsPlaceInTheResolver' \
  'assert: tests/unit/test_dial_loop.cpp: dialer.dial(second, "second.test", 80) == GNIO_OK' \
  '  Lookup * l = gnio_lookup_data(lookup);
  for (int f = V6; f <= V4; f++) {
    if (!l->answered[f]) {
      (void)gcu_resolver_lookup_cancel(&l->family[f]);
    }
  }
  free_lookup(l);
' \
  '  (void)lookup;
'

# A second lookup that cannot start leaves the first.
plant first-lookup-left-behind src/dial/resolver_system.c testDial_loop \
  'DialLoop.ADialWhoseSecondLookupCannotStartLeavesNoneBehind' \
  'assert: tests/unit/test_dial_loop.cpp: dialer.dial(after, "after.test", 80) == GNIO_OK' \
  '      if (f == V4) {
        (void)gcu_resolver_lookup_cancel(&l->family[V6]);
      }
      free_lookup(l);
' \
  ''

# A connection with no transport is handed over.
plant link-attach-failure-ignored src/dial/dial.c testDial_loop \
  'DialLoop.AConnectionWithNoMemoryForItsBuffersIsNotHandedOver' \
  'assert: tests/unit/test_dial_loop.cpp: Death test: dial_without_buffers()' \
  '  if (r != GNIO_OK) {
    gnio_conn_destroy(conn);
    finish(d, r, GNIO_DIAL_NONE, NULL);
    return;
  }
  gnio_hop_attach(' \
  '  gnio_hop_attach('

# A second fiber parks on one adapter.
plant fiber-second-park-taken src/fiber/fiber.c testFiber \
  'Fiber.ASecondParkIsRefused' \
  'assert: tests/unit/test_fiber.cpp: twice.second == GNIO_ERR_INVALID' \
  '!on_thread(fc) || fc->parked) {' \
  '!on_thread(fc)) {'

# A park resumed on another thread carries on.
plant fiber-resume-off-thread-unnoticed src/fiber/fiber.c testFiber \
  'Fiber.AParkResumedOnAnotherThreadIsRefused' \
  'assert: tests/unit/test_fiber.cpp: moving.result == GNIO_ERR_INVALID' \
  '    if (!on_thread(fc)) {
      return GNIO_ERR_INVALID;
    }
' \
  ''

# Bytes that cannot be kept are dropped and the connection goes on.
plant fiber-oom-keeps-connection src/fiber/fiber.c testFiber \
  'Fiber.NoMemoryForWhatArrivesEndsTheConnection' \
  'assert: tests/unit/test_fiber.cpp: ghotiio_net_0_gnio_fiber_conn_end_reason(r.fc) == GNIO_END_OOM' \
  '    (void)gnio_conn_close(conn, GNIO_END_OOM);
' \
  '    (void)0;
'

# A name server to ask again is reported as one that failed.
plant resolver-try-again-lost src/dial/resolver_system.c testDial_loop \
  'DialLoop.TheSystemResolversFailuresAreTold' \
  'assert: tests/unit/test_dial_loop.cpp: c.report.failure == row.failure' \
  'return GNIO_RESOLVE_TRY_AGAIN;' \
  'return GNIO_RESOLVE_FAILED;'

# The system's number for a failed lookup is dropped.
plant resolver-os-error-dropped src/dial/resolver_system.c testDial_loop \
  'DialLoop.TheSystemResolversFailuresAreTold' \
  'assert: tests/unit/test_dial_loop.cpp: c.report.os_error == row.answer.error' \
  'out.os_error = answer->error ? answer->error : answer->os_error;' \
  'out.os_error = 0;'

# A delivery after the cancel is taken.
plant answer-after-cancel-taken src/dial/dial.c testDial_engine \
  'DialEngine.AnAnswerAfterACancelIsIgnored' \
  'assert: tests/unit/test_dial_engine.cpp: w.stats().lookups_in_flight == 0u' \
  'if (!lookup || !answer || !lookup->live
' \
  'if (!lookup || !answer
'

# An answer's address of the other family is dialed.
plant wrong-family-address-taken src/dial/dial.c testDial_engine \
  'DialEngine.AnAddressOfAnotherFamilyInAnAnswerIsIgnored' \
  'assert: tests/unit/test_dial_engine.cpp: out->report.failure == GNIO_DIAL_NOT_FOUND' \
  'if (answer->addresses[i].family == answer->family) {' \
  'if (answer->addresses[i].family) {'

# A deprecated source is weighed before the scopes.
plant rule-3-before-rule-2 src/dial/sort.c testDial_sort \
  'DialSort.AnEarlierRuleDecidesOverALaterOne' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '    // Rule 2: prefer matching scope.
    r = prefer(
        gnio_dial_scope(&a->destination) == gnio_dial_scope(&a->source.address),
        gnio_dial_scope(&b->destination)
            == gnio_dial_scope(&b->source.address));
    if (r) {
      return r;
    }
    // Rule 3: avoid deprecated addresses.
    r = prefer(!a->source.deprecated, !b->source.deprecated);
    if (r) {
      return r;
    }
' \
  '    // Rule 3: avoid deprecated addresses.
    r = prefer(!a->source.deprecated, !b->source.deprecated);
    if (r) {
      return r;
    }
    // Rule 2: prefer matching scope.
    r = prefer(
        gnio_dial_scope(&a->destination) == gnio_dial_scope(&a->source.address),
        gnio_dial_scope(&b->destination)
            == gnio_dial_scope(&b->source.address));
    if (r) {
      return r;
    }
'

# The smaller scope is preferred before native transport.
plant rule-8-before-rule-7 src/dial/sort.c testDial_sort \
  'DialSort.AnEarlierRuleDecidesOverALaterOne' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '  if (sources) {
    // Rule 7: prefer native transport.
    r = prefer(!a->source.encapsulated, !b->source.encapsulated);
    if (r) {
      return r;
    }
  }
' \
  '' \
  '  // Rule 9: use the longest matching prefix, within one family.
' \
  '  if (sources) {
    // Rule 7: prefer native transport.
    r = prefer(!a->source.encapsulated, !b->source.encapsulated);
    if (r) {
      return r;
    }
  }
  // Rule 9: use the longest matching prefix, within one family.
'

# A connected loser is not closed, in any completion order that has one.
plant matrix-loser-socket-kept src/dial/dial.c testDial_engine \
  'DialEngine.EveryCompletionOrder' \
  'assert: tests/unit/test_dial_engine.cpp: lost->closes == 1' \
  '    a->transport.close(a->transport.ctx, false);
  }
  a->transport.close = NULL;' \
  '  }
  a->transport.close = NULL;'

# A deprecated source is taken for a current one.
plant source-deprecated-dropped src/dial/dial.c testDial_engine \
  'DialEngine.EachAttributeOfASourceReachesTheSort' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "203.0.113.1@0 198.51.100.1@250"' \
  '        s->deprecated = (from[i].flags & GCU_SOCKET_SOURCE_DEPRECATED) != 0;' \
  '        s->deprecated = false;'

# A route through a tunnel is taken for a native one.
plant source-tunnel-dropped src/dial/dial.c testDial_engine \
  'DialEngine.EachAttributeOfASourceReachesTheSort' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "203.0.113.1@0 198.51.100.1@250"' \
  '            (from[i].flags & GCU_SOCKET_SOURCE_ENCAPSULATED) != 0;' \
  '            false;'

# The length of a source's subnet is not passed on.
plant source-prefix-dropped src/dial/dial.c testDial_engine \
  'DialEngine.EachAttributeOfASourceReachesTheSort' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "203.0.113.1@0 198.51.100.1@250"' \
  '        s->prefix_length = from[i].prefix_length;' \
  '        s->prefix_length = 0;'

# A connection with no deadline has no timer: a loop's destroy finds nothing
# of one that reads and writes nothing.
plant server-link-idle-untimed src/server/link.c testServer \
  'ServerStop.ALoopsDestroyEndsAConnectionWithNothingInFlight' \
  'assert: tests/unit/test_server.cpp: Value of: f.wait_ended(i, 0ms)' \
  '  uint64_t now = link->phase == PHASE_RUNNING' \
  '  if (want == GNIO_NEVER && !link->dialed) {
    return;
  }
  uint64_t now = link->phase == PHASE_RUNNING'

# The same for a dialed connection.
plant dialed-link-idle-untimed src/server/link.c testDial_loop \
  'DialLoop.DestroyingTheLoopEndsAnIdleDialedConnection' \
  'assert: tests/unit/test_dial_loop.cpp: c.ended == GNIO_END_IO' \
  '  uint64_t now = link->phase == PHASE_RUNNING' \
  '  if (want == GNIO_NEVER && link->dialed) {
    return;
  }
  uint64_t now = link->phase == PHASE_RUNNING'

# A server's connection that loses its timer is released, not ended for it.
plant server-timer-loss-releases src/server/link.c testServer \
  'ServerStop.ALoopsDestroyEndsAConnectionWithNothingInFlight' \
  'assert: tests/unit/test_server.cpp: f.peer(i)->end == GNIO_END_IO' \
  '  if (link->phase == PHASE_PROXY) {
    if (link->depth > 0) {' \
  '  if (!link->dialed) {
    if (link->depth > 0) {'

# The callback is kept and never made.
plant listener-closed-never-told src/server/server.c testServer \
  'ListenerClosed.ToldOnceWhenAStopClosesIt' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return f.closed_calls.load() >= 1; })' \
  '    l->on_closed(l->ctx, l);
' \
  '    (void)0;
'

# The server does not wait for the callback that is running.
plant listener-closed-not-outstanding src/server/server.c testServer \
  'ListenerClosed.ToldOnceWhenAStopClosesIt' \
  'assert: tests/unit/test_server.cpp: outstanding.load() == 2u' \
  '  return !l->finished && (listener_open(l) || l->links == 0);' \
  '  return listener_open(l);'

# A link takes no reference: told while a connection is on its way.
plant listener-closed-before-handoff src/server/link.c testServer \
  'ListenerClosed.WaitsForAConnectionNoLoopHasTakenYet' \
  'assert: tests/unit/test_server.cpp: f.closed_calls.load() == 0' \
  '  st->listener->refs++; // (lock) held by the caller
  st->listener->links++;
' \
  '' \
  '    gnio_server_listener_unref(link->listener, true);
' \
  '' \
  '  gnio_server_listener_hold(link->listener);
  o.release = connection_gone;' \
  '  o.release = NULL;
  (void)connection_gone;'

# A connection takes no reference: told inside a call into it.
plant listener-closed-inside-a-callback src/server/link.c testServer \
  'ListenerClosed.ToldAfterEveryCallbackOfItsConnections' \
  'assert: tests/unit/test_server.cpp: inside == 0' \
  '  gnio_server_listener_hold(link->listener);
  o.release = connection_gone;' \
  '  o.release = NULL;
  (void)connection_gone;'

# A failed listener is finished with before anyone hears it failed.
plant listener-closed-before-failed-event src/server/server.c testServer \
  'ListenerClosed.ToldAfterTheListenerFailed' \
  'assert: tests/unit/test_server.cpp: events_before.load() == 1' \
  '  gnio_server_listener_hold(l);
  listener_close(l);' \
  '  listener_close(l);' \
  '    event(l->server, GNIO_SERVER_EVENT_LISTENER_FAILED, l, os_error, 0);
  }
  gnio_server_listener_unref(l, false);' \
  '    event(l->server, GNIO_SERVER_EVENT_LISTENER_FAILED, l, os_error, 0);
  }'

# A loop that refuses the start ends the listen, though another would take it.
plant listener-start-tries-one-loop src/server/server.c testServer \
  'ListenerClosed.ListeningAgainFromALoopsDestroyUsesAnotherLoop' \
  'assert: tests/unit/test_server.cpp: again.load() == GNIO_OK' \
  '      break;
    }
    r = GNIO_ERR_IO;' \
  '      break;
    }
    r = GNIO_ERR_IO;
    break;'

# The caller's variable is written once the listener may already be closed.
plant listener-given-after-the-unlock src/server/server.c testServer \
  'ListenerClosed.NotToldBeforeListenHasGivenTheListener' \
  'assert: tests/unit/test_server.cpp: Value of: given.load()' \
  '  if (out) {
    *out = l;
  }
  if (replaced) {' \
  '  if (replaced) {' \
  '    s->listen_returning(s);
  }
  return GNIO_OK;' \
  '    s->listen_returning(s);
  }
  if (out) {
    *out = l;
  }
  return GNIO_OK;'

# The caller's handle is closed once the listener may already be.
plant adopted-handle-closed-after-the-unlock src/server/server.c testServer \
  'ListenerClosed.NotToldBeforeAdoptHasClosedTheHandle' \
  'assert: tests/unit/test_server.cpp: open_when_told.load() == 0' \
  '  if (replaced) {
    close_native(*replaced);
  }
  unlock(s);' \
  '  unlock(s);' \
  '    s->listen_returning(s);
  }
  return GNIO_OK;' \
  '    s->listen_returning(s);
  }
  if (replaced) {
    close_native(*replaced);
  }
  return GNIO_OK;'

# A loop is freed under the server's work on it.
plant loop-detached-from-on-closed src/server/server.c testServer \
  'ListenerClosed.ALoopIsNotDetachedFromInsideIt' \
  'assert: tests/unit/test_server.cpp: inside == GNIO_ERR_REFUSED' \
  '  if (in_on_closed > 0) {' \
  '  if (in_on_closed > 1) {'

plant on-closed-not-marked src/server/server.c testServer \
  'ListenerClosed.ALoopIsNotDetachedFromInsideItAfterAConnection' \
  'assert: tests/unit/test_server.cpp: inside == GNIO_ERR_REFUSED' \
  '    in_on_closed++;
    l->on_closed(l->ctx, l);
    in_on_closed--;' \
  '    l->on_closed(l->ctx, l);'

# The loop is read after on_stopped, which may have detached it.
plant loop-read-after-on-stopped src/server/server.c testServer \
  'ListenerClosed.ALoopDetachedFromOnStoppedIsNotUsedAfter' \
  'assert: tests/unit/test_server.cpp: Value of: watched.fired' \
  '  if (loop->helper) {
    (void)gcu_loop_stop(loop->gcu); // it returns after this iteration
  }
  // Last: on_stopped may detach the loop, and so free it.
  if (report && s->config.on_stopped) {
    s->config.on_stopped(s->config.ctx);
  }
}' \
  '  // Last: on_stopped may detach the loop, and so free it.
  if (report && s->config.on_stopped) {
    s->config.on_stopped(s->config.ctx);
  }
  if (loop->helper) {
    (void)gcu_loop_stop(loop->gcu); // it returns after this iteration
  }
}'

# The count that holds the server is given back before the loop's memory.
plant loop-freed-uncounted src/server/server.c testServer \
  'ServerLoops.ADetachedLoopIsCountedUntilItIsFreed' \
  'assert: tests/unit/test_server.cpp: w.releasing == while_counted' \
  '  s_free(s, loop);
  lock(s);
  s->loops_releasing--;
  unlock(s);' \
  '  lock(s);
  s->loops_releasing--;
  unlock(s);
  s_free(s, loop);'

# A post stops at the first loop, though it is gone.
plant post-tries-one-loop src/server/server.c testServer \
  'ServerLoops.APostGoesToALoopThatTakesIt' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_post(f.s, &p.op) == GNIO_OK' \
  '      continue;
    }
    if (gcu_loop_post(loop->gcu, op) == GCU_LOOP_OK) {' \
  '      break;
    }
    if (gcu_loop_post(loop->gcu, op) == GCU_LOOP_OK) {'

# A post no loop took is reported as taken.
plant post-refusal-untold src/server/server.c testServer \
  'ServerLoops.APostGoesToALoopThatTakesIt' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_server_post(f.s, &p.op) == GNIO_ERR_REFUSED' \
  '  GNIO_Result r = GNIO_ERR_REFUSED; // no loop to take it' \
  '  GNIO_Result r = GNIO_OK;'

# ---- The fiber layer ------------------------------------------------------

# A park or a read is taken on another thread.
plant fiber-resumed-off-thread src/fiber/fiber.c testFiber \
  'Fiber.ParkOffTheLoopThreadIsRefused' \
  'assert: tests/unit/test_fiber.cpp: parked == GNIO_ERR_INVALID' \
  '  return fc->seen && gcu_thread_get_current_id() == fc->thread;' \
  '  return fc->seen;'

# An adapter is destroyed with a fiber parked on it.
plant fiber-destroy-parked src/fiber/fiber.c testFiber \
  'Fiber.DestroyWhileParkedIsRefused' \
  'assert: tests/unit/test_fiber.cpp: refused == GNIO_ERR_REFUSED' \
  '  if (fc->parked) {
    return GNIO_ERR_REFUSED;
  }' \
  ''

# A wake is believed without looking.
plant fiber-false-wake src/fiber/fiber.c testFiber \
  'Fiber.WakeWithoutTheConditionParksAgain' \
  'assert: tests/unit/test_fiber.cpp: Value of: returned' \
  '    if (r != GNIO_OK) {
      return r;
    }' \
  '    if (r != GNIO_OK) {
      return r;
    }
    *out_why = GNIO_FIBER_WAKE_READY;
    return GNIO_OK;'

# The park is counted over as soon as it is woken, and its record with the
# adapter can be freed before the fiber has left it.
plant fiber-timer-freed-early src/fiber/fiber.c testFiber \
  'Fiber.ParkRecordOutlivesTheWait' \
  'assert: tests/unit/test_fiber.cpp: refused == GNIO_ERR_REFUSED' \
  '    fc->woken = true;' \
  '    fc->woken = true;
    fc->parked = false;'

# The adapter is freed under the callbacks still to come.
plant fiber-freed-inside-callback src/fiber/fiber.c testFiber \
  'Fiber.DestroyedInTheStartItIsFreedAfterTheCallbacks' \
  'assert: tests/unit/test_fiber.cpp: Value of: freed_at_once' \
  '    gnio_conn_destroy(fc->conn);
  } else if (!fc->calling) {' \
  '    gnio_conn_destroy(fc->conn);
    free_adapter(fc);
  } else if (!fc->calling) {'

# What arrives is buffered without bound.
plant fiber-unbounded src/fiber/fiber.c testFiber \
  'Fiber.WhatIsBufferedIsBounded' \
  'assert: tests/unit/test_fiber.cpp: sizes == std::vector<size_t>(4, 8)' \
  '  } else if (fc->held >= fc->bound && !fc->paused) {' \
  '  } else if (false) {'

# The loop's scheduler leaves a woken fiber to its deadline.
plant fiber-loop-wake-ignored src/fiber/scheduler_loop.c testFiber \
  'Fiber.TheLoopSchedulerResumesOnBytesAndTheDeadline' \
  'assert: tests/unit/test_fiber.cpp: Value of: loop.until([&] { return v.done; })' \
  '  (void)gcu_loop_timer_cancel(ctx, &park->timer);' \
  '  (void)ctx;
  (void)park;'

# ---- TLS (each with the test that catches it) ------------------------------

# An upgrade carries on with bytes that came after the command.
plant upgrade-carries-plaintext src/conn/conn.c testTls_upgrade \
  'TlsUpgrade.PlaintextAfterTheCommandIsRefusedAndTheConnectionEnds' \
  'assert: tests/unit/test_tls_upgrade.cpp: u.t.upgrade_result == GNIO_ERR_REFUSED' \
  '    if (start->trailing > 0 || c->held > 0' \
  '    if (c->held > 0'

# ...or with bytes held while the protocol had paused reading.
plant upgrade-ignores-held src/conn/conn.c testTls_upgrade \
  'TlsUpgrade.HeldBytesRefuseTheUpgrade' \
  'assert: tests/unit/test_tls_upgrade.cpp: ghotiio_net_0_gnio_conn_start_tls(n.conn, e.ep, &st) == GNIO_ERR_REFUSED' \
  '    if (start->trailing > 0 || c->held > 0' \
  '    if (start->trailing > 0'

# A second start of TLS on a connection already in it is taken.
plant upgrade-twice src/conn/conn.c testTls_upgrade \
  'TlsUpgrade.SecondUpgradeIsRefused' \
  'assert: tests/unit/test_tls_upgrade.cpp: ghotiio_net_0_gnio_conn_start_tls(u.n.conn, u.e.ep, &st) == GNIO_ERR_INVALID' \
  '  if (!c || !endpoint || c->ended || c->tls_on) {' \
  '  if (!c || !endpoint || c->ended) {'

# Plaintext is taken before the handshake has completed.
plant write-before-handshake src/conn/conn.c testTls_wrap \
  'TlsWrap.WriteBeforeTheHandshakeIsRefused' \
  'assert: tests/unit/test_tls_wrap.cpp: ghotiio_net_0_gnio_conn_write(s.n.conn, u8("early"), 5) == GNIO_ERR_REFUSED' \
  '  if (c->tls && !c->tls_ready) {
    return GNIO_ERR_REFUSED;
  }
  if (len == 0) {' \
  '  if (len == 0) {'

# Ciphertext tls could take only in part is dropped past what it took,
# losing the protocol's bytes while it is paused.
plant partial-feed-dropped src/conn/conn.c testTls_wrap \
  'TlsWrap.CiphertextTlsCannotTakeWaitsForThePausedProtocol' \
  'assert: tests/unit/test_tls_wrap.cpp: r.data.size() == sent.size()' \
  '      memmove(c->hold, c->hold + k, c->cin - k);
      c->cin -= k;
    }
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
    if (k > 0) {
      return true;' \
  '      c->cin = 0;
    }
    if (r != GTLS_OK) {
      tls_fail(c, r);
      return true;
    }
    if (k > 0) {
      return true;'

# Over TLS the admission check leaves out the plaintext still queued in the
# connection, so writes made while the peer is slow pass the bound.
plant admission-ignores-queued-plaintext src/conn/conn.c testTls_wrap \
  'TlsWrap.SmallWritesFillTheBoundWithTheirBytes' \
  'assert: tests/unit/test_tls_wrap.cpp: w == GNIO_ERR_LIMIT' \
  '  size_t buffered = c->out_len + tls_out(c);
  if (buffered > c->out_max || len > c->out_max - buffered) {' \
  '  size_t buffered = (c->tls ? 0 : c->out_len) + tls_out(c);
  if (buffered > c->out_max || len > c->out_max - buffered) {'

# Once tls has output, it is sent ahead of plaintext still queued from
# before the upgrade: a TLS byte lands inside the protocol's reply.
plant tls-before-upgrade-reply src/conn/conn.c testTls_upgrade \
  'TlsUpgrade.TheReplyGoesOutWholeBeforeTheFirstTlsByte' \
  'assert: tests/unit/test_tls_upgrade.cpp: u.n.received().substr(0, clear.size()) == clear' \
  '    bool from_tls = c->tls && c->raw_len == 0;' \
  '    bool from_tls = c->tls && (c->raw_len == 0 || tls_out(c) > 0);'

# Nothing is fed to tls while its handshake is suspended, so the connection
# stops reading once its own buffer is full.
plant no-feed-while-suspended src/conn/conn.c testTls_suspension \
  'TlsSuspension.BytesKeepBeingFedWhileSuspended' \
  'assert: tests/unit/test_tls_suspension.cpp: Expected: (s.g.read_bytes) > (queued)' \
  '  if (c->cin > 0 && !discarding) {' \
  '  if (c->cin > 0 && !discarding && !c->suspended) {'

# A context is made on the default allocator, not the endpoint's: no TLS
# state is charged to the budget.
plant tls-state-uncharged src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.TlsStateIsChargedToTheEndpointsAllocator' \
  'assert: tests/unit/test_tls_endpoint.cpp: Expected: (started) > (base)' \
  '  GTLS_Result r = gtls_context_new(ep->alloc, &cfg, &t->tls);' \
  '  GTLS_Result r = gtls_context_new(NULL, &cfg, &t->tls);'

# The endpoint keeps the caller's fetcher pointer, not a copy: a context
# built at a later rotation reads whatever the caller's struct holds then.
plant fetcher-not-copied src/tls/endpoint.c testTls_settings \
  'TlsSettings.TheFetcherIsCopiedForLaterContexts' \
  'assert: tests/unit/test_tls_settings.cpp: ghotiio_net_0_gnio_tls_endpoint_rotate_ticket_key(e.ep, &k, 1700000000) == GNIO_OK' \
  '    ep->settings.fetcher = &ep->fetcher;' \
  '    (void)0;'

# The handshake count is not given back when the connection ends for one
# reason: one plant per reason a handshake can end with, each caught by the
# test that ends a handshake that way.
# The server gives its connections a tenth of a percent of its handshake
# time.
plant server-handshake-deadline-shortened src/server/server.c testServer \
  'ServerTls.TheHandshakeMustCompleteInTheServersTime' \
  'assert: tests/unit/test_server.cpp: Expected: (took) >= (295)' \
  '  st.handshake_ms = s->timeouts.handshake_ms;' \
  '  st.handshake_ms = s->timeouts.handshake_ms / 100;'

# The settings' responders never reach the context (the list and its count
# both dropped, so that tls takes the configuration): an answer signed by a
# locally trusted responder is from an unknown signer.
plant responders-not-passed src/tls/endpoint.c testTls_suspension \
  'TlsSuspension.ALocallyTrustedResponderDecidesTheCheck' \
  'assert: tests/unit/test_tls_suspension.cpp: Value of: with.opened' \
  '  cfg->revocation_responders = s->responders ? s->responders->object : NULL;' \
  '  cfg->revocation_responders = NULL;
  cfg->revocation_responder_count = 0;'

# The keyring a rotation builds is freed without being wiped.
plant rotation-keyring-unwiped src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.TheKeyringBuiltIsWipedBeforeItIsFreed' \
  'assert: tests/unit/test_ticket_rotation.cpp: wipe::rings_unwiped == 0u' \
  '  (void)gsec_wipe(next, next_size);' \
  '  (void)next_size;'

# A suspended handshake is not counted as handshaking, so a stop tells the
# protocol rather than ending it, and waits for the fetch.
plant stop-skips-suspended src/conn/conn.c testServer \
  'ServerTls.AStopEndsASuspendedHandshakeAtOnce' \
  'assert: tests/unit/test_server.cpp: Value of: f.wait_ended(0)' \
  '  return c && c->tls && !c->tls_ready && !c->ended;' \
  '  return c && c->tls && !c->tls_ready && !c->ended && !c->suspended;'

# The handshake count is not given back on an end for one reason, on the two
# paths the handshake-count-leak-on-* rows below do not cover; a function, so
# that "$@" stays the make command.
count_leak() {
  plant "count-leak-$(printf %s "$1" | tr 'A-Z_' 'a-z-')" src/conn/conn.c "$2" \
    "$3" "assert: $4" \
    '  hs_release(c);
  c->ended = true;' \
    "  if (reason != GNIO_END_$1) {
    hs_release(c);
  }
  c->ended = true;"
}
count_leak IO testTls_handshake TlsHandshake.CountReturnsOnIoError \
  'tests/unit/test_tls_handshake.cpp: h.k.in_progress == 0u'
count_leak STOPPED testServer ServerTls.AStopEndsAHandshakeAtOnce \
  'tests/unit/test_server.cpp: Value of: eventually([&] { return stats_of(f.s).handshakes == 0; })'

# The accessors pass tls's answers through: each planted to answer nothing.
plant accessor-peer-chain-invalid src/conn/conn.c testTls_suspension \
  'TlsSuspension.AnAnsweredFetchCompletesTheHandshake' \
  'assert: tests/unit/test_tls_suspension.cpp: ghotiio_net_0_gnio_conn_tls_peer_chain(s.n.conn, &chain) == GTLS_OK' \
  '  return c && c->tls ? gtls_conn_peer_chain(c->tls, out) : GTLS_ERR_INVALID;' \
  '  (void)out;
  return c && c->tls ? GTLS_ERR_INVALID : GTLS_ERR_INVALID;'
plant accessor-revocation-empty src/conn/conn.c testTls_suspension \
  'TlsSuspension.AnAnsweredFetchCompletesTheHandshake' \
  'assert: tests/unit/test_tls_suspension.cpp: Expected: (rep.count) >= (1u)' \
  '  return c && c->tls ? gtls_conn_revocation(c->tls, out) : GTLS_ERR_INVALID;' \
  '  if (out) {
    memset(out, 0, sizeof *out);
  }
  return c && c->tls ? GTLS_OK : GTLS_ERR_INVALID;'
plant accessor-alert-zero src/conn/conn.c testTls_suspension \
  'TlsSuspension.AnUnavailableFetchRefusesUnderHardMode' \
  'assert: tests/unit/test_tls_suspension.cpp: alert == 46u' \
  '  return c && c->tls ? gtls_conn_alert(c->tls) : 0;' \
  '  return c && c->tls ? 0 : 0;'

# The NIST preset changes a field it does not own.
plant nist-touches-other-field src/tls/endpoint.c testTls_settings \
  'TlsSettings.NistPresetHasNoChaChaAndNoX25519' \
  'assert: tests/unit/test_tls_settings.cpp: std::memcmp(&after, &first, sizeof first) == 0' \
  '  config->group_count = sizeof NIST_GROUPS / sizeof NIST_GROUPS[0];' \
  '  config->group_count = sizeof NIST_GROUPS / sizeof NIST_GROUPS[0];
  config->ticket_lifetime = 1;'

# A ticket key at its not_after second is kept at a rotation.
plant rotation-keeps-key-at-not-after src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.TheBoundariesAreTheRotationsSecond' \
  'assert: tests/unit/test_ticket_rotation.cpp: names(e) == (std::vector<char>{'\''C'\'', '\''B'\''})' \
  '    if (old->not_after <= now_unix) {' \
  '    if (old->not_after < now_unix) {'

# The older keys are cut from the new key's not_before even when that is
# before the rotation.
plant rotation-cut-from-not-before src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.TheBoundariesAreTheRotationsSecond' \
  'assert: tests/unit/test_ticket_rotation.cpp: ring[1].not_after == B + 100 + L' \
  '  int64_t s = key->not_before > now_unix ? key->not_before : now_unix;' \
  '  int64_t s = key->not_before;'

# A staged close never sends its close_notify: the peer sees a FIN that
# could be a truncation.
plant staged-close-no-close-notify src/conn/conn.c testTls_wrap \
  'TlsWrap.StagedCloseOverTlsSendsCloseNotifyThenFin' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: ghotiio_net_0_gnio_script_peer_saw_fin(s.n.script)' \
  '  if (c->shut_requested && c->out_len == 0 && !c->notify_sent
      && !c->truncating) {' \
  '  if (c->shut_requested && c->out_len == 0 && !c->notify_sent
      && !c->lingering) {'

# A shutdown asked for during a suspension is sent at once, before the
# handshake has completed (tls refuses it then, and the connection fails).
plant shutdown-during-suspension-not-deferred src/conn/conn.c testTls_suspension \
  'TlsSuspension.AShutdownDuringTheSuspensionIsSentAfterTheHandshake' \
  'assert: tests/unit/test_tls_suspension.cpp: Value of: ghotiio_net_0_gnio_script_peer_saw_fin(s.n.script)' \
  '  if (c->tls_failed || !c->tls_ready) {
    return false;
  }
  bool progressed = false;' \
  '  if (c->tls_failed || (!c->tls_ready && !c->shut_requested)) {
    return false;
  }
  bool progressed = false;'

# Each write is sealed at once, so small writes to a slow peer each cost
# the output bound a record's framing.
plant seal-each-write src/conn/conn.c testTls_wrap \
  'TlsWrap.SmallWritesFillTheBoundWithTheirBytes' \
  'assert: tests/unit/test_tls_wrap.cpp: Expected: (sent.size()) >= (950u)' \
  '  if (c->out_len > 0 && !c->notify_sent && tls_out(c) == 0) {' \
  '  if (c->out_len > 0 && !c->notify_sent) {'

# A write during the handshake is refused as an invalid call, not declined
# for now.
plant write-before-handshake-invalid src/conn/conn.c testTls_wrap \
  'TlsWrap.WriteBeforeTheHandshakeIsRefused' \
  'assert: tests/unit/test_tls_wrap.cpp: ghotiio_net_0_gnio_conn_write(s.n.conn, u8("early"), 5) == GNIO_ERR_REFUSED' \
  '  if (c->tls && !c->tls_ready) {
    return GNIO_ERR_REFUSED;
  }
  if (len == 0) {' \
  '  if (c->tls && !c->tls_ready) {
    return GNIO_ERR_INVALID;
  }
  if (len == 0) {'

# on_drain comes during a STARTTLS handshake, where nothing can be written.
plant drain-during-handshake src/conn/conn.c testTls_upgrade \
  'TlsUpgrade.OnDrainWaitsForTheHandshake' \
  'assert: tests/unit/test_tls_upgrade.cpp: Value of: drained::writes.empty()' \
  '  if (c->drain_due && !(c->tls && !c->tls_ready)) {' \
  '  if (c->drain_due) {'

# A staged close during the handshake lingers, though no close_notify can
# be sent, until the handshake deadline, holding the handshake count.
plant staged-close-lingers-through-handshake src/conn/conn.c testTls_handshake \
  'TlsHandshake.AStagedCloseDuringTheHandshakeEndsAtOnce' \
  'assert: tests/unit/test_tls_handshake.cpp: Value of: r.ended' \
  '  if (c->tls && !c->tls_ready) {
    // A handshake not yet finished' \
  '  if (false) {
    // A handshake not yet finished'

# A staged close during the handshake resets rather than closing with a FIN.
plant staged-close-handshake-abortive src/conn/conn.c testTls_handshake \
  'TlsHandshake.AStagedCloseDuringTheHandshakeEndsAtOnce' \
  'assert: tests/unit/test_tls_handshake.cpp: Value of: ghotiio_net_0_gnio_script_closed_abortively(n.script)' \
  '    end_conn_as(c, GNIO_END_LOCAL, true);' \
  '    end_conn_as(c, GNIO_END_LOCAL, false);'

# The shutdown sends its FIN without a close_notify.
plant no-close-notify src/conn/conn.c testTls_wrap \
  'TlsWrap.ShutdownSendsCloseNotifyBeforeFin' \
  'assert: tests/unit/test_tls_wrap.cpp: ghotiio_tls_0_gtls_conn_peer_closed(s.c.conn) == 1' \
  '    GTLS_Result r = tls_close(c);
    if (r == GTLS_OK) {' \
  '    GTLS_Result r = GTLS_OK;
    if (r == GTLS_OK) {'

# The close_notify is queued before every plaintext byte is sealed, so tls
# refuses the rest. (A close_notify tls has no room for cannot be produced:
# tls keeps room for one after any application data.)
plant close-notify-before-the-data src/conn/conn.c testTls_wrap \
  'TlsWrap.CloseNotifyComesAfterAFullOutput' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: ghotiio_net_0_gnio_script_peer_saw_fin(n.script)' \
  '  if (c->shut_requested && c->out_len == 0 && !c->notify_sent' \
  '  if (c->shut_requested && !c->notify_sent'

# tls is told of the peer end of stream before its plaintext is read out.
plant eof-with-plaintext-unread src/conn/conn.c testTls_wrap \
  'TlsWrap.PeerEofDeliversEveryPlaintextByteFirst' \
  'assert: tests/unit/test_tls_wrap.cpp: s.r.events == (std::vector<std::string>{"open", "hangup:3"})' \
  '  for (;;) {
    if (c->held == c->phold_cap && !phold_grow(c)) {' \
  '  for (; false;) {
    if (c->held == c->phold_cap && !phold_grow(c)) {'

# A stream that ended without a close_notify is reported as a clean end.
plant truncation-as-eof src/conn/conn.c testTls_wrap \
  'TlsWrap.TruncatedStreamEndsWithoutReadEof' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: has(s.r.events, "eof")' \
  '    // what the protocol wrote has been sealed and sent.
    c->truncated = true;' \
  '    // what the protocol wrote has been sealed and sent.
    c->eof_pending = true;'

# Nothing is sealed once the stream is known to be truncated: the reply to
# the last bytes is dropped when they were read after the end was seen.
plant truncated-reply-dropped src/conn/conn.c testTls_wrap \
  'TlsWrap.AReplyToTheLastBytesOfATruncatedStreamIsSent' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: s.r.ended' \
  '  if (c->tls_failed || !c->tls_ready) {
    return false;
  }
  bool progressed = false;' \
  '  if (c->tls_failed || !c->tls_ready || c->truncated) {
    return false;
  }
  bool progressed = false;'

# A truncated stream ends once its bytes are delivered, with the reply still
# waiting for the transport.
plant truncated-ends-before-reply-sent src/conn/conn.c testTls_wrap \
  'TlsWrap.ATruncatedStreamEndsOnlyOnceTheReplyIsSent' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: s.r.ended' \
  '        && !output_waiting(c)) {' \
  '        ) {'

# The transport is read only while the protocol reads, the handshake too.
plant tls-stalled-by-backpressure src/conn/conn.c testTls_wrap \
  'TlsWrap.HandshakeCompletesWhileTheProtocolIsPaused' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: s.c.connected()' \
  '  if (c->may_read && !c->t_eof && !c->eof_pending && !c->read_eof) {
    size_t n = 0;
    GNIO_IoStatus st;
    if (discarding) {' \
  '  if (c->may_read && !c->paused && !c->t_eof && !c->eof_pending
      && !c->read_eof) {
    size_t n = 0;
    GNIO_IoStatus st;
    if (discarding) {'

# A flush that tls failed is passed over: net's result check in flush and
# its check of tls's failed state are both off, as when the result was
# discarded, and the connection waits for its deadline. (The two are layered:
# each alone catches the sweep's failures, so they are planted together.)
plant tls-flush-failure-ignored src/conn/conn.c testTls_handshake \
  'TlsHandshake.AnyOneAllocationFailingEndsTheConnection' \
  'assert: tests/unit/test_tls_handshake.cpp: Value of: o.ended' \
  '      GTLS_Result r = gtls_conn_stream_output(c->tls, &q, &len);
      if (r != GTLS_OK) {' \
  '      GTLS_Result r = gtls_conn_stream_output(c->tls, &q, &len);
      if (false) {' \
  '  if (c->tls && !c->tls_failed && !c->ended && gtls_conn_is_failed(c->tls)) {' \
  '  if (false) {'

# tls running out of memory is reported as a TLS failure.
plant oom-ends-tls-failed src/conn/conn.c testTls_handshake \
  'TlsHandshake.CountReturnsOnOom' \
  'assert: tests/unit/test_tls_handshake.cpp: Expected: (oom_ends) >= (2u)' \
  '  end_conn(c, r == GTLS_ERR_OOM ? GNIO_END_OOM : GNIO_END_TLS_FAILED);' \
  '  (void)r;
  end_conn(c, GNIO_END_TLS_FAILED);'

# The handshake deadline waits while a revocation fetch is open.
plant deadline-skips-suspension src/conn/conn.c testTls_handshake \
  'TlsHandshake.DeadlineCoversASuspension' \
  'assert: tests/unit/test_tls_handshake.cpp: r.end_reason == GNIO_END_HANDSHAKE_DEADLINE' \
  '  if (c->tls && !c->tls_ready && !c->hs_armed_now && now >= c->hs_deadline) {' \
  '  if (c->tls && !c->tls_ready && !c->hs_armed_now && !c->suspended
      && now >= c->hs_deadline) {'

# A deadline already passed when it is armed fires inside the arming call.
plant deadline-rearm-now-fires-inline src/conn/conn.c testTls_handshake \
  'TlsHandshake.DeadlineArmedForNowFiresAtTheNextCall' \
  'assert: tests/unit/test_tls_handshake.cpp: Value of: r.ended' \
  '  if (c->tls && !c->tls_ready && !c->hs_armed_now && now >= c->hs_deadline) {' \
  '  if (c->tls && !c->tls_ready && now >= c->hs_deadline) {'

# The per-loop cap's refusal is not heeded.
plant handshake-cap-not-enforced src/conn/conn.c testTls_handshake \
  'TlsHandshake.PastTheLoopCapEndsAtOnce' \
  'assert: tests/unit/test_tls_handshake.cpp: start_tls(b, e, &k) == GNIO_ERR_LIMIT' \
  '  if (c->counter.begin && c->counter.begin(c->counter.ctx) != GNIO_OK) {' \
  '  if (c->counter.begin && c->counter.begin(c->counter.ctx) != GNIO_OK
      && false) {'

# The handshake count is not given back on one path; one plant per path.
plant handshake-count-leak-on-completion src/conn/conn.c testTls_handshake \
  'TlsHandshake.CountReturnsOnCompletion' \
  'assert: tests/unit/test_tls_handshake.cpp: h.k.in_progress == 0u' \
  '    c->tls_ready = true;
    hs_release(c);' \
  '    c->tls_ready = true;'
plant handshake-count-leak-on-failure src/conn/conn.c testTls_handshake \
  'TlsHandshake.CountReturnsOnFailure' \
  'assert: tests/unit/test_tls_handshake.cpp: h.k.in_progress == 0u' \
  '  c->tls_failed = true;
  hs_release(c);' \
  '  c->tls_failed = true;' \
  '  hs_release(c);
  c->ended = true;' \
  '  if (reason != GNIO_END_TLS_FAILED) {
    hs_release(c);
  }
  c->ended = true;'
# The assertion is the count of handshakes in progress; the OOM test reads
# it outside the helper the others share.
# count_leak_on <plant suffix> <GNIO_END_ reason> <test suffix> <holder>
count_leak_on() {
  plant "handshake-count-leak-on-$1" src/conn/conn.c testTls_handshake \
    "TlsHandshake.CountReturnsOn$3" \
    "assert: tests/unit/test_tls_handshake.cpp: ${4}k.in_progress == 0u" \
    '  hs_release(c);
  c->ended = true;' \
    "  if (reason != GNIO_END_$2) {
    hs_release(c);
  }
  c->ended = true;"
}
count_leak_on deadline HANDSHAKE_DEADLINE Deadline h.
count_leak_on peer-close CLOSED PeerClose h.
count_leak_on reset RESET Reset h.
count_leak_on close LOCAL Close h.
count_leak_on oom OOM Oom ''

# Peer EOF during a suspension tells tls, which forbids it then.
plant eof-while-suspended src/conn/conn.c testTls_suspension \
  'TlsSuspension.PeerEofEndsWithoutStreamEof' \
  'assert: tests/unit/test_tls_suspension.cpp: ghotiio_net_0_gnio_conn_tls_forbidden_calls() == before' \
  '  if (hs_suspended(c) || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);' \
  '  if (hs_suspended(c)) {
    (void)tls_stream_eof(c);
  }
  if (hs_suspended(c) || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);'

# Nothing is read while a revocation fetch is open.
plant feeding-stopped-while-suspended src/conn/conn.c testTls_suspension \
  'TlsSuspension.BytesKeepBeingFedWhileSuspended' \
  'assert: tests/unit/test_tls_suspension.cpp: Expected: (s.g.read_bytes) > (queued)' \
  '  // Discarding, in a staged close, once nothing needs tls to read on.' \
  '  if (c->suspended) {
    return false;
  }
  // Discarding, in a staged close, once nothing needs tls to read on.'

# A resume with nothing suspended goes to tls. Its own refusal of that is
# the same as the connection'"'"'s, so this guard alone is shadowed: the plant
# removes it and the mapping of the refusal both.
plant resume-unsuspended src/conn/conn.c testTls_suspension \
  'TlsSuspension.ResumeWithoutSuspensionIsRefused' \
  'assert: tests/unit/test_tls_suspension.cpp: ghotiio_net_0_gnio_conn_tls_resume(n.conn) == GNIO_ERR_INVALID' \
  '  if (!c || c->ended || !c->tls || !c->suspended) {' \
  '  if (!c || c->ended || !c->tls) {' \
  '  if (r == GTLS_ERR_INVALID) {
    // A want is still open: nothing changed.' \
  '  if (r == GTLS_ERR_INVALID && c->suspended) {
    // A want is still open: nothing changed.'

# The fetcher is told to cancel at the end and again at the destroy.
plant fetcher-cancel-twice src/conn/conn.c testTls_suspension \
  'TlsSuspension.FetcherCancelRunsOnce' \
  'assert: tests/unit/test_tls_suspension.cpp: s.counts().cancels == 1u' \
  '  if (c->suspended) {
    c->suspended = false;
    if (c->fetcher.cancel) {' \
  '  if (c->suspended) {
    if (c->fetcher.cancel) {' \
  '  conn_free(c, c->phold);
  tls_free(c);
  const GNIO_Allocator * alloc = c->alloc;' \
  '  conn_free(c, c->phold);
  if (c->suspended && c->fetcher.cancel) {
    c->fetcher.cancel(c->fetcher.ctx, c, c->tls);
  }
  tls_free(c);
  const GNIO_Allocator * alloc = c->alloc;'

# The scripted fetcher leaves a want open after tls ran out of memory.
plant oom-want-hangs src/script/fetcher.c testTls_suspension \
  'TlsSuspension.AnOomAnswerIsMarkedUnavailableAndTheHandshakeResumes' \
  'assert: tests/unit/test_tls_suspension.cpp: Expected: (s.counts().unavailable) >= (1u)' \
  '      if (r == GTLS_ERR_OOM) {
        f->counts.oom++;
      }' \
  '      if (r == GTLS_ERR_OOM) {
        f->counts.oom++;
        continue;
      }'

# Settings: ALPN in the configuration is taken.
plant alpn-by-hand-accepted src/tls/endpoint.c testTls_settings \
  'TlsSettings.AlpnSetByHandIsRefused' \
  'assert: tests/unit/test_tls_settings.cpp: e.make() == GNIO_ERR_INVALID' \
  '  if (c->alpn || c->alpn_count) {' \
  '  if (false) {'

plant sni-fields-by-hand-accepted src/tls/endpoint.c testTls_settings \
  'TlsSettings.TlsOwnSniFieldsAreRefused' \
  'assert: tests/unit/test_tls_settings.cpp: e.make() == GNIO_ERR_INVALID' \
  '  if (c->strict_server_name || c->require_server_name) {' \
  '  if (false) {'

plant strict-unnamed-accepted src/tls/endpoint.c testTls_settings \
  'TlsSettings.StrictWithNoNamedIdentityIsRefused' \
  'assert: tests/unit/test_tls_settings.cpp: e.make() == GNIO_ERR_INVALID' \
  '  if (s->strict_server_name == GNIO_SNI_STRICT_ON && !has_named_identity(c)) {' \
  '  if (false) {'

# AUTO turns strict on even when no identity has a name.
plant auto-unnamed-turns-strict-on src/tls/endpoint.c testTls_settings \
  'TlsSettings.AutoWithUnnamedIdentityServesEveryName' \
  'assert: tests/unit/test_tls_settings.cpp: Value of: ghotiio_net_0_gnio_tls_strict_in_effect(e.ep)' \
  '  default:
    return has_named_identity(s->config);' \
  '  default:
    return true;'

# AUTO turns strict off when an identity has a name.
plant strict-sni-default-off src/tls/endpoint.c testTls_settings \
  'TlsSettings.StrictSniIsOnByDefault' \
  'assert: tests/unit/test_tls_settings.cpp: Value of: ghotiio_net_0_gnio_tls_strict_in_effect(e.ep)' \
  '  default:
    return has_named_identity(s->config);' \
  '  default:
    return false;'

plant nist-with-chacha src/tls/endpoint.c testTls_settings \
  'TlsSettings.NistPresetHasNoChaChaAndNoX25519' \
  'assert: tests/unit/test_tls_settings.cpp: cfg.suite_count == 2u' \
  '    GTLS_SUITE_AES_256_GCM_SHA384,
};' \
  '    GTLS_SUITE_AES_256_GCM_SHA384,
    GTLS_SUITE_CHACHA20_POLY1305_SHA256,
};'

# The preset sets a TLS 1.2 list on a context without TLS 1.2.
plant nist-tls12-list-without-tls12 src/tls/endpoint.c testTls_settings \
  'TlsSettings.NistPresetHasNoChaChaAndNoX25519' \
  'assert: tests/unit/test_tls_settings.cpp: cfg.tls12_suite_count == 0u' \
  '  if (config->versions & GTLS_VERSION_TLS12) {' \
  '  if (true) {'

# The preset applied before TLS 1.2 was enabled is not completed, so the
# context serves tls's default TLS 1.2 list, ChaCha20 among it.
plant nist-tls12-not-completed src/tls/endpoint.c testTls_settings \
  'TlsSettings.NistPresetHoldsOverTls12InEitherOrder' \
  'assert: tests/unit/test_tls_settings.cpp: Value of: refused.c.connected()' \
  '    if ((cfg->versions & GTLS_VERSION_TLS12) && !cfg->tls12_suites) {' \
  '    if (false) {'

# The preset applied with TLS 1.2 and then TLS 1.2 disabled keeps its TLS
# 1.2 list, which tls refuses.
plant nist-tls12-list-kept src/tls/endpoint.c testTls_settings \
  'TlsSettings.NistPresetThenTls12DisabledIsServed' \
  'assert: tests/unit/test_tls_settings.cpp: ghotiio_net_0_gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER) == nullptr' \
  '        && cfg->tls12_suites == NIST_TLS12_SUITES) {' \
  '        && false) {'

# A TLS 1.2 list naming a suite the preset excludes is served.
plant nist-excluded-suite-served src/tls/endpoint.c testTls_settings \
  'TlsSettings.NistPresetWithAChaChaTls12ListIsRefused' \
  'assert: tests/unit/test_tls_settings.cpp: Value of: contains(ghotiio_net_0_gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER), "NIST")' \
  '      if (!nist_tls12_suite(c->tls12_suites[i])) {' \
  '      if (false) {'

plant fetch-without-fetcher src/tls/endpoint.c testTls_settings \
  'TlsSettings.FetchWithoutFetcherIsRefused' \
  'assert: tests/unit/test_tls_settings.cpp: e.make() == GNIO_ERR_INVALID' \
  '  if (c->revocation_fetch != GTLS_REVOCATION_FETCH_OFF
      && (!s->fetcher || !s->fetcher->start)) {' \
  '  if (false) {'

# A trust store or local responders set in the configuration, which the
# endpoint would then not hold, are taken.
plant trust-by-hand-accepted src/tls/endpoint.c testTls_settings \
  'TlsSettings.BorrowedObjectsSetByHandAreRefused' \
  'assert: tests/unit/test_tls_settings.cpp: e.make() == GNIO_ERR_INVALID' \
  '  if (c->trust) {' \
  '  if (false) {'
plant responders-by-hand-accepted src/tls/endpoint.c testTls_settings \
  'TlsSettings.BorrowedObjectsSetByHandAreRefused' \
  'assert: tests/unit/test_tls_settings.cpp: Value of: contains(ghotiio_net_0_gnio_tls_settings_problem(&e.settings, GTLS_ROLE_SERVER), "sets local responders")' \
  '  if (c->revocation_responders) {' \
  '  if (false) {'

# Endpoint: a store named by a swap's configuration is taken.
plant swap-replaces-store src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.SwapNamingAStoreIsRefused' \
  'assert: tests/unit/test_tls_endpoint.cpp: ghotiio_net_0_gnio_tls_endpoint_swap(e.ep, &s) == GNIO_ERR_INVALID' \
  '  if (c->status_store || c->revocation_store) {' \
  '  if (false) {'

# Contexts after the first are built without the endpoint's stores.
plant stores-lost-on-swap src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.StoresAreTheSameAcrossSwaps' \
  'assert: tests/unit/test_tls_endpoint.cpp: s == status' \
  '  void * status = ep->status_store ? ep->status_store->object : NULL;' \
  '  void * status =
      ep->status_store && !ep->current ? ep->status_store->object : NULL;'

# The revocation store goes into a context that checks no client, which
# tls refuses.
plant revocation-store-in-every-context src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.StoresAreTheSameAcrossSwaps' \
  'assert: tests/unit/test_tls_endpoint.cpp: ghotiio_net_0_gnio_tls_endpoint_swap(e.ep, &s) == GNIO_OK' \
  '  cfg->revocation_store = checks_peer ? revocation_store : NULL;' \
  '  (void)checks_peer;
  cfg->revocation_store = revocation_store;'

# A swap frees the old context at once, under its connections.
plant old-context-freed-early src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.OldContextsServeThroughAPoisoningAllocator' \
  'assert: tests/unit/test_tls_endpoint.cpp: Death test: std::exit(poisoned::old_contexts_served() ? 0 : 1)' \
  '    if (old->users == 0) {' \
  '    if (true) {'

# The same defect, seen in the count of live contexts.
plant old-context-freed-early-count src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.OldContextLivesUntilItsLastConnectionEnds' \
  'assert: tests/unit/test_tls_endpoint.cpp: ghotiio_net_0_gnio_tls_endpoint_live_contexts(e.ep) == 2u' \
  '    if (old->users == 0) {' \
  '    if (true) {'

plant destroy-ignores-references src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.DestroyIsRefusedWhileAConnectionHoldsAContext' \
  'assert: tests/unit/test_tls_endpoint.cpp: r == GNIO_ERR_REFUSED' \
  '  if (n > 0) {
    if (out_outstanding) {' \
  '  if (n > 0 && false) {
    if (out_outstanding) {'

# A context released for the last time is unlinked and no longer counted
# before it is freed: the endpoint can be destroyed while ctx_free reads it
# and a ref's release callback runs.
plant context-uncounted-while-freed src/tls/endpoint.c testTls_endpoint \
  'TlsEndpoint.DestroyIsRefusedUntilAContextHasBeenFreed' \
  'assert: tests/unit/test_tls_endpoint.cpp: r == GNIO_ERR_REFUSED' \
  '  size_t n = ep->holds + ep->freeing;' \
  '  size_t n = ep->holds;'

# A ref's release callback runs at every release, not the last.
plant ref-released-twice src/tls/endpoint.c testTls_endpoint \
  'TlsRef.ReleaseCallbackRunsOnceAtTheLastRelease' \
  'assert: tests/unit/test_tls_endpoint.cpp: released_count == 0u' \
  '  if (gcu_atomic_size_fetch_sub(&r->count, 1) == 1) {
    if (r->release) {' \
  '  if (r->release) {
    r->release(r->user, r->object);
  }
  if (gcu_atomic_size_fetch_sub(&r->count, 1) == 1) {
    if (false) {'

# The owner can release its reference twice, past zero.
plant ref-release-past-zero src/tls/endpoint.c testTls_endpoint \
  'TlsRef.ReleasePastZeroIsRefused' \
  'assert: tests/unit/test_tls_endpoint.cpp: ghotiio_net_0_gnio_tls_ref_release(ref) == GNIO_ERR_INVALID' \
  '  if (!gcu_atomic_size_compare_exchange(&r->owner_released, &expected, 1)) {
    return GNIO_ERR_INVALID;
  }' \
  '  (void)gcu_atomic_size_compare_exchange(&r->owner_released, &expected, 1);'

# Ticket rotation: every old key is dropped, so tickets sealed under them
# stop opening at once.
plant overlap-ticket-refused src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.OldTicketOpensInsideTheOverlap' \
  'assert: tests/unit/test_ticket_rotation.cpp: names(e) == (std::vector<char>{'\''B'\'', '\''A'\''})' \
  '    if (old->not_after <= now_unix) {' \
  '    if (true) {'

plant expired-key-kept src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.ExpiredKeyIsDroppedAndWiped' \
  'assert: tests/unit/test_ticket_rotation.cpp: names(e) == (std::vector<char>{'\''D'\'', '\''C'\''})' \
  '    if (old->not_after <= now_unix) {' \
  '    if (false) {'

# A dropped key's bytes stay in the endpoint.
plant expired-key-not-wiped src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.ExpiredKeyIsDroppedAndWiped' \
  'assert: tests/unit/test_ticket_rotation.cpp: bytes[i] == 0' \
  '  (void)gsec_wipe(ep->keys, sizeof ep->keys);
  if (count) {' \
  '  if (count) {'

# A ninth key pushes the oldest out instead of being refused.
plant rotation-past-max src/tls/endpoint.c testTicket_rotation \
  'TicketRotation.PastEightKeysIsRefusedAndChangesNothing' \
  'assert: tests/unit/test_ticket_rotation.cpp: ghotiio_net_0_gnio_tls_endpoint_rotate_ticket_key(e.ep, &ninth, B + 100) == GNIO_ERR_LIMIT' \
  '    if (n == GTLS_TICKET_KEYS_MAX) {
      r = GNIO_ERR_LIMIT;
      break;
    }' \
  '    if (n == GTLS_TICKET_KEYS_MAX) {
      break;
    }'

# Server: the cap's refusal is not counted.
plant refused-handshake-not-counted src/server/server.c testServer \
  'ServerCaps.TheHandshakeCountIsCappedPerLoop' \
  'assert: tests/unit/test_server.cpp: stats_of(f.s).refused_handshakes == 1u' \
  '    COUNT_FIELD(s, refused_handshakes);' \
  ''

# A listener does not hold its endpoint, which can then be destroyed under
# it.
plant listener-endpoint-not-held src/server/server.c testServer \
  'ServerTls.AListenerServesTlsFromTheStart' \
  'assert: tests/unit/test_server.cpp: d == GNIO_ERR_REFUSED' \
  '  if (l->tls) {
    gnio_tls_endpoint_hold(l->tls);
  }' \
  '' \
  '  if (l->tls) {
    gnio_tls_endpoint_unhold(l->tls);
  }' \
  ''

# A stop during a handshake asks a protocol that has not opened to finish.
plant stop-tells-a-handshaking-protocol src/server/link.c testServer \
  'ServerTls.AStopEndsAHandshakeAtOnce' \
  'assert: tests/unit/test_server.cpp: Value of: f.wait_ended(0)' \
  '    if (gnio_conn_tls_handshaking(link->conn)) {' \
  '    if (false) {'

# A closed listener keeps holding its endpoint, which then cannot be
# destroyed before the server whose budget it was allocated from.
plant listener-holds-endpoint-past-close src/server/server.c testServer \
  'ServerTls.AStoppedServersEndpointCanGoFirst' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_tls_endpoint_holds(e.ep) == 0u' \
  '  if (l->tls) {
    gnio_tls_endpoint_unhold(l->tls);
    l->tls = NULL;
  }' \
  ''

# A connection does not hold the endpoint it was accepted for, so its end
# gives back the listener's hold.
plant link-not-holding-endpoint src/server/link.c testServer \
  'ServerTls.AStoppedServersEndpointCanGoFirst' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_tls_endpoint_holds(e.ep) == 2u' \
  '  link->tls = st->listener->tls;
  if (link->tls) {
    gnio_tls_endpoint_hold(link->tls);
  }' \
  '  link->tls = st->listener->tls;'

# ---- The connection pool ----------------------------------------------------------

# A request rides a connection of another scheme or TLS endpoint.
plant pool-serve-now src/pool/pool.c testPool \
  'Pool.ServesAtOnceWhenAsked' \
  'assert: tests/unit/test_pool.cpp: p.heard() == "A has P1"' \
    'turn(p); // the wake that is already posted finds nothing left' \
    '(void)0;'

plant pool-key-parts src/pool/pool.c testPool \
  'Pool.KeepsTargetsApart' \
  'assert: tests/unit/test_pool.cpp: p.places.size() == i + 2' \
  '  return gnio_pool_key_equal(&a->dial, &b->dial)
' \
  '  return !strcmp(a->dial.host, b->dial.host) && a->dial.port == b->dial.port
'

# A request rides a connection that the caller's partition keeps from it.
plant pool-key-partition src/pool/pool.c testPool \
  'Pool.KeepsTargetsApart' \
  'assert: tests/unit/test_pool.cpp: p.places.size() == i + 2' \
  '          || !memcmp(a->partition, b->partition, a->partition_len));' \
  '          || a->partition_len);'

# A target gets a connection more than its cap.
plant pool-key-cap src/pool/pool.c testPool \
  'Pool.WaitsInTurnAtTheCapForATarget' \
  'assert: tests/unit/test_pool.cpp: p.next() == "open P1 a.test for A, open P2 a.test for B"' \
  '    if (hungry || w->use == GNIO_POOL_OPEN || k->count >= cap(k)' \
  '    if (hungry || w->use == GNIO_POOL_OPEN || k->count > cap(k)'

# A target's own cap is not looked at.
plant pool-target-cap src/pool/pool.c testPool \
  'Pool.ATargetMayHaveACapOfItsOwn' \
  'assert: tests/unit/test_pool.cpp: p.next() == "open P1 a.test for A, open P2 a.test for B, open P3 a.test for C"' \
  '  return k->target.max_places ? k->target.max_places : k->pool->config.max_per_key;' \
  '  return k->pool->config.max_per_key;'

# The pools together get a connection more than the total.
plant pool-total-cap src/pool/pool.c testPool \
  'Pool.PoolsShareATotalAndTakeTurns' \
  'assert: tests/unit/test_pool.cpp: q.next() == ""' \
  '  const bool ok = t->in_use < t->max &&' \
  '  const bool ok = t->in_use <= t->max &&'

# The newest wait is served first.
plant pool-last-come-first src/pool/pool.c testPool \
  'Pool.WaitsInTurnAtTheCapForATarget' \
  'assert: tests/unit/test_pool.cpp: p.next() == "A has P2, B has P1"' \
  '    tell(p, w, GNIO_POOL_READY, c, GNIO_OK);' \
  '    tell(p, k->last_wait, GNIO_POOL_READY, c, GNIO_OK);'

# A connection that was asked to close is given out.
plant pool-closing-given src/pool/pool.c testPool \
  'PoolWalk.KeepsItsPromisesAtRandom' \
  'assert: tests/unit/test_pool.cpp: first == ""' \
  '    if (c->state != OPEN || !c->room' \
  '    if (c->state == CONNECTING || !c->room'

# A connection past its life is given out.
plant pool-aged-given src/pool/pool.c testPool \
  'Pool.ClosesWhatIsIdleOrOld' \
  'assert: tests/unit/test_pool.cpp: p.next() == "open P2 a.test for C"' \
  '!c->room || aged(c, now)) {' \
  '!c->room || now == 0) {'

# A connection being opened for a wait already served is no other's.
plant pool-orphan-kept src/pool/pool.c testPool \
  'Pool.AnEarlierConnectionThatComesFreeIsUsedFirst' \
  'assert: tests/unit/test_pool.cpp: p.next() == "B has P1"' \
  '    if (c->state != CONNECTING || c->wait) {' \
  '    if (c->state != CONNECTING || c->wait || k->count) {'

# A failure that began with a request since canceled is told to the next.
plant pool-failure-inherited src/pool/pool.c testPool \
  'Pool.WhatFailsForOneThatGaveUpDoesNotFailTheNext' \
  'assert: tests/unit/test_pool.cpp: p.next() == "gone P1, open P2 a.test for B"' \
  '      c->inherited = true;
' \
  ''

# Why a connection failed is lost.
plant pool-failure-unexplained src/pool/pool.c testPool \
  'Pool.AFailureIsToldToTheOneItWasOpenedFor' \
  'assert: tests/unit/test_pool.cpp: p.next() == "B failed P2 OOM, gone P2"' \
  'GNIO_POOL_FAILED, c, c->result);' \
  'GNIO_POOL_FAILED, c, GNIO_ERR_IO);'

# The connection idle the longest is used, so none is ever let go.
plant pool-idle-oldest-first src/pool/pool.c testPool \
  'Pool.WaitsInTurnAtTheCapForATarget' \
  'assert: tests/unit/test_pool.cpp: p.next() == "D has P1"' \
  'c->idle_turn > found->idle_turn' \
  'c->idle_turn < found->idle_turn'

# Uses are not gathered on the oldest connection with room.
plant pool-uses-spread src/pool/pool.c testPool \
  'Pool.ManyUsesAtOnceShareAConnection' \
  'assert: tests/unit/test_pool.cpp: p.next() == "D has P1"' \
  '    if (c->used) {
      return c;
    }
' \
  ''

# A connection is opened for each wait before it is known what the first can take.
plant pool-no-hold-back src/pool/pool.c testPool \
  'Pool.ManyUsesAtOnceShareAConnection' \
  'assert: tests/unit/test_pool.cpp: p.next() == "open P1 a.test for A"' \
  'now < k->held_until)) {' \
  'now > k->held_until)) {'

# Waits hold back past their time.
plant pool-hold-back-long src/pool/pool.c testPool \
  'Pool.HoldsBackForItsTimeOnly' \
  'assert: tests/unit/test_pool.cpp: p.next() == "open P2 a.test for B"' \
  'now < k->held_until)) {' \
  'now <= k->held_until)) {'

# An idle connection keeps a wait for another target from its own.
plant pool-idle-not-asked src/pool/pool.c testPool \
  'Pool.AnIdleConnectionOfAnotherTargetMakesRoom' \
  'assert: tests/unit/test_pool.cpp: p.heard() == "close P2 room, open P3 c.test for C, gone P2"' \
  '  if (oldest && wake(oldest)) {' \
  '  if (oldest && !t->max && wake(oldest)) {'

# The connection used last is the one closed to make room.
plant pool-newest-idle-closed src/pool/pool.c testPool \
  'Pool.AnIdleConnectionOfAnotherTargetMakesRoom' \
  'assert: tests/unit/test_pool.cpp: p.heard() == "close P2 room, open P3 c.test for C, gone P2"' \
  'ask_to_close(p->idle, GNIO_POOL_CLOSE_ROOM);' \
  'ask_to_close(p->last_idle, GNIO_POOL_CLOSE_ROOM);'

# A pool takes the room another has waited for longer.
plant pool-turns-ignored src/pool/pool.c testPool \
  'Pool.PoolsShareATotalAndTakeTurns' \
  'assert: tests/unit/test_pool.cpp: r.next() == ""' \
  ' && (!t->hungry || t->hungry == p);' \
  ';'

# A server's hint keeps a connection longer than the pool would.
plant pool-idle-lengthened src/pool/pool.c testPool \
  'Pool.ClosesWhatIsIdleOrOld' \
  'assert: tests/unit/test_pool.cpp: ghotiio_net_0_gnio_pool_next_wakeup(p.p) == 1250u' \
  '  if (idle_ms < c->pool->config.idle_ms) {' \
  '  if (idle_ms) {'

# A wait outlasts its time.
plant pool-wait-too-long src/pool/pool.c testPool \
  'Pool.AWaitEndsWithItsTime' \
  'assert: tests/unit/test_pool.cpp: p.next() == "B timed out"' \
  '    if (w->deadline <= now) {' \
  '    if (w->deadline < now) {'

# More waits are taken than may be.
plant pool-waits-unbounded src/pool/pool.c testPool \
  'Pool.RefusesMoreWaitsThanItMayHave' \
  'assert: tests/unit/test_pool.cpp: p.stats().refused == 1u' \
  'p->total->waiting >= p->total->max_waiting' \
  'p->total->waiting > p->total->max_waiting'

# A connection being closed no longer counts, though its socket is open.
plant pool-closing-uncounted src/pool/pool.c testPool \
  'Pool.AConnectionBeingClosedStillCounts' \
  'assert: tests/unit/test_pool.cpp: p.heard() == "close P1 room"' \
  '  const bool ok = t->in_use < t->max &&' \
  '  const bool ok = t->in_use - t->closing < t->max &&'

# A drain leaves a connection being opened.
plant pool-drain-keeps-opening src/pool/pool.c testPool \
  'Pool.DrainsWhenWhatIsInUseHasEnded' \
  'assert: tests/unit/test_pool.cpp: p.next() == "C drained, D drained, close P3 drained, close P2 drained, gone P3, gone P2"' \
  '      while (c && c->state != CONNECTING) {' \
  '      while (c) {'

# A wait for a new connection is given one that was used.
plant pool-new-reused src/pool/pool.c testPool \
  'Pool.AWaitForANewConnectionGetsNoOther' \
  'assert: tests/unit/test_pool.cpp: p.next() == "D has P2, close P1 room, open P3 a.test for C, gone P1"' \
  '    if (use == GNIO_POOL_NEW && c->uses) {' \
  '    if (use == GNIO_POOL_NEW && !c) {'

# A wait for an open connection has one opened for it.
plant pool-open-opens src/pool/pool.c testPool \
  'Pool.AWaitForAnOpenConnectionOpensNone' \
  'assert: tests/unit/test_pool.cpp: p.next() == "A has none, empty"' \
  '    if (!c && w->use == GNIO_POOL_OPEN) {' \
  '    if (!c && !k) {' \
  '    if (hungry || w->use == GNIO_POOL_OPEN || k->count >= cap(k)' \
  '    if (hungry || k->count >= cap(k)'

# A wait for an open connection waits behind one that nothing is free for.
plant pool-open-waits src/pool/pool.c testPool \
  'Pool.AWaitForAnOpenConnectionOpensNone' \
  'assert: tests/unit/test_pool.cpp: p.next() == "C has none, open P1 a.test for B"' \
  '      none = none || w->use == GNIO_POOL_ANY;' \
  '      if (w->use == GNIO_POOL_ANY) {
        break;
      }'

# No idle place makes room for a new one of the same target.
plant pool-new-no-room src/pool/pool.c testPool \
  'Pool.AWaitForANewConnectionGetsNoOther' \
  'assert: tests/unit/test_pool.cpp: p.next() == "D has P2, close P1 room, open P3 a.test for C, gone P1"' \
  '        && (old = spare(k)) != NULL) {' \
  '        && (old = spare(k)) == (void *)k) {'

# A wait that the total holds up holds up the closing that a later one needs.
plant pool-new-behind-hungry src/pool/pool.c testPool \
  'Pool.ANewConnectionGetsItsPlaceWhateverTheTotalSays' \
  'assert: tests/unit/test_pool.cpp: p.next() == "close P3 room"' \
  '      hungry = true;
      w = w->loose_next;' \
  '      hungry = true;
      w = NULL;'

# A connection being opened for nobody keeps its place from the others.
plant pool-unwanted-kept src/pool/pool.c testPool \
  'Pool.WhatNobodyWaitsForAnyMoreMakesRoom' \
  'assert: tests/unit/test_pool.cpp: p.heard() == "close P1 room, open P2 b.test for B, gone P1"' \
  '    } else if (!c->in_idle) {' \
  '    } else if (c->in_idle) {'

# A pool does nothing when its loop is destroyed.
plant pool-loop-end-unheard src/pool/pool.c testPool \
  'PoolLoop.DrainsWhenItsLoopIsDestroyed' \
  'assert: tests/unit/test_pool.cpp: seen.said == "drained "' \
  '  p->draining = true;
  turn(p);' \
  '  (void)turn;'

# A pool with nothing due has no timer in flight, so nothing tells it.
plant pool-loop-unwatched src/pool/pool.c testPool \
  'PoolLoop.DrainsWhenItsLoopIsDestroyed' \
  'assert: tests/unit/test_pool.cpp: seen.said == "drained "' \
  '    at = later(now, WATCH_MS);' \
  '    at = GNIO_NEVER;'

# That a pool is empty is told at every turn.
plant pool-empty-again src/pool/pool.c testPool \
  'Pool.DrainsWhenWhatIsInUseHasEnded' \
  'assert: tests/unit/test_pool.cpp: p.next() == ""' \
  '  if (!p->told_empty && !p->place_count' \
  '  if (!p->place_count'

# A place there was no memory for counts for good.
plant pool-oom-place-kept src/pool/pool.c testPool \
  'Pool.WithoutMemoryItSaysSo' \
  'assert: tests/unit/test_pool.cpp: ghotiio_net_0_gnio_pool_total_connections(t) == 0u' \
  '      give_back(p, false);
' \
  ''

# A timer set for a later time is not brought forward.
plant pool-timer-late src/pool/pool.c testPool \
  'PoolLoop.ClosesAnIdleConnectionByItsTimer' \
  'assert: tests/unit/test_pool.cpp: Value of: loop.until([&] { return seen.closed == 1 && seen.given == 2; })' \
  ' || p->resetting) {' \
  ') {'

# ---- fuzz_net_tls: one plant per invariant ----------------------------------

plant fuzz-tls-plaintext-early src/conn/conn.c fuzz-replay \
  'plaintext before the handshake' \
  'assert: fuzz_net_tls: invariant: plaintext before the handshake' \
  '      if (st == GNIO_IO_OK && n > 0 && n <= space) {
        c->cin += n;
        return true;' \
  '      if (st == GNIO_IO_OK && n > 0 && n <= space) {
        c->cin += n;
        if (!c->tls_ready) {
          c->h.on_data(c, c->ctx, c->hold + c->cin - n, n);
        }
        return true;'

plant fuzz-tls-end-twice src/conn/conn.c fuzz-replay 'end once' \
  'assert: fuzz_net_tls: invariant: end once' \
  '    c->h.on_end(c, c->ctx, c->reason);
  }' \
  '    c->h.on_end(c, c->ctx, c->reason);
    if (c->tls_on) {
      c->h.on_end(c, c->ctx, c->reason);
    }
  }'

plant fuzz-tls-count-leak src/conn/conn.c fuzz-replay 'handshake count' \
  'assert: fuzz_net_tls: invariant: handshake count' \
  '    if (c->counter.end) {
      c->counter.end(c->counter.ctx);
    }' \
  ''

plant fuzz-tls-context-leak src/conn/conn.c fuzz-replay 'context released' \
  'assert: fuzz_net_tls: invariant: context released' \
  '    gnio_tls_ctx_release(t);' \
  '    (void)t;'

plant fuzz-tls-forbidden-call src/conn/conn.c fuzz-replay \
  'forbidden call while suspended' \
  'assert: fuzz_net_tls: invariant: forbidden call while suspended' \
  '  if (hs_suspended(c) || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);' \
  '  if (hs_suspended(c)) {
    (void)tls_stream_eof(c);
  }
  if (hs_suspended(c) || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);'

plant fuzz-tls-output-bound src/conn/conn.c fuzz-replay 'output bound' \
  'assert: fuzz_net_tls: invariant: output bound' \
  '  size_t buffered = c->out_len + tls_out(c);
  if (buffered > c->out_max' \
  '  size_t buffered = c->out_len;
  if (buffered > c->out_max'

# The client-authentication outcome is answered without asking `tls`, so a
# client that declined reads as one never asked.
plant conn-client-auth-not-passed src/conn/conn.c testTls_wrap \
  'TlsWrap.TheClientAuthenticationOutcomeIsPassedThrough' \
  'assert: tests/unit/test_tls_wrap.cpp: status == k.want' \
  '  return c && c->tls ? gtls_conn_client_auth(c->tls, status, identity)
                     : GTLS_ERR_INVALID;' \
  '  (void)identity;
  if (c && c->tls) {
    *status = GTLS_CLIENT_AUTH_NOT_REQUESTED;
    return GTLS_OK;
  }
  return GTLS_ERR_INVALID;'

plant truncated-close-sends-notify src/conn/conn.c testTls_wrap \
  'TlsTruncatedClose.EveryByteArrivesAndNoCloseNotifyFollows' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: ghotiio_tls_0_gtls_conn_peer_closed(s.c.conn)' \
  '  if (c->shut_requested && c->out_len == 0 && !c->notify_sent
      && !c->truncating) {' '  if (c->shut_requested && c->out_len == 0 && !c->notify_sent) {'

plant truncated-close-drops-output src/conn/conn.c testTls_wrap \
  'TlsTruncatedClose.EveryByteArrivesAndNoCloseNotifyFollows' \
  'assert: tests/unit/test_tls_wrap.cpp: s.c.plain == body' \
  '  c->truncating = true;
' '  c->truncating = true;
  c->out_len = c->raw_len;
'

plant truncated-close-no-fin src/conn/conn.c testTls_wrap \
  'TlsTruncatedClose.EveryByteArrivesAndNoCloseNotifyFollows' \
  'assert: tests/unit/test_tls_wrap.cpp: Value of: ghotiio_net_0_gnio_script_peer_saw_fin(s.n.script)' \
  '      && (!c->tls || c->notify_sent || (c->truncating && c->out_len == 0))) {' \
  '      && (!c->tls || c->notify_sent)) {'

plant truncated-close-unbounded src/conn/conn.c testStaged \
  'TruncatedClose.APeerThatDoesNotReadIsLetGoAtTheBound' \
  'assert: tests/unit/test_staged.cpp: Value of: then.ended_then' \
  '  if (c->truncating && !c->write_shut && now >= c->send_until) {' \
  '  if (c->truncating && !c->write_shut && now >= c->send_until && !now) {'

plant truncated-close-bound-after-fin src/conn/conn.c testStaged \
  'TruncatedClose.TheSendingsBoundEndsAtTheFin' \
  'assert: tests/unit/test_staged.cpp: Value of: later.ended_then' \
  '  if (c->truncating && !c->write_shut && now >= c->send_until) {' \
  '  if (c->truncating && now >= c->send_until) {'

plant truncated-close-after-shutdown src/conn/conn.c testStaged \
  'TruncatedClose.IsRefusedOnceTheStreamIsDeclaredComplete' \
  'assert: tests/unit/test_staged.cpp: ghotiio_net_0_gnio_conn_close_truncated(n.conn, 1, 1, 1) == GNIO_ERR_INVALID' \
  '  if (!c || !c->started || c->ended || c->shut_requested) {
    return GNIO_ERR_INVALID;
  }
  c->truncating = true;' '  if (!c || !c->started || c->ended) {
    return GNIO_ERR_INVALID;
  }
  c->truncating = true;'

plant conn-renegotiation-only-with-data src/conn/conn.c testTls_wrap \
  'TlsRenegotiation.AnAttemptOnItsOwnIsTold' \
  'assert: tests/unit/test_tls_wrap.cpp: p.r.events == (Events{"open", "renegotiation"})' \
  '    if (tls_renegotiated(c)) {
      continue;
    }
' '' \
  '      c->h.on_data(c, c->ctx, c->pbuf, n);
' '      (void)tls_renegotiated(c);
      c->h.on_data(c, c->ctx, c->pbuf, n);
'

plant conn-renegotiation-after-data src/conn/conn.c testTls_wrap \
  'TlsRenegotiation.ItComesBeforeTheDataOfTheSameRead' \
  'assert: tests/unit/test_tls_wrap.cpp: p.r.events[1] == "renegotiation"' \
  '    if (tls_renegotiated(c)) {
      continue;
    }
' '' \
  '    if (c->tls ? tls_in(c) : (c->may_read && read_once(c))) {
      continue;
    }
' '    if (c->tls ? tls_in(c) : (c->may_read && read_once(c))) {
      continue;
    }
    if (tls_renegotiated(c)) {
      continue;
    }
'

plant conn-renegotiation-before-open src/conn/conn.c testTls_wrap \
  'TlsRenegotiation.OneBehindTheFinishedFollowsOnOpen' \
  'assert: tests/unit/test_tls_wrap.cpp: p.r.events == (Events{"open", "renegotiation"})' \
  '  if (!c->tls_ready) {
    return false;
  }
  uint32_t n' '  if (!c->tls) {
    return false;
  }
  uint32_t n'

plant conn-renegotiation-told-once src/conn/conn.c testTls_wrap \
  'TlsRenegotiation.EachReadThatRaisesTheCountTellsOnce' \
  'assert: tests/unit/test_tls_wrap.cpp: p.r.events == (Events{"open", "renegotiation", "renegotiation"})' \
  '  if (n == c->renegotiations) {' '  if (n == c->renegotiations || c->renegotiations != 0) {'

# A connection in the client role is not told of the server's HelloRequest.
plant conn-renegotiation-not-a-clients src/conn/conn.c testTls_wrap \
  'TlsRenegotiation.AClientIsToldOfAHelloRequestOnceARead' \
  'assert: tests/unit/test_tls_wrap.cpp: p.r.events == (Events{"open", "renegotiation"})' \
  '          r = gtls_conn_start(c->tls);' \
  '          r = gtls_conn_start(c->tls);
          if (client) {
            c->h.on_tls_renegotiation = NULL;
          }'

# The read that goes past the cap is reported before the connection ends.
plant conn-renegotiation-told-past-the-cap src/conn/conn.c testTls_wrap \
  'TlsRenegotiation.AReadThatAlsoFailsTheConnectionIsNotTold' \
  'assert: tests/unit/test_tls_wrap.cpp: std::count(p.r.events.begin(), p.r.events.end(), "renegotiation") == 0' \
  '  // A refusal of the certificate a post-handshake request asked for is told
' '  if (c->h.on_tls_renegotiation
      && gtls_conn_renegotiation_attempts(c->tls) != c->renegotiations) {
    c->h.on_tls_renegotiation(c, c->ctx);
  }
  // A refusal of the certificate a post-handshake request asked for is told
'

# The certificate served is answered empty rather than from the connection,
# so a request's authority has nothing to be compared with.
plant conn-local-certificate-not-passed src/conn/conn.c testTls_wrap \
  'TlsWrap.TheCertificateServedIsReadFromTheConnection' \
  'assert: tests/unit/test_tls_wrap.cpp: served(s.n.conn) == pki().toy' \
  '  return c && c->tls ? gtls_conn_local_certificate(c->tls, der, len)
                     : GTLS_ERR_INVALID;' \
  '  if (c && c->tls) {
    *der = NULL;
    *len = 0;
    return GTLS_OK;
  }
  return GTLS_ERR_INVALID;'

# A count added without the atomic: a lost increment under two threads that
# no test is sure to see.
plant counter-without-atomic src/observe/counter_internal.h check-counters \
  'gnio_counter_add does not call' \
  'assert: src/observe/counter_internal.h: gnio_counter_add does not call gcu_atomic_fetch_add_u64(&c->value, n)' \
  '(void)gcu_atomic_fetch_add_u64(&c->value, n);' \
  'c->value += n;'

# The alignment the atomics need on a 32-bit host, where nothing here runs
# to fault on it.
plant counter-misaligned src/observe/counter_internal.h check-counters \
  'not declared' \
  'assert: src/observe/counter_internal.h: the counter'\''s member is not declared `GNIO_ALIGNAS8 uint64_t value;`' \
  '  GNIO_ALIGNAS8 uint64_t value;' \
  '  uint64_t value;'

# A count changed outside its functions.
plant counter-changed-plainly src/server/server.c check-counters \
  'touched outside its functions' \
  'assert: src/server/server.c: a counter'\''s value is touched outside its functions' \
  '  gnio_counter_add(counter, 1);' \
  '  counter->value++;'

# A count changed through its memory, which names no member.
plant counter-changed-by-memcpy src/server/server.c check-counters \
  'reached other than by its functions' \
  'assert: src/server/server.c: a counter is reached other than by its functions' \
  '  gnio_counter_add(counter, 1);' \
  '  uint64_t held;
  memcpy(&held, counter, sizeof held);
  held++;
  memcpy(counter, &held, sizeof held);'

# The end hook called twice for one connection.
plant end-hook-twice src/conn/conn.c testEnd_hook \
  'EndHook.CalledOncePerConnection' \
  'assert: tests/unit/test_end_hook.cpp: d.reports.size() == 1u' \
  '    c->observer.hook.fn(c->observer.hook.user, &report);' \
  '    c->observer.hook.fn(c->observer.hook.user, &report);
    c->observer.hook.fn(c->observer.hook.user, &report);'

# The age goes on counting while the end is being told.
plant conn-age-running-after-end src/conn/conn.c testEnd_hook \
  'EndHook.TheAccessorsSayWhatTheReportSays' \
  'assert: tests/unit/test_end_hook.cpp: seen.age_ms == d.reports[0].duration_ms' \
  '  uint64_t now = c->end_reported ? c->ended_ms : now_ms(c);' \
  '  uint64_t now = now_ms(c);'

# The byte accessor answers nothing for a TLS connection.
plant conn-bytes-nothing-over-tls src/conn/conn.c testEnd_hook \
  'EndHook.TheAccessorsSayWhatTheReportSaysOverTls' \
  'assert: tests/unit/test_end_hook.cpp: seen.bytes_out == d.reports[0].bytes_out' \
  '  return c ? c->bytes_out : 0;' \
  '  return c && !c->tls ? c->bytes_out : 0;'

# The report carries the name the client asked for.
plant end-hook-gets-server-name src/conn/conn.c testEnd_hook \
  'Observability.NoSentinelReachesAHookOrCounter' \
  'assert: tests/unit/test_end_hook.cpp: seen.find(secret) == std::string::npos' \
  '  r->listener = c->observer.info.listener_name;' \
  '  r->listener = c->observer.info.listener_name;
  const unsigned char * sni = NULL;
  size_t sni_len = 0;
  if (c->tls && gtls_conn_server_name(c->tls, &sni, &sni_len) == GTLS_OK
      && sni) {
    r->listener = (const char *)sni;
  }'

# The same, for a connection resumed with a pre-shared key only.
plant resumed-hook-gets-server-name src/conn/conn.c testEnd_hook \
  'Observability.NoSentinelReachesAHookOrCounter' \
  'assert: tests/unit/test_end_hook.cpp: seen.find(secret) == std::string::npos' \
  '  r->listener = c->observer.info.listener_name;' \
  '  r->listener = c->observer.info.listener_name;
  const unsigned char * sni = NULL;
  size_t sni_len = 0;
  if (c->tls && gtls_conn_resumed(c->tls)
      && gtls_conn_server_name(c->tls, &sni, &sni_len) == GTLS_OK && sni) {
    r->listener = (const char *)sni;
  }'

# A handshake the deadline ended, counted as one that failed.
plant handshake-timeout-counted-as-failure src/conn/conn.c testEnd_hook \
  'EndHook.CountsAHandshakeThatTimedOut' \
  'assert: tests/unit/test_end_hook.cpp: gnio_counter_read(&d.counts.handshakes_timed_out) == 1u' \
  '    if (reason == GNIO_END_HANDSHAKE_DEADLINE) {' \
  '    if (reason == GNIO_END_COUNT) {'

# What the transport took is not counted.
plant bytes-out-not-counted src/conn/conn.c testEnd_hook \
  'EndHook.CalledOncePerConnection' \
  'assert: tests/unit/test_end_hook.cpp: e.bytes_out == 7u' \
  '    c->bytes_out += *n;
' \
  ''

# A close made inside on_timeout is not reported as a timeout.
plant timeout-close-not-reported src/conn/conn.c testEnd_hook \
  'EndHook.ACloseInsideOnTimeoutIsATimeout' \
  'assert: tests/unit/test_end_hook.cpp: Value of: d.reports[0].timed_out' \
  '  c->in_timer = true;
  c->timer = which;' \
  '  c->in_timer = false;
  c->timer = which;'

# A small write waits for the peer to acknowledge the one before it.
plant small-writes-wait src/server/link.c testDial_loop \
  'DialLoop.BothEndsSendSmallWritesAtOnce' \
  'assert: tests/unit/test_dial_loop.cpp: dialed.no_delay == 1' \
  '  (void)gcu_socket_set_option(link->sock, GCU_SOCKET_OPT_NO_DELAY, 1);' \
  ''

# A server that does not hand its end hook to its connections.
plant server-end-hook-not-passed src/server/link.c testServer \
  'Server.TheEndHookAndTheCountsSeeEachConnection' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { std::lock_guard<std::mutex> lk(seen.m); return seen.reports.size() == 1; })' \
  '  o.hook = s->config.end_hook;' \
  '  memset(&o.hook, 0, sizeof o.hook);'

# The winner leaves the other attempts running.
plant losers-left-open src/dial/dial.c testDial_engine \
  'DialEngine.WinnerCancelsAndClosesEveryOtherAttempt' \
  'assert: tests/unit/test_dial_engine.cpp: ghotiio_net_0_gnio_script_connector_attempt(w.sc, i).canceled_ms == World::START + 505' \
  '  cancel_lookup(d);
  cancel_attempts(d);
  if (result' \
  '  cancel_lookup(d);
  if (result'

# The interleave starts with IPv4.
plant ipv4-first-when-ipv6-answered-first src/dial/dial.c testDial_engine \
  'DialEngine.AaaaFirstStartsWithIpv6' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "2001:db8::1@" "0"' \
  '  int first = family_of(&d->entries[all[0]].destination);' \
  '  int first = V4;'

# Attempts wait for the A answer.
plant wait-for-both-families src/dial/dial.c testDial_engine \
  'DialEngine.AaaaAloneStartsWithoutWaitingForA' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "2001:db8::1@" "0"' \
  '  if (d->by_address || has[V6]) {' \
  '  if (d->by_address || (has[V6] && d->answered[V4])) {'

# Every attempt starts as soon as the floor allows.
plant no-stagger src/dial/dial.c testDial_engine \
  'DialEngine.AttemptsAreStaggeredByTheConnectionAttemptDelay' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "2001:db8::1@" "0"' \
  '  d->next_at = after(now, dialer->timeouts.connection_attempt_delay_ms);' \
  '  d->next_at = now;'

# The deadline is armed anew at each attempt.
plant deadline-reset-per-attempt src/dial/dial.c testDial_engine \
  'DialEngine.DeadlineIsOneForTheWholeDial' \
  'assert: tests/unit/test_dial_engine.cpp: out->report.duration_ms == 600u' \
  '  d->last_start = now;
' \
  '  d->last_start = now;
  d->deadline = after(now, dialer->timeouts.dial_ms);
'

# A dial's own time is read and not used.
plant dial-own-time-ignored src/dial/dial.c testDial_engine \
  'DialEngine.ADialsOwnTimeReplacesTheDialers' \
  'assert: tests/unit/test_dial_engine.cpp: out->report.duration_ms == own != 0 ? own : 700u' \
  '      options->dial_ms ? options->dial_ms : dialer->timeouts.dial_ms);' \
  '      dialer->timeouts.dial_ms);'

# A resolver may dial by name on the dialer it serves.
plant resolver-reentrancy-recursing src/dial/dial.c testDial_engine \
  'Reentrancy.ResolverDialingByNameGetsInvalid' \
  'assert: tests/unit/test_dial_engine.cpp: r.answers == (std::vector<ghotiio_net_0_GNIO_Result>{GNIO_ERR_INVALID, GNIO_ERR_INVALID})' \
  '  if (marked(dialer)) {' \
  '  if (marked(dialer) && !name) {'

# Lookups are started past the cap.
plant lookup-cap-not-enforced src/dial/dial.c testDial_engine \
  'Reentrancy.AsyncRecursionEndsAtTheLookupCap' \
  'assert: tests/unit/test_dial_engine.cpp: r == GNIO_ERR_LIMIT' \
  '      >= dialer->limits.max_dial_lookups) {' \
  '      >= 1000000u) {'

# An A answer that came first starts IPv4 at once.
plant resolution-delay-skipped src/dial/dial.c testDial_engine \
  'DialEngine.AFirstWaitsTheResolutionDelay' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == ""' \
  '  return now >= d->resolution_at;' \
  '  return true;'

# Addresses that come after the attempts began are not added.
plant late-aaaa-dropped src/dial/dial.c testDial_engine \
  'DialEngine.LateAnswerIsSortedIntoTheUntriedList' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "2001:db8::1@" "0 " "192.0.2.1@" "250 2001:db8::2@500 192.0.2.2@750"' \
  '  if (answer->status == GNIO_RESOLVE_OK) {
    for' \
  '  if (answer->status == GNIO_RESOLVE_OK && !d->attempting) {
    for'

# A failed attempt's successor starts within 10 ms of it.
plant stagger-under-10ms src/dial/dial.c testDial_engine \
  'DialEngine.NoAttemptStartsWithinTenMilliseconds' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "2001:db8::1@" "0 2001:db8::2@10 2001:db8::3@20"' \
  '#define MIN_ATTEMPT_GAP_MS 10
' \
  '#define MIN_ATTEMPT_GAP_MS 0
'

# The next attempt waits the whole delay after a failure.
plant failure-waits-full-delay src/dial/dial.c testDial_engine \
  'DialEngine.FailureStartsTheNextAttemptAtOnce' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "2001:db8::1@" "0 2001:db8::2@40"' \
  '        d->next_at = now;
' \
  '        (void)now;
'

# Pending lookups go on after the win.
plant lookups-left-on-win src/dial/dial.c testDial_engine \
  'DialEngine.WinCancelsPendingLookups' \
  'assert: tests/unit/test_dial_engine.cpp: w.resolver().cancels == 1u' \
  '  d->done = true;
  cancel_lookup(d);
' \
  '  d->done = true;
'

# The sources are not asked for.
plant sources-not-asked src/dial/dial.c testDial_engine \
  'DialEngine.TheSourcesDecideTheOrder' \
  'assert: tests/unit/test_dial_engine.cpp: w.attempts() == "192.0.2.1@" "0 " "2001:db8::1@" "250"' \
  '  ask_sources(d);
  gnio_dial_sort' \
  '  gnio_dial_sort'

# An IP literal is looked up.
plant literal-sent-to-resolver src/dial/dial.c testDial_engine \
  'DialName.LiteralSkipsTheResolver' \
  'assert: tests/unit/test_dial_engine.cpp: out->calls == 1' \
  '  if (n.literal) {
    return dial_known' \
  '  if (false) {
    return dial_known'

# A byte at or above 0x80 reaches the resolver.
plant non-ascii-name-looked-up src/dial/dial.c testDial_engine \
  'DialName.NonAsciiNameIsRefusedBeforeAnyLookup' \
  'assert: tests/unit/test_dial_engine.cpp: try_name(w, name) == GNIO_ERR_INVALID' \
  '    if (c <= 0x20 || c >= 0x7f) {' \
  '    if (c <= 0x20 || c == 0x7f) {'

# A name longer than DNS allows is taken.
plant name-length-unchecked src/dial/dial.c testDial_engine \
  'DialName.NameLengthIsBounded' \
  'assert: tests/unit/test_dial_engine.cpp: try_name(w, std::string(254, '\''a'\'')) == GNIO_ERR_INVALID' \
  '#define MAX_NAME GNIO_NAME_MAX
' \
  '#define MAX_NAME (GNIO_NAME_MAX + 1)
'

# A TLS dial by address needs no name.
plant tls-address-no-host src/dial/dial.c testDial_tls \
  'DialAddress.TlsWithoutHostIsRefused' \
  'assert: tests/unit/test_dial_tls.cpp: r == GNIO_ERR_INVALID' \
  '  if (options->tls
      && (!options->tls_host
' \
  '  if (options->tls && options->tls_host
      && (!options->tls_host
'

# The attempt delay has no lower bound.
plant attempt-delay-unbounded src/dial/dial.c testDial_engine \
  'DialerConfig.AttemptDelayIsBounded' \
  'assert: tests/unit/test_dial_engine.cpp: w.create() == GNIO_ERR_INVALID' \
  '      && t->connection_attempt_delay_ms >= MIN_ATTEMPT_DELAY_MS
' \
  ''

# A first family count of 0 is taken.
plant family-count-zero src/dial/dial.c testDial_engine \
  'DialerConfig.FirstFamilyCountIsAtLeastOne' \
  'assert: tests/unit/test_dial_engine.cpp: w.create() == GNIO_ERR_INVALID' \
  '      && l->first_address_family_count && t->dial_ms' \
  '      && t->dial_ms'

# A dialer is destroyed while a canceled attempt is completing.
plant destroy-ignores-remnants src/dial/dial.c testDial_engine \
  'Dialer.DestroyIsRefusedWhileALoserIsClosing' \
  'assert: tests/unit/test_dial_engine.cpp: destroyed == GNIO_ERR_REFUSED' \
  '  size_t outstanding = d->dial_count;
  unlock(d);
  if' \
  '  size_t outstanding = 0;
  for (GNIO_Dial * x = d->dials; x; x = x->next) {
    outstanding += !x->done && !x->canceled;
  }
  unlock(d);
  if'

# A dialer is destroyed from inside the outcome it is telling.
plant destroy-in-outcome src/dial/dial.c testDial_engine \
  'Dialer.DestroyInsideTheOutcomeIsRefused' \
  'assert: tests/unit/test_dial_engine.cpp: destroyed == GNIO_ERR_REFUSED' \
  '  d->options.on_dialed(d->options.user, d, result, conn, &report);
' \
  '  dialer->dial_count--;
  d->options.on_dialed(d->options.user, d, result, conn, &report);
  if (dialer->dial_count != SIZE_MAX) {
    dialer->dial_count++;
  }
'

# A dial is canceled after its outcome.
plant cancel-after-outcome src/dial/dial.c testDial_engine \
  'Dial.CancelAfterTheOutcomeIsInvalid' \
  'assert: tests/unit/test_dial_engine.cpp: canceled == GNIO_ERR_INVALID' \
  '  if (!d || d->done || d->canceled) {' \
  '  if (!d || d->canceled) {'

# A dial canceled from its connection's on_open is told its outcome anyway.
plant cancel-from-on-open-told src/dial/dial.c testDial_engine \
  'Dial.CancelFromOnOpenTellsNothing' \
  'assert: tests/unit/test_dial_engine.cpp: out->calls == 0' \
  '  if (d->canceled) {
    // From one of' \
  '  if (false) {
    // From one of'

# A dial by address that cannot be timed is accepted, and fails at once.
plant untimed-address-dial-accepted src/dial/dial.c testDial_loop \
  'DialLoop.ADialWhoseTimerCannotStartIsRefusedByTheCall' \
  'assert: tests/unit/test_dial_loop.cpp: dialer.dial(c, address("127.0.0.1", 9)) == GNIO_ERR_OOM' \
  '  set_dest(d, dest);
  GCU_Loop_Result armed = arm(d);' \
  '  set_dest(d, dest);
  GCU_Loop_Result armed = GCU_LOOP_OK;
  schedule(d);'

# The same by name.
plant untimed-name-dial-accepted src/dial/dial.c testDial_loop \
  'DialLoop.ADialWhoseTimerCannotStartIsRefusedByTheCall' \
  'assert: tests/unit/test_dial_loop.cpp: dialer.dial(c, "localhost", 9) == GNIO_ERR_OOM' \
  '  d->input = true;
  GCU_Loop_Result armed = arm(d);' \
  '  d->input = true;
  GCU_Loop_Result armed = GCU_LOOP_OK;
  schedule(d);'

# A dial is made on a pressed budget.
plant pressed-budget-not-refused src/dial/dial.c testDial_engine \
  'Dialer.ADialOnAPressedBudgetIsRefused' \
  'assert: tests/unit/test_dial_engine.cpp: ghotiio_net_0_gnio_dial_address(w.dialer, nullptr, &a, 1, &o, nullptr) == GNIO_ERR_REFUSED' \
  '  if (dialer->budget && gnio_budget_pressed(dialer->budget)) {' \
  '  if (dialer->budget && !dialer) {'

# Rule 1 is skipped: an unreachable destination may lead.
plant rule-unusable-ignored src/dial/sort.c testDial_sort \
  'DialSort.AnUnreachableDestinationComesLast' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '      !(b->source.known && !b->source.available));
  if (r) {' \
  '      !(b->source.known && !b->source.available));
  if (r && !a) {'

# Rule 2 is skipped.
plant rule-matching-scope-ignored src/dial/sort.c testDial_sort \
  'DialSort.MatchingScopeComesFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '            == gnio_dial_scope(&b->source.address));
    if (r) {' \
  '            == gnio_dial_scope(&b->source.address));
    if (r && !a) {'

# Rule 3 is skipped.
plant rule-deprecated-ignored src/dial/sort.c testDial_sort \
  'DialSort.ADeprecatedSourceComesLast' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '    r = prefer(!a->source.deprecated, !b->source.deprecated);' \
  '    r = 0;'

# Rule 4 does not put a home address ahead of a care-of one.
plant rule-home-ignored src/dial/sort.c testDial_sort \
  'DialSort.AHomeAddressComesFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({second, first}) == want' \
  '    if (a->source.home && !a->source.care_of && b->source.care_of
        && !b->source.home) {
      return -1;' \
  '    if (a->source.home && !a->source.care_of && b->source.care_of
        && !b->source.home && !a) {
      return -1;'

# Rule 5 is skipped.
plant rule-label-ignored src/dial/sort.c testDial_sort \
  'DialSort.AMatchingLabelComesFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '    r = prefer(sl_a == label_a, sl_b == label_b);' \
  '    r = 0;'

# Rule 6 is skipped: IPv4 may lead native IPv6.
plant precedence-ignored src/dial/sort.c testDial_sort \
  'DialSort.NativeIpv6PrecedesIpv4' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({second, first}) == want' \
  '  if (prec_a != prec_b) {' \
  '  if (prec_a != prec_b && !a) {'

# Teredo is given the native precedence.
plant teredo-preferred src/dial/sort.c testDial_sort \
  'DialSort.TeredoFollowsIpv4' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({first, second}) == want' \
  '  {{0x20, 0x01, 0, 0}, 32, 5, 5},' \
  '  {{0x20, 0x01, 0, 0}, 32, 40, 5},'

# Rule 7 is skipped.
plant rule-native-transport-ignored src/dial/sort.c testDial_sort \
  'DialSort.NativeTransportComesFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({second, first}) == want' \
  '    r = prefer(!a->source.encapsulated, !b->source.encapsulated);' \
  '    r = 0;'

# Rule 8 is skipped.
plant scope-ignored src/dial/sort.c testDial_sort \
  'DialSort.SmallerScopeFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({second, first}) == want' \
  '  if (scope_a != scope_b) {' \
  '  if (scope_a != scope_b && !a) {'

# Rule 9 is skipped.
plant rule-prefix-ignored src/dial/sort.c testDial_sort \
  'DialSort.TheLongestMatchingPrefixComesFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted({second, first}) == want' \
  '  if (sources && a->destination.family == b->destination.family) {' \
  '  if (sources && !a) {'

# Rule 9 counts past the source's subnet.
plant rule-prefix-unbounded src/dial/sort.c testDial_sort \
  'DialSort.TheLongestMatchingPrefixComesFirst' \
  'assert: tests/unit/test_dial_sort.cpp: sorted(alike) == (std::vector<std::string>{"2001:db8:3ffe::1", "2001:db8:1::1"})' \
  '  return (int)(n < limit ? n : limit);' \
  '  return (int)n + (int)(limit - limit);'

# One family's NOT_FOUND ends the lookup.
plant not-found-family-fails-dial src/dial/dial.c testResolver \
  'Resolver.NotFoundForOneFamilyIsAnEmptyAnswer' \
  'assert: tests/unit/test_resolver.cpp: out->result == GNIO_OK' \
  '  if (answer->final) {
    lookup->live = false;' \
  '  if (answer->final || answer->status == GNIO_RESOLVE_NOT_FOUND) {
    lookup->live = false;'

# A canceled attempt closes its socket with its connect in flight.
plant socket-closed-before-completion src/dial/connector.c testDial_loop \
  'DialLoop.LoserSocketClosesOnlyAfterItsCompletion' \
  'assert: tests/unit/test_dial_loop.cpp: seen.pending == 0' \
  '  (void)gcu_loop_cancel(c->loop, &c->op);
}' \
  '  (void)gcu_loop_cancel(c->loop, &c->op);
  c->state->close_socket(c->state->hook_ctx, c->sock, &c->op);
  c->sock = NULL;
}'

# The system resolver asks for IPv4 first.
plant system-resolver-a-first src/dial/resolver_system.c testResolver \
  'Resolver.SystemStartsAaaaBeforeA' \
  'assert: tests/unit/test_resolver.cpp: asked.families == (std::vector<ghotiio_cutil_0_GCU_Socket_Family>{ghotiio_cutil_0_GCU_SOCKET_IPV6, ghotiio_cutil_0_GCU_SOCKET_IPV4})' \
  '  GCU_Socket_Family families[2] = {GCU_SOCKET_IPV6, GCU_SOCKET_IPV4};' \
  '  GCU_Socket_Family families[2] = {GCU_SOCKET_IPV4, GCU_SOCKET_IPV6};'

# Destroying a dialed connection only closes it.
plant dialed-connection-never-freed src/conn/conn.c testDial_loop \
  'DialLoop.AServerWaitsForADialerThatHoldsItsBudget' \
  'assert: tests/unit/test_dial_loop.cpp: Value of: loop.until( [&] { return ghotiio_net_0_gnio_server_destroy(other, nullptr) == GNIO_OK; })' \
  '  if (c->driven && !c->driver.caller_owns) {' \
  '  if (c->driven) {'

# The request for a post-handshake authentication reaches tls.
plant net-pha-passthrough-dropped src/conn/conn.c testTls_pha \
  'TlsPha.TheRequestIsTlssOwnAnswer' \
  'assert: tests/unit/test_tls_pha.cpp: p.status() == GTLS_CLIENT_AUTH_PENDING' \
  '  GTLS_Result r = gtls_conn_request_client_auth(c->tls, mode);' \
  '  GTLS_Result r = GTLS_OK; (void)mode;'

# A suspension begun after the handshake is a connected connection's: the
# peer's end of stream is not the handshake's close.
plant net-eof-ends-connected src/conn/conn.c testTls_pha \
  'TlsPha.ASuspensionAfterTheHandshakeLeavesTheConnectionConnected' \
  'assert: tests/unit/test_tls_pha.cpp: p.r.end_reason == GNIO_END_TLS_TRUNCATED' \
  '  if (hs_suspended(c) || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);' \
  '  if (c->suspended || !c->tls_ready) {
    end_conn(c, GNIO_END_CLOSED);'

# The protocol is told the outcome of a post-handshake authentication.
plant net-pha-no-notify src/conn/conn.c testTls_pha \
  'TlsPha.TheOutcomeIsToldOnceAfterTheAnswer' \
  'assert: tests/unit/test_tls_pha.cpp: p.r.told.size() == 1u' \
  '  if (c->h.on_tls_client_auth) {
    c->h.on_tls_client_auth(c, c->ctx, st);
  }' \
  '  (void)c->h.on_tls_client_auth;'

# While a request is outstanding and the protocol has paused reading, the
# plaintext in front of the client's answer is moved out of tls's way.
plant net-pha-reads-paused src/conn/conn.c testTls_pha \
  'TlsPha.TheAnswerBehindPipelinedDataIsReachedWhilePaused' \
  'assert: tests/unit/test_tls_pha.cpp: p.r.told.size() == 1u' \
  '      && c->held < c->hold_cap) {' \
  '      && c->held < c->hold_cap && false) {'

# A request taken before the handshake has completed.
plant net-pha-before-ready src/conn/conn.c testTls_pha \
  'TlsPha.ARequestIsRefusedBeforeTheHandshakeHasCompleted' \
  'assert: tests/unit/test_tls_pha.cpp: ghotiio_net_0_gnio_conn_tls_request_client_auth(p.n.conn, GTLS_CLIENT_AUTH_REQUEST, &res) == GNIO_ERR_INVALID' \
  '  if (!c || !result || !c->started || c->ended || !c->tls || !c->tls_ready
      || c->tls_failed || c->lingering) {' \
  '  if (!c || !result || !c->started || c->ended || !c->tls
      || c->tls_failed || c->lingering) {'

# A request taken on a connection that is closing.
plant net-pha-while-closing src/conn/conn.c testTls_pha \
  'TlsPha.ARequestIsRefusedOnAConnectionThatIsClosing' \
  'assert: tests/unit/test_tls_pha.cpp: ghotiio_net_0_gnio_conn_tls_request_client_auth(p.n.conn, GTLS_CLIENT_AUTH_REQUEST, &res) == GNIO_ERR_INVALID' \
  '      || c->tls_failed || c->lingering) {' \
  '      || c->tls_failed) {'

# A staged close that still reads the answer to a request and tells the
# protocol, which has closed.
plant net-pha-staged-close-tells src/conn/conn.c testTls_pha \
  'TlsPha.AStagedCloseWithARequestPendingEndsInTheOrdinaryWayAndTellsNothing' \
  'assert: tests/unit/test_tls_pha.cpp: p.r.end_reason == GNIO_END_CLOSED' \
  '  bool discarding = c->lingering && c->tls_ready && !hs_suspended(c);' \
  '  bool discarding = false;'

# The handshake's deadline applied to a suspension after the handshake.
plant net-pha-deadline-applies src/conn/conn.c testTls_pha \
  'TlsPha.TheHandshakeDeadlineDoesNotApplyToASuspensionAfterIt' \
  'assert: tests/unit/test_tls_pha.cpp: Value of: p.r.ended' \
  '  if (c->tls && !c->tls_ready && !c->hs_armed_now && now >= c->hs_deadline) {' \
  '  if (c->tls && (!c->tls_ready || c->suspended) && !c->hs_armed_now
      && now >= c->hs_deadline) {' \
  '  c->hs_deadline = GNIO_NEVER;
  if (c->hs_counted) {' \
  '  if (c->hs_counted) {'

# The outcome told after the plaintext the protocol held back.
plant net-pha-outcome-after-data src/conn/conn.c testTls_pha \
  'TlsPha.TheOutcomeIsToldBeforeWhatWasHeldBehindTheAnswer' \
  'assert: tests/unit/test_tls_pha.cpp: p.r.told.size() == 1u' \
  '    if (c->pha_pending) {
      GTLS_ClientAuthStatus st = pha_notify(c);' \
  '    if (c->pha_pending && c->held == 0) {
      GTLS_ClientAuthStatus st = pha_notify(c);'

# The pause's drain allowed eight times the holding bound.
plant net-pha-hold-unbounded src/conn/conn.c testTls_pha \
  'TlsPha.WhatIsKeptWhilePausedIsBounded' \
  'assert: tests/unit/test_tls_pha.cpp: ghotiio_net_0_gnio_conn_held(p.n.conn) == p.n.limits.hold_bytes' \
  '      && c->held < c->hold_cap) {' \
  '      && c->held < 8 * c->hold_cap) {' \
  '    size_t room = c->hold_cap - c->held;
    if (room > c->phold_cap - c->held) {
      room = c->phold_cap - c->held;
    }' \
  '    if (c->held == c->phold_cap && !phold_grow(c)) {
      end_conn(c, GNIO_END_OOM);
      return true;
    }
    size_t room = c->phold_cap - c->held;'

# TLS early data. Behind the ordinary bytes: read out of tls only once nothing
# else moves.
plant early-net-after-data src/conn/conn.c testTls_early \
  'TlsEarly.APauseHoldsThemAndTheyComeFirstWhenReadingResumes' \
  'assert: tests/unit/test_tls_early.cpp: t.r.first("data") == 1 + t.r.pieces.size()' \
  '    if (tls_early(c)) {
      continue;
    }
' \
  '' \
  'if (c->tls ? tls_in(c) : (c->may_read && read_once(c))) {' \
  'if (c->tls ? (tls_in(c) || tls_early(c)) : (c->may_read && read_once(c))) {'

# The member set, and the bytes of the handshake go the ordinary way.
plant early-net-ordinary-path src/conn/conn.c testTls_early \
  'TlsEarly.TheMemberTakesThemBeforeOnOpenAndOrdinaryBytesFollow' \
  'assert: tests/unit/test_tls_early.cpp: t.r.early == early' \
  '  if (c->h.on_early_data) {
    c->h.on_early_data' \
  '  if (c->h.on_early_data && c->tls_ready) {
    c->h.on_early_data'

# Without the member, delivered before the handshake has finished.
plant early-net-default-early src/conn/conn.c testTls_early \
  'TlsEarly.WithoutTheMemberTheyComeThroughOnDataAfterOnOpen' \
  'assert: tests/unit/test_tls_early.cpp: t.r.first("open") == 0u' \
  '
      || (!c->h.on_early_data && !c->tls_ready)' \
  ''

# One piece delivered, and ordinary data read while more early bytes wait.
plant early-net-read-before-drain src/conn/conn.c testTls_early \
  'TlsEarly.APauseHoldsThemAndTheyComeFirstWhenReadingResumes' \
  'assert: tests/unit/test_tls_early.cpp: t.r.first("data") == 1 + t.r.pieces.size()' \
  '    c->h.on_data(c, c->ctx, c->pbuf, n);
  }
  return true;
}' \
  '    c->h.on_data(c, c->ctx, c->pbuf, n);
  }
  return gtls_conn_early_pending(c->tls) == 0;
}'

plant early-net-uncounted src/conn/conn.c testTls_early \
  'TlsEarly.TheReadRateCountsThemOnce' \
  'assert: tests/unit/test_tls_early.cpp: Value of: t.r.ended' \
  '  tracker_bytes(&c->rd, now_ms(c), n);
  if (c->h.on_early_data) {' \
  '  if (c->h.on_early_data) {'
plant early-net-doublecount src/conn/conn.c testTls_early \
  'TlsEarly.TheReadRateCountsThemOnce' \
  'assert: tests/unit/test_tls_early.cpp: Value of: t.r.ended' \
  '  tracker_bytes(&c->rd, now_ms(c), n);
  if (c->h.on_early_data) {' \
  '  tracker_bytes(&c->rd, now_ms(c), n);
  tracker_bytes(&c->rd, now_ms(c), n);
  if (c->h.on_early_data) {'

# Every piece handed over at once, whatever the protocol did inside one.
plant early-net-after-end src/conn/conn.c testTls_early \
  'TlsEarly.AConnectionClosedInsideTheCallGetsNoFurtherOne' \
  'assert: tests/unit/test_tls_early.cpp: t.r.pieces.size() == 1u' \
  '    c->h.on_early_data(c, c->ctx, c->pbuf, n);' \
  '    do {
      c->h.on_early_data(c, c->ctx, c->pbuf, n);
    } while (gtls_conn_read_early(c->tls, c->pbuf, c->hold_cap, &n) == GTLS_OK
        && n > 0);'

# Unread early bytes forgotten, where the connection counts what it holds.
plant early-net-held src/conn/conn.c testTls_early \
  'TlsEarly.APauseHoldsThemAndTheyComeFirstWhenReadingResumes' \
  'assert: tests/unit/test_tls_early.cpp: ghotiio_net_0_gnio_conn_held(t.n.conn) == early.size()' \
  'return c && !c->ended ? c->held + early_unread(c) : 0;' \
  'return c && !c->ended ? c->held : 0;'
plant early-net-hangup-held src/conn/conn.c testTls_early \
  'TlsEarly.APeerThatGoesWhilePausedIsReportedWithThemHeld' \
  'assert: tests/unit/test_tls_early.cpp: t.r.count("hangup:40") == 1u' \
  'c->h.on_hangup(c, c->ctx, c->held + early_unread(c));' \
  'c->h.on_hangup(c, c->ctx, c->held);'
plant early-net-orderly src/conn/conn.c testTls_early \
  'TlsEarly.AClosedConnectionWithEarlyBytesUnreadIsNotOrderly' \
  'assert: tests/unit/test_tls_early.cpp: ghotiio_net_0_gnio_script_closed_abortively(t.n.script) == unread' \
  '      && early_unread(c) == 0 && reason' \
  '      && reason'
plant early-net-truncated src/conn/conn.c testTls_early \
  'TlsEarly.APeerThatGoesWhilePausedIsReportedWithThemHeld' \
  'assert: tests/unit/test_tls_early.cpp: Value of: t.r.ended' \
  '    if (c->truncated && c->held == 0 && early_unread(c) == 0
' \
  '    if (c->truncated && c->held == 0
'

# A staged close: what it discards is counted, not delivered, and not a
# reason to abort.
plant early-net-linger-uncounted src/conn/conn.c testTls_early \
  'TlsEarly.AStagedCloseDiscardsThemAgainstItsBound' \
  'assert: tests/unit/test_tls_early.cpp: Value of: t.r.ended' \
  'c->linger_seen = sat_add(c->held, c->tls ? gtls_conn_early_pending(c->tls) : 0);' \
  'c->linger_seen = c->held;'
plant early-net-linger-delivers src/conn/conn.c testTls_early \
  'TlsEarly.AStagedCloseDiscardsThemAgainstItsBound' \
  'assert: tests/unit/test_tls_early.cpp: Value of: t.r.early.empty()' \
  '!c->tls || c->paused || c->lingering || c->tls_failed' \
  '!c->tls || c->paused || c->tls_failed'
plant early-net-linger-abortive src/conn/conn.c testTls_early \
  'TlsEarly.AStagedCloseDiscardsThemAgainstItsBound' \
  'assert: tests/unit/test_tls_early.cpp: Value of: ghotiio_net_0_gnio_script_closed_abortively(t.n.script)' \
  'return c->tls && !c->lingering ? gtls_conn_early_pending(c->tls) : 0;' \
  'return c->tls ? gtls_conn_early_pending(c->tls) : 0;'

# Early bytes were sent ahead of the ordinary ones already held.
plant early-net-held-first src/conn/conn.c testTls_early \
  'TlsEarly.BytesHeldAtThePeersCloseStillFollowTheEarlyOnes' \
  'assert: tests/unit/test_tls_early.cpp: Expected: (t.r.first("early")) < (t.r.first("data"))' \
  '    if (tls_early(c)) {
      continue;
    }
' \
  '' \
  '      c->h.on_data(c, c->ctx, c->tls ? c->phold : c->hold, n);
      continue;
    }
' \
  '      c->h.on_data(c, c->ctx, c->tls ? c->phold : c->hold, n);
      continue;
    }
    if (tls_early(c)) {
      continue;
    }
'

# The member waits for the handshake on an upgraded connection.
plant early-net-upgrade-waits src/conn/conn.c testTls_early \
  'TlsEarly.AnUpgradeHandsThemOverBeforeTlsReady' \
  'assert: tests/unit/test_tls_early.cpp: r.early == early' \
  '(!c->h.on_early_data && !c->tls_ready)' \
  '((!c->h.on_early_data || !c->tls_implicit) && !c->tls_ready)'

plant early-net-status-accepted src/conn/conn.c testTls_early \
  'TlsEarly.ARefusedOfferIsReportedAsRejected' \
  'assert: tests/unit/test_tls_early.cpp: st == GTLS_EARLY_REJECTED' \
  'return c && c->tls ? gtls_conn_early_status(c->tls, out_status)' \
  'return c && c->tls ? (*out_status = GTLS_EARLY_ACCEPTED, GTLS_OK)'

plant early-net-held-after-end src/conn/conn.c testTls_early \
  'TlsEarly.AnEndedConnectionHoldsNoneOfThem' \
  'assert: tests/unit/test_tls_early.cpp: held_at_end == 0u' \
  'return c && !c->ended ? c->held + early_unread(c) : 0;' \
  'return c ? c->held + early_unread(c) : 0;'

# Unread early bytes turn a cut handshake's FIN into a reset.
plant early-net-cut-abortive src/conn/conn.c testTls_early \
  'TlsEarly.AHandshakeCutShortClosesWithAFinWithThemUnread' \
  'assert: tests/unit/test_tls_early.cpp: Value of: ghotiio_net_0_gnio_script_closed_abortively(t.n.script)' \
  'if (handshake_cut && c->raw_len == 0) {' \
  'if (handshake_cut && c->raw_len == 0 && early_unread(c) == 0) {'

# What the system holds unsent is not bounded: a client that does not read
# leaves megabytes there, which no budget counts.
plant unsent-unbounded src/server/link.c testServer \
  'ServerUnsent.WhatTheSystemHoldsForAStoppedReaderIsBounded' \
  'assert: tests/unit/test_server.cpp: Expected: (one.unsent) <= (bound + SEGMENT)' \
  '  link_transport(link, &t);
  bound_unsent(link);' \
  '  link_transport(link, &t);'

# The same for a dialed connection.
plant unsent-unbounded-dialed src/server/link.c testDial_loop \
  'DialLoop.BothEndsBoundWhatTheSystemHoldsUnsent' \
  'assert: tests/unit/test_dial_loop.cpp: static_cast<uint64_t>(dialed.most_unsent) == row.want' \
  '  link->max_unsent_bytes = limits->max_unsent_bytes;
  bound_unsent(link);' \
  ''

# A zeroed bound is taken for none.
plant unsent-zero-is-none src/server/link.c testServer \
  'ServerUnsent.WhatTheSystemHoldsForAStoppedReaderIsBounded' \
  'assert: tests/unit/test_server.cpp: Expected: (one.unsent) <= (bound + SEGMENT)' \
  '    most = defaults.max_unsent_bytes;' \
  '    return;'

# A changed bound is not a new connection's.
plant unsent-change-ignored src/server/server.c testServer \
  'ServerUnsent.AChangedBoundIsANewConnections' \
  'assert: tests/unit/test_server.cpp: Expected: (one.unsent) <= (16 * 1024 + SEGMENT)' \
  '  st.max_unsent_bytes = s->limits.max_unsent_bytes;' \
  '  st.max_unsent_bytes = s->config.limits.max_unsent_bytes;'

# What the system holds unread is not looked at after a read: a buffer grows
# with its reader's speed, and a pause leaves it to the peer to fill.
plant unread-unbounded src/server/link.c testServer \
  'ServerUnread.WhatTheSystemHoldsForAPausedUploadIsBounded' \
  'assert: tests/unit/test_server.cpp: Value of: one.settled() || one.size() <= bound / 2' \
  '    bound_unread(link);
    link->rx_len' \
  '    link->rx_len'

# Keeping the receive buffer's size lets go of the send buffer's.
plant unread-foreign-lock-cleared src/server/link.c testServer \
  'ServerUnread.TheSendBuffersOwnSizeIsNotLetGo' \
  'assert: tests/unit/test_server.cpp: option(72) == want_locks' \
  '  which = keep ? which | SOCK_RCVBUF_LOCK : which & ~SOCK_RCVBUF_LOCK;' \
  '  which = keep ? SOCK_RCVBUF_LOCK : 0;'

# An adopted listener's own size is let go once a connection was paused.
plant unread-own-size-taken src/server/link.c testServer \
  'ServerUnread.AnAdoptedListenersOwnSizesAreKept' \
  'assert: tests/unit/test_server.cpp: option(72) == want_locks' \
  '  if (receive_buffer_kept((int)gcu_socket_native(link->sock))) {' \
  '  if (receive_buffer_kept((int)gcu_socket_native(link->sock)) && !link) {'

# The socket stays open while a close is on its way, as the failure is told.
plant listener-fails-open src/server/server.c testServer \
  'ListenerClose.ClosedInsideTheEventOfAPauseThatFails' \
  'assert: tests/unit/test_server.cpp: connected.load() == 0' \
  '  if (l->sock) {
    (void)gcu_socket_close(l->sock);' \
  '  if (l->sock && !l->close_posted) {
    (void)gcu_socket_close(l->sock);'

# A second close of a listener is taken, and its record posted twice.
plant listener-closed-twice src/server/server.c testServer \
  'ListenerClose.ASecondCallIsRefused' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_listener_close(l) == GNIO_ERR_REFUSED' \
  '  if (l->given_back) {
    unlock(s); // a second' \
  '  if (false) {
    unlock(s); // a second'

# A close that did not reach the loop is taken for one that did.
plant listener-close-lost src/server/server.c testServer \
  'ListenerClose.OneThatCannotBeAskedForIsReported' \
  'assert: tests/unit/test_server.cpp: ghotiio_net_0_gnio_listener_close(l) == GNIO_ERR_IO' \
  '    if (r == GCU_LOOP_ERR_OS) {' \
  '    if (false) {'

# A listener that closes is told of though its close is still on its way.
plant listener-close-told-early src/server/server.c testServer \
  'ListenerClose.ClosedInsideTheEventOfAPauseThatFails' \
  'assert: tests/unit/test_server.cpp: closes.load() == 0' \
  '  if (l->close_posted) {
    unlock(s); // close_done() is on its way, and comes here' \
  '  if (false) {
    unlock(s);'

# The close is told of before the socket closes.
plant listener-close-told-open src/server/server.c testServer \
  'ListenerClose.ItsAddressIsFreeAtTheEvent' \
  'assert: tests/unit/test_server.cpp: connected.load() == 0' \
  '  GNIO_Listener * l = ud;
  lock(l->server);
  l->close_posted = false;' \
  '  GNIO_Listener * l = ud;
  event(l->server, GNIO_SERVER_EVENT_LISTENER_CLOSED, l, 0, 0);
  lock(l->server);
  l->close_posted = false;' \
  '  bool told = l->given_back;' \
  '  bool told = false;'

# A size near the bound is taken for settled and the system goes on.
plant unread-size-not-kept src/server/link.c testServer \
  'ServerUnread.ASizeNearTheBoundIsKept' \
  'assert: tests/unit/test_server.cpp: Value of: one.settled()' \
  '  return setsockopt(fd, SOL_SOCKET, SO_BUF_LOCK, &which, sizeof which) == 0;' \
  '  (void)fd;
  (void)which;
  return true;'

# The size of a buffer that nobody reads is left to the system.
plant unread-stopped-not-kept src/server/link.c testServer \
  'ServerUnread.TheSizeIsKeptWhileNothingReads' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return one.settled(); })' \
  '      unread_stopped(link);' \
  ''

# It is still kept once the connection reads again.
plant unread-kept-for-good src/server/link.c testServer \
  'ServerUnread.TheSizeIsKeptWhileNothingReads' \
  'assert: tests/unit/test_server.cpp: Value of: one.settled()' \
  '  if (link->unread_kept) {' \
  '  if (false) {'

# A zeroed bound is taken for none.
plant unread-zero-is-none src/server/link.c testServer \
  'ServerUnread.WhatTheSystemHoldsForAPausedUploadIsBounded' \
  'assert: tests/unit/test_server.cpp: Value of: one.settled() || one.size() <= bound / 2' \
  '    link->max_unread_bytes = defaults.max_unread_bytes;' \
  '    return;'

# A bound under the size a buffer starts with waits for a first read.
plant unread-start-unbounded src/server/link.c testServer \
  'ServerUnread.ASmallBoundHoldsFromTheStart' \
  'assert: tests/unit/test_server.cpp: one.size() == 48 * 1024u' \
  '    link->max_unread_bytes = 0;
  }
  bound_unread(link);' \
  '    link->max_unread_bytes = 0;
  }'

# A dialed connection is given no bound.
plant unread-unbounded-dialed src/server/link.c testDial_loop \
  'DialLoop.ADialedConnectionBoundsWhatTheSystemHoldsUnread' \
  'assert: tests/unit/test_dial_loop.cpp: sockets_at(port, true).most_unread == 48 * 1024' \
  '  link->max_unread_bytes = limits->max_unread_bytes;' \
  ''

# A TLS failure closes the socket at once, as every other end does.
plant tls-failure-closes-at-once src/server/link.c testServer \
  'ServerTlsFailure.APeerWithOctetsInFlightReadsWhy' \
  'assert: tests/unit/test_server.cpp: g == Got::DATA' \
  '  link->tell = true;
  return true;' \
  '  return false;'

# What tls had not yet handed over is forgotten, the alert with it.
plant tls-failure-rest-dropped src/server/link.c testServer \
  'ServerTlsFailure.APeerWithOctetsInFlightReadsWhy' \
  'assert: tests/unit/test_server.cpp: g == Got::DATA' \
  '    link->rest_len = len;
' \
  ''

# A peer that does not close is waited for without end.
plant tls-failure-told-for-good src/server/link.c testServer \
  'ServerTlsFailure.TellingIsBoundedInTime' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return open() == n; }, 10000ms)' \
  '  if (now >= link->tell_until || gnio_budget' \
  '  if (gnio_budget'

# One that goes on sending is read for the whole time.
plant tls-failure-reads-on src/server/link.c testServer \
  'ServerTlsFailure.TellingIsBoundedInOctets' \
  'assert: tests/unit/test_server.cpp: Expected: (s.until_open(0, 0)) < (1500ms)' \
  '  if (link->discarded > link->tell_most) {' \
  '  if (false) {'

# It keeps its place in a server that has run short.
plant tls-failure-keeps-pressed-memory src/server/link.c testServer \
  'ServerTlsFailure.TellingGivesWayToAPressedBudget' \
  'assert: tests/unit/test_server.cpp: Expected: (s.until_open(0, 0)) < (1500ms)' \
  '  if (now >= link->tell_until || gnio_budget_pressed(link->budget)) {' \
  '  if (now >= link->tell_until) {'

plant tls-failure-keeps-its-address-out src/server/server.c testServer \
  'ServerTlsFailure.ABrokenClientKeepsNoOtherOfItsAddressOut' \
  'assert: tests/unit/test_server.cpp: refused_by_a_cap(s.f.s) == 0u' \
  '    if (have - lingering >= limit) {' \
  '    if (have + 0 * lingering >= limit) {'

plant tls-failure-fills-the-server src/server/server.c testServer \
  'ServerTlsFailure.ABrokenClientDoesNotFillTheServer' \
  'assert: tests/unit/test_server.cpp: refused_by_a_cap(s.f.s) == 0u' \
  '  return open - s->lingering >= s->limits.max_connections;' \
  '  return open >= s->limits.max_connections;'

plant tls-failure-presses-the-budget src/memory/budget.c testBudget \
  'Budget.WhatLingersDoesNotPressIt' \
  'assert: tests/unit/test_budget.cpp: Value of: ghotiio_net_0_gnio_budget_pressed(b)' \
  '  held = held > lingering ? held - lingering : 0;' \
  '  (void)lingering;'

plant tls-failure-evicted-not-closed src/server/server.c testServer \
  'ServerTlsFailure.ANewConnectionTakesItsPlace' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return links_of(s.f.s) == 1; }, 1000ms)' \
  '  p->told = !p->loop->gone
      && gcu_loop_post(p->loop->gcu, &p->op) == GCU_LOOP_OK;' \
  '  p->told = false;'

plant tls-failure-memory-unbounded src/memory/budget.c testServer \
  'ServerTlsFailure.TellingIsBoundedInMemory' \
  'assert: tests/unit/test_server.cpp: Expected: (most) <= (17u)' \
  '    if (bytes > most || now > most - bytes) {' \
  '    if (bytes > most) {'

plant tls-failure-number-unbounded src/server/server.c testServer \
  'ServerTlsFailure.TellingIsBoundedInNumber' \
  'assert: tests/unit/test_server.cpp: stats_of(f.s).connections == uint64_t{256}' \
  '  if (s->lingering >= GNIO_LINGER_MOST) {' \
  '  if (false) {'

plant tls-failure-outlasts-a-stop src/server/link.c testServer \
  'ServerTlsFailure.AStopCutsTellingShort' \
  'assert: tests/unit/test_server.cpp: Expected: (s.until_open(0, 0)) < (1500ms)' \
  '  } else if (link->phase == PHASE_TELLING) {
    link_close(link, !link->fin);
  }
' \
  '  }
'

# One begins while the server stops.
plant tls-failure-told-while-stopping src/server/link.c testServer \
  'ServerTlsFailure.AStoppingServerTellsNoOne' \
  'assert: tests/unit/test_server.cpp: Expected: (s.until_open(0, 0)) < (1500ms)' \
  '      || (link->server && link->loop->stopping)
' \
  ''

# A dialed one does not see that its budget is pressed.
plant tls-failure-dialed-unbudgeted src/server/link.c testServer \
  'DialedTlsFailure.TellingGivesWayToAPressedBudget' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return ghotiio_net_0_gnio_budget_in_use(d.budget) == 0; }, 1200ms)' \
  '  link->budget = budget;
' \
  '  (void)budget;
'

# A peer that sent the alert itself is told as well.
plant tls-failure-told-to-who-said-it src/conn/conn.c testServer \
  'ServerTlsFailure.APeerThatFailedTlsItselfIsToldNothing' \
  'assert: tests/unit/test_server.cpp: Expected: (s.until_open(0, 0)) < (1500ms)' \
  '  if (gtls_conn_alert(c->tls) != GTLS_ALERT_NONE && c->raw_len == 0' \
  '  if (c->raw_len == 0'

# Only an accepted connection's peer is told.
plant tls-failure-dialed-not-told src/server/link.c testServer \
  'DialedTlsFailure.APeerWithOctetsInFlightReadsWhy' \
  'assert: tests/unit/test_server.cpp: read_until_failed(d.conn, d.peer, &d.plain) == Got::DATA' \
  '  d.caller_owns = true;
  d.tell_failure = tell_failure;
' \
  '  d.caller_owns = true;
'

# A changed bound is not a new connection's.
plant unread-change-ignored src/server/server.c testServer \
  'ServerUnread.AChangedBoundIsANewConnections' \
  'assert: tests/unit/test_server.cpp: one.size() == 48 * 1024u' \
  '  st.max_unread_bytes = s->limits.max_unread_bytes;' \
  '  st.max_unread_bytes = s->config.limits.max_unread_bytes;'

# A listener asked to close goes on accepting.
plant listener-close-not-posted src/server/server.c testServer \
  'ListenerClose.ItsConnectionsGoOnAndSoDoTheOtherListeners' \
  'assert: tests/unit/test_server.cpp: Value of: told_closed(f)' \
  '        : s->close_post(l->loop->gcu, &l->close_op);' \
  '        : GCU_LOOP_ERR_STATE;'

# A connection accepted as its listener closes is reset.
plant listener-close-resets-an-accept src/server/server.c testServer \
  'ListenerClose.AnAcceptThatBeatTheCloseIsServed' \
  'assert: tests/unit/test_server.cpp: c.read_exactly(got, text.size()) == Got::DATA' \
  '    // Taken before a close reached the accept: a connection like any other,
' \
  '    if (l->closing) {
      gnio_server_reset_socket(r->accepted);
      listener_maybe_close(l);
      return;
    }
    // Taken before a close reached the accept: a connection like any other,
'

# A listener given back stays until the server is destroyed.
plant listener-close-kept src/server/server.c testServer \
  'ListenerClose.TheAddressCanBeListenedOnAgainAndNothingAccumulates' \
  'assert: tests/unit/test_server.cpp: Value of: eventually([&] { return listeners_of(f.s) == 2; })' \
  '  l->finished = true;
  if (l->given_back) {
    listener_forget(l);
  }' \
  '  l->finished = true;'

# One given back after it had closed is not reported.
plant listener-close-late-not-told src/server/server.c testServer \
  'ListenerClose.FromInsideOnClosedAndAfterAFailure' \
  'assert: tests/unit/test_server.cpp: events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED) == 2u' \
  '  // the event, which names it.
  event(s, GNIO_SERVER_EVENT_LISTENER_CLOSED, l, 0, 0);' \
  '  // the event, which names it.'

# One that closes after it was given back is never reported.
plant listener-close-not-told src/server/server.c testServer \
  'ListenerClose.ItsLoopIsDestroyedFirst' \
  'assert: tests/unit/test_server.cpp: events_of(f, GNIO_SERVER_EVENT_LISTENER_CLOSED) == 1u' \
  '  bool told = l->given_back;' \
  '  bool told = false;'

# An address with no length is read as one host.
plant prefix-length-guessed src/address/address.c testPrefix \
  'Prefix.RefusesALengthThatIsMissingOrNotOne' \
  'assert: tests/unit/test_prefix.cpp: read(text) == REFUSED' \
  '    return GNIO_ERR_FORMAT; // one address, or a network whose length is lost?' \
  '    char host[64];
    if (length > 48) {
      return GNIO_ERR_FORMAT;
    }
    memcpy(host, text, length);
    memcpy(host + length, memchr(text, 58, length) ? "/128" : "/32", 5);
    return gnio_prefix_parse(host, length + strlen(host + length), out_prefix);'

# Bits beyond the length are dropped without a word.
plant prefix-host-bits-dropped src/address/address.c testPrefix \
  'Prefix.RefusesBitsBeyondTheLength' \
  'assert: tests/unit/test_prefix.cpp: read(text) == REFUSED' \
  '      || !rest_is_zero(bytes, (unsigned)bits, width)
' \
  '      || (false && !rest_is_zero(bytes, (unsigned)bits, width))
'

# A number with a leading zero is read as decimal.
plant prefix-leading-zero src/address/address.c testPrefix \
  'Prefix.RefusesALeadingZero' \
  'assert: tests/unit/test_prefix.cpp: read(text) == REFUSED' \
  '  if (n == 0 || n > max_digits || (n > 1 && s[0] == '"'0'"')) {' \
  '  if (n == 0 || n > max_digits) {'

# An IPv4 prefix spelled as IPv6 is taken, and matches no IPv4 client.
plant prefix-mapped-taken src/address/address.c testPrefix \
  'Prefix.RefusesAnIpv4PrefixInAnIpv6Spelling' \
  'assert: tests/unit/test_prefix.cpp: read(text) == REFUSED' \
  '(!v4 && bits >= 96 && memcmp' \
  '(false && bits >= 96 && memcmp'

# 172.16.0.0/12 is taken for 172.0.0.0/11.
plant address-private-172 src/address/special.inc testAddress \
  'AddressClass.EveryClassOfIpv4' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '{{172, 16}, 12, GNIO_ADDRESS_PRIVATE}' \
  '{{172, 0}, 11, GNIO_ADDRESS_PRIVATE}'

# Only 0.0.0.0 is unspecified, not its network.
plant address-unspecified-slash-8 src/address/special.inc testAddress \
  'AddressClass.EveryClassOfIpv4' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '  {{0}, 8, GNIO_ADDRESS_UNSPECIFIED},' \
  '  {{0}, 32, GNIO_ADDRESS_UNSPECIFIED},'

# The commonest metadata address is not named.
plant address-metadata-unnamed src/address/special.inc testAddress \
  'AddressClass.ACloudMetadataAddressIsNeitherLinkLocalNorPrivate' \
  'assert: tests/unit/test_address.cpp: class_of(text) == M' \
  '{{169, 254, 169, 254}, 32,' \
  '{{169, 254, 169, 1}, 32,'

# Allowing link-local addresses allows the metadata service.
plant address-metadata-is-link-local src/address/class.c testAddress \
  'AddressClass.ACloudMetadataAddressIsNeitherLinkLocalNorPrivate' \
  'assert: tests/unit/test_address.cpp: Value of: ghotiio_net_0_gnio_address_allowed(&rule, &metadata)' \
  '  return (gnio_address_classify(address) & ~allow) == 0;' \
  '  unsigned c = gnio_address_classify(address);
  if (c == GNIO_ADDRESS_METADATA) {
    c = GNIO_ADDRESS_LINK_LOCAL;
  }
  return (c & ~allow) == 0;'

# fe80::/10 is taken for fe80::/9.
plant address-v6-link-local-wide src/address/special.inc testAddress \
  'AddressClass.EveryClassOfIpv6' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '  {{0xfe, 0x80}, 10, GNIO_ADDRESS_LINK_LOCAL},' \
  '  {{0xfe, 0x80}, 9, GNIO_ADDRESS_LINK_LOCAL},'

# A block narrower than a whole number of octets is matched by its octets alone.
plant address-prefix-rest-ignored src/address/class.c testAddress \
  'AddressClass.EveryClassOfIpv6' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '      (rest == 0 || ((a[whole] ^ block->prefix[whole]) >> (8 - rest)) == 0);' \
  '      rest < 8;'

# The segment-routing block is public.
plant address-srv6-public src/address/special.inc testAddress \
  'AddressClass.EveryClassOfIpv6' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '{{0x5f, 0x00}, 16, GNIO_ADDRESS_RESERVED}' \
  '{{0x5f, 0x00}, 16, 0}'

# What of 2001::/23 nobody was assigned is public.
plant address-protocol-block-public src/address/special.inc testAddress \
  'AddressClass.EveryClassOfIpv6' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '{{0x20, 0x01, 0x00}, 23, GNIO_ADDRESS_RESERVED}' \
  '{{0x20, 0x01, 0x00}, 23, 0}'

# The widest block that holds an address decides, not the narrowest.
plant address-widest-block-decides src/address/class.c testAddress \
  'AddressClass.EveryClassOfIpv6' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '  for (size_t i = 0; i < count; i++) {
    if (has_prefix(a, &blocks[i])) {' \
  '  for (size_t i = count; i-- > 0;) {
    if (has_prefix(a, &blocks[i])) {'

# An IPv4-mapped address is not judged as the address it carries.
plant address-mapped-unwrapped src/address/class.c testAddress \
  'AddressClass.AnAddressInsideAnotherIsJudgedAsTheOneItCarries' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '  if (all_zero(a, 10) && a[10] == 0xff && a[11] == 0xff) {' \
  '  if (0) {'

# Every NAT64 address is public.
plant address-nat64-unwrapped src/address/class.c testAddress \
  'AddressClass.AnAddressInsideAnotherIsJudgedAsTheOneItCarries' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '      all_zero(a + 4, 8)) {
    return classify_v4(a + 12);' \
  '      all_zero(a + 4, 8)) {
    return 0;'

# Every 6to4 address is public.
plant address-6to4-unwrapped src/address/class.c testAddress \
  'AddressClass.AnAddressInsideAnotherIsJudgedAsTheOneItCarries' \
  'assert: tests/unit/test_address.cpp: class_of(c.text) == c.cls' \
  '  if (a[0] == 0x20 && a[1] == 0x02) {
    return classify_v4(a + 2);' \
  '  if (a[0] == 0x20 && a[1] == 0x02) {
    return 0;'

# No rule allows everything.
plant address-rule-null-allows src/address/class.c testAddress \
  'AddressRule.AZeroRuleAllowsOnlyAPublicAddress' \
  'assert: tests/unit/test_address.cpp: Value of: allowed(nullptr, text)' \
  '  unsigned allow = rule ? rule->allow : 0;' \
  '  unsigned allow = rule ? rule->allow : GNIO_ADDRESS_ALL;'

# A rule that allows one class allows them all.
plant address-rule-one-bit-allows-all src/address/class.c testAddress \
  'AddressRule.EachBitAllowsItsOwnClassOnly' \
  'assert: tests/unit/test_address.cpp: allowed(&rule, m.text) == m.bit == own.bit' \
  '  return (gnio_address_classify(address) & ~allow) == 0;' \
  '  return gnio_address_classify(address) == 0 || allow != 0;'

# The addresses of a name are not judged.
plant judged-address-unchecked src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.AZeroRuleRefusesLoopback' \
  'assert: tests/unit/test_resolver_judged.cpp: w.attempts() == ""' \
  '    if (!gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {' \
  '    if (false && !gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {'

# Only the first address of a name is judged.
plant judged-first-address-only src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.AMixedNameIsRefusedWhole' \
  'assert: tests/unit/test_resolver_judged.cpp: w.attempts() == ""' \
  '    if (!gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {' \
  '    if (i == 0 && !gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {'

# Only one family is judged.
plant judged-one-family src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.AnAddressInTheOtherFamilyRefusesTheNameToo' \
  'assert: tests/unit/test_resolver_judged.cpp: w.attempts() == ""' \
  '    if (!gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {' \
  '    if (f == V4 && !gnio_address_allowed(&j->judge->rule, &answer->addresses[i])) {'

# A later part of an answer clears the refusal of an earlier one.
plant judged-last-part-decides src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.AMixedNameIsRefusedWhole' \
  'assert: tests/unit/test_resolver_judged.cpp: w.attempts() == ""' \
  '      j->refused = true;
    }' \
  '      j->refused = true;
    } else {
      j->refused = false;
    }'

# An address there is no memory to keep is not judged.
plant judged-unkept-unjudged src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.ARefusedAddressIsRefusedWithoutMemoryToKeepIt' \
  'assert: tests/unit/test_resolver_judged.cpp: w.attempts() == ""' \
  '    j->status[f] = GNIO_RESOLVE_OOM;
    return;' \
  '    j->status[f] = GNIO_RESOLVE_OOM;
    j->refused = false;
    return;'

# What comes after memory ran out is not judged.
plant judged-after-memory-unjudged src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.WhatComesAfterMemoryRanOutIsJudgedToo' \
  'assert: tests/unit/test_resolver_judged.cpp: w.attempts() == ""' \
  '  take(j, f, answer);' \
  '  if (j->status[f] != GNIO_RESOLVE_OOM) {
    take(j, f, answer);
  }'

# A canceled dial leaves its lookup in the inner resolver.
plant judged-cancel-kept src/dial/resolver_judged.c testResolver_judged \
  'ResolverJudged.ACanceledDialWithdrawsTheInnerLookup' \
  'assert: tests/unit/test_resolver_judged.cpp: w.resolver().cancels == 1u' \
  '    s->inner.cancel(s->inner.ctx, &j->asked);' \
  '    (void)s;'

# A literal is dialed whatever the dial's own rule says.
plant dial-rule-literal-unjudged src/dial/dial.c testResolver_judged \
  'DialRule.AnAddressThatIsNotLookedUpIsJudgedToo' \
  'assert: tests/unit/test_resolver_judged.cpp: literal->result == GNIO_ERR_IO' \
  '    if (!gnio_address_allowed(d->options.address_rule, &addresses[i])) {' \
  '    if (0) {'

# The answers to a name are not held to the dial's own rule.
plant dial-rule-name-unjudged src/dial/dial.c testResolver_judged \
  'DialRule.ANameWithOneAddressItRefusesIsRefusedWhole' \
  'assert: tests/unit/test_resolver_judged.cpp: out->result == GNIO_ERR_IO' \
  '    d->resolver.start = gnio_judge_start;
    d->resolver.cancel = gnio_judge_cancel;' \
  '    d->resolver = dialer->resolver;'

# A refusal reads as a name that was not found.
plant dial-rule-refusal-unnamed src/dial/dial.c testResolver_judged \
  'ResolverJudged.AZeroRuleRefusesLoopback' \
  'assert: tests/unit/test_resolver_judged.cpp: out->report.failure == GNIO_DIAL_NOT_ALLOWED' \
  '    f = a == GNIO_RESOLVE_NOT_ALLOWED || b == GNIO_RESOLVE_NOT_ALLOWED' \
  '    f = false'

plant conn-loop-dialed src/server/link.c testDial_loop \
  'DialLoop.ADialedConnectionKnowsTheLoopItRunsOn' \
  'assert: tests/unit/test_dial_loop.cpp: ghotiio_net_0_gnio_conn_loop(c.conn) == loop.gcu' \
  '  d.loop = link->gcu;
  d.handshake_ms = handshake_ms;' \
  '  d.handshake_ms = handshake_ms;'

plant conn-loop-gone-at-end src/conn/conn.c testDial_loop \
  'DialLoop.ADialedConnectionKnowsTheLoopItRunsOn' \
  'assert: tests/unit/test_dial_loop.cpp: c.loop_at_end == loop.gcu' \
  '  c->driven = false;
  memset(&c->driver, 0, sizeof c->driver);' \
  '  c->driven = false;
  c->loop = NULL;
  memset(&c->driver, 0, sizeof c->driver);'

plant conn-loop-accepted src/server/link.c testServer \
  'ServerLoops.TheCutilLoopOfARunThreadsLoopRunsWorkOnItsThread' \
  'assert: tests/unit/test_server.cpp: p[0]->loop_at_open == p[0]->cutil_at_open' \
  '  d.loop = link->gcu;
  d.info = &link->info;' \
  '  d.info = &link->info;'

# ---- Dialing through proxies -----------------------------------------------------

# A route of five hops is made.
plant route-too-long src/dial/route.c testDial_route \
  'Route.WhatAHopHasToBe' \
  'assert: tests/unit/test_dial_route.cpp: five.make(&r) == GNIO_ERR_INVALID' \
  'count > GNIO_ROUTE_HOPS_MAX' \
  'count > GNIO_ROUTE_HOPS_MAX + 1'

# A password longer than SOCKS5 can say is cut short.
plant route-long-password src/dial/route.c testDial_route \
  'Route.WhatAHopHasToBe' \
  'assert: tests/unit/test_dial_route.cpp: one.make(&r) == GNIO_ERR_INVALID' \
  '|| in->password_len < 1 || in->password_len > 255))' \
  '|| in->password_len < 1))'

# A route goes without saying so to the exchange it was given.
plant route-exchange-kept src/dial/route.c testDial_route \
  'Route.WhatAHopHasToBe' \
  'assert: tests/unit/test_dial_route.cpp: c.released == 1' \
  '      r->hops[i].exchange.release(r->hops[i].exchange.ctx);' \
  '      (void)0;'

# A server's TLS endpoint is taken for a proxy.
plant route-tls-role src/dial/route.c testDial_route \
  'Route.HoldsItsEndpoints' \
  'assert: tests/unit/test_dial_route.cpp: wrong.make(&r) == GNIO_ERR_INVALID' \
  'gnio_tls_endpoint_role(in->tls) != GTLS_ROLE_CLIENT
        || ' \
  ''

# The TLS endpoint of a hop may be destroyed under the route.
plant route-endpoint-not-held src/dial/route.c testDial_route \
  'Route.HoldsItsEndpoints' \
  'assert: tests/unit/test_dial_route.cpp: destroyed == GNIO_ERR_REFUSED' \
  '      gnio_tls_endpoint_hold(hops[i].tls);
' \
  '      (void)0;
' \
  '      gnio_tls_endpoint_unhold(r->hops[i].tls);
' \
  '      (void)0;
'

# Routes with different passwords are the same.
plant route-equal-password src/dial/route.c testDial_route \
  'Route.IsTheSameHopByHop' \
  'assert: tests/unit/test_dial_route.cpp: ghotiio_net_0_gnio_route_equal(a, b) == all[i].first' \
  '
      && !memcmp(a->password, b->password, a->password_len)' \
  ''

# Routes with different TLS settings are the same.
plant route-equal-endpoint src/dial/route.c testDial_route \
  'Route.IsTheSameHopByHop' \
  'assert: tests/unit/test_dial_route.cpp: ghotiio_net_0_gnio_route_equal(a, b) == all[i].first' \
  ' && a->tls == b->tls
' \
  '
'

# Routes that ask with another caller's exchange are the same.
plant route-equal-exchange src/dial/route.c testDial_route \
  'Route.IsTheSameHopByHop' \
  'assert: tests/unit/test_dial_route.cpp: ghotiio_net_0_gnio_route_equal(a, b) == all[i].first' \
  '
      && a->exchange.ctx == b->exchange.ctx' \
  ''

# A connection through one proxy is used for another, or for none.
plant pool-key-route src/dial/dial.c testDial_route \
  'Route.IsTheSameHopByHop' \
  'assert: tests/unit/test_dial_route.cpp: Value of: ghotiio_net_0_gnio_pool_key_equal(&direct, &first)' \
  'gnio_route_equal(a->route, b->route) && ' \
  ''

# A pool goes on with a route that the caller has let go.
plant pool-route-not-held src/pool/pool.c testPool \
  'Pool.HoldsTheRouteOfItsTargets' \
  'assert: tests/unit/test_pool.cpp: released == 0' \
  '  gnio_route_retain(k->target.dial.route);
' \
  '' \
  '  gnio_route_release(k->target.dial.route);
' \
  ''

# A dial by address ignores its route.
plant address-with-route src/dial/dial.c testDial_route \
  'Route.IsNotForAnAddress' \
  'assert: tests/unit/test_dial_route.cpp: ghotiio_net_0_gnio_dial_address(dialer.d, loop.gcu, &a, 1, &o, nullptr) == GNIO_ERR_INVALID' \
  'if (!addresses || !count || options->route) {' \
  'if (!addresses || !count) {'

# The place is looked up and dialed here, past the proxy.
plant route-ignored src/dial/dial.c testDial_route \
  'DialRoute.ThroughSocks' \
  'assert: tests/unit/test_dial_route.cpp: Value of: t.run(r, name)' \
  '  if (!d->options.route) {
    hand_over(d, &transport);' \
  '  if (d->options.route || !d->options.route) {
    hand_over(d, &transport);' \
  '    r = parse_name(first->name, first->name_len, port, &n);' \
  '    port = dest.port;'

# The proxy's address is given as the place's.
plant route-peer-told src/dial/dial.c testDial_route \
  'DialRoute.ThroughSocks' \
  'assert: tests/unit/test_dial_route.cpp: info->peer.port == 0' \
  '  if (!d->options.route) {
    // Where' \
  '  if (d->options.route || !d->options.route) {
    // Where'

# Every proxy is asked for the place dialed.
plant hop-asked-for-the-last src/dial/dial.c testDial_route \
  'DialRoute.ThroughSeveralAndWithTls' \
  'assert: tests/unit/test_dial_route.cpp: Value of: t.run(chain.route)' \
  'last ? d->dest : route->hops[d->hop_at + 1].host' \
  'last || !last ? d->dest : route->hops[d->hop_at + 1].host'

# The report counts the proxies from 0.
plant hop-numbered-from-zero src/dial/dial.c testDial_route \
  'DialRoute.WhatAProxyDoesInstead' \
  'assert: tests/unit/test_dial_route.cpp: t.report.hop == 1u' \
  '    report.hop = d->hop_at + 1;' \
  '    report.hop = d->hop_at;'

# A hop without memory reads as a proxy that failed.
plant hop-oom-is-a-failure src/dial/dial.c testDial_route \
  'DialRoute.EveryAllocationMayFail' \
  'assert: tests/unit/test_dial_route.cpp: t.result == GNIO_ERR_OOM' \
  'report.step == GNIO_HOP_OOM ? GNIO_ERR_OOM : GNIO_ERR_IO' \
  'GNIO_ERR_IO'

# What the place said in the proxy's segment is dropped.
plant hop-rest-lost src/dial/hop.c testDial_route \
  'DialRoute.ThroughACallersExchange' \
  'assert: tests/unit/test_dial_route.cpp: Value of: loop.until([&] { return t.read.size() >= place.hello.size(); })' \
  '    if (!keep(h, rest, len)) {' \
  '    if (!keep(h, rest, len - len)) {'

# The proxy's time goes on once it is open.
plant hop-time-stays src/dial/hop.c testDial_route \
  'DialRoute.AnOpenProxyHasNoTimeOfItsOwn' \
  'assert: tests/unit/test_dial_route.cpp: t.ended == GNIO_END_OPEN' \
  '    (void)gnio_conn_set_deadline(h->in, GNIO_NEVER);
' \
  ''

# A silent proxy is waited for as long as the dial has.
plant hop-untimed src/dial/hop.c testDial_route \
  'DialRoute.WhatAProxyDoesInstead' \
  'assert: tests/unit/test_dial_route.cpp: t.failure == a.failure' \
  'c->hop_ms > GNIO_NEVER - 1 - now ? GNIO_NEVER - 1 : now + c->hop_ms' \
  'GNIO_NEVER - 1 - (now - now)'

# A SOCKS5 proxy that closes instead of answering is waited for.
plant hop-close-unheard src/dial/hop.c testDial_route \
  'DialRoute.WhatAProxyDoesInstead' \
  'assert: tests/unit/test_dial_route.cpp: t.failure == a.failure' \
  '  if (len == 0) {
    take_step(h, GNIO_HOP_BROKEN, NULL, 0);
  }
' \
  ''

# The proxy's reason is not told.
plant hop-reply-dropped src/dial/hop.c testDial_route \
  'DialRoute.WhatAProxyDoesInstead' \
  'assert: tests/unit/test_dial_route.cpp: t.report.hop_reply == a.reply' \
  '    h->report.reply = h->socks.reply;
' \
  ''

# Why TLS with the proxy failed is not told.
plant hop-tls-reason-dropped src/dial/hop.c testDial_route \
  'DialRoute.TlsWithAProxyThatFails' \
  'assert: tests/unit/test_dial_route.cpp: Expected: (t.report.hop_tls_failure) != (GTLS_OK)' \
  '    h->report.tls_failure = gnio_conn_tls_failure(conn);
' \
  ''

# The caller's exchange is left when the hop opens.
plant hop-exchange-not-ended src/dial/hop.c testDial_route \
  'DialRoute.ThroughACallersExchange' \
  'assert: tests/unit/test_dial_route.cpp: c.ended == 1' \
  '    end_exchange(h);
    h->phase = OPEN;' \
  '    h->phase = OPEN;'

# The caller's exchange is left when the dial is canceled.
plant hop-exchange-not-ended-on-cancel src/dial/hop.c testDial_route \
  'DialRoute.ACancelAtAnyTime' \
  'assert: tests/unit/test_dial_route.cpp: chain.c.begun == chain.c.ended' \
  '  end_exchange(h);
  h->phase = CLOSING;' \
  '  h->phase = CLOSING;'

# A cancel from inside the exchange ends it while it runs.
plant hop-exchange-ended-in-itself src/dial/hop.c testDial_route \
  'DialRoute.ACancelFromInsideAnExchange' \
  'assert: tests/unit/test_dial_route.cpp: c.ended == 0' \
  '  if (h->ends && !h->calling) {' \
  '  if (h->ends) {'

# The connection to a proxy that has more to say is closed on it.
plant hop-closed-on-the-proxy src/dial/hop.c testDial_route \
  'DialRoute.WhatLingersIsBoundedAndCounted' \
  'assert: tests/unit/test_dial_route.cpp: Expected: (took) >= (1900u)' \
  '((!gnio_conn_fin_sent(h->in) || h->rx_status == GNIO_IO_OK)
              && linger(h))' \
  '(!gnio_conn_fin_sent(h->in) && linger(h))'

# The proxy is read on while the connection is behind.
plant hop-overtaken src/dial/hop.c testDial_route \
  'DialRoute.AReaderThatIsBehindLosesNothing' \
  'assert: tests/unit/test_dial_route.cpp: Value of: t.read == chain.place.goodbye' \
  '  (void)gnio_conn_pause_read(h->in);
  return true;' \
  '  return true;'

# What a slow reader has still to read is dropped when both sides have closed.
plant hop-drops-what-is-held src/dial/hop.c testDial_route \
  'DialRoute.WhatCameBeforeTheEndIsThereAfterIt' \
  'assert: tests/unit/test_dial_route.cpp: t.read.size() == size' \
  '  gnio_conn_set_keeps(h->in);
' \
  ''

# A connection cut short is closed in order through the proxy.
plant hop-abort-looks-whole src/dial/hop.c testDial_route \
  'DialRoute.AnAbortIsAnAbortAllTheWay' \
  'assert: tests/unit/test_dial_route.cpp: chain.first.ends[0] == GNIO_END_RESET' \
  '  if (!ended && !h->told && abortive) {' \
  '  if (!ended && !h->told && abortive && !h->loop) {'

# A reset from the proxy reads as the end of the stream.
plant hop-reset-looks-whole src/dial/hop.c testDial_route \
  'DialRoute.AnAbortIsAnAbortAllTheWay' \
  'assert: tests/unit/test_dial_route.cpp: Value of: chain.loop.until([&] { return t.ended != GNIO_END_OPEN; })' \
  '  if (h->rx_status == GNIO_IO_OK) {
    h->rx_status = how;' \
  '  if (h->rx_status == GNIO_IO_OK) {
    h->rx_status = GNIO_IO_EOF;'

# The alert of a TLS failure does not go through the proxy.
plant hop-alert-lost src/dial/hop.c testDial_route \
  'DialRoute.TheAlertFollowsWhatWasBeingSent' \
  'assert: tests/unit/test_dial_route.cpp: chain.place.ends[0] == GNIO_END_TLS_FAILED' \
  '  if (h->tx_status != GNIO_IO_OK || !linger(h)) {' \
  '  if (h->tx_status != GNIO_IO_OK || rest) {'

# The times set on a carried connection never come.
plant hop-timer-not-kept src/dial/hop.c testDial_route \
  'DialRoute.TheTimersOfWhatIsCarriedRun' \
  'assert: tests/unit/test_dial_route.cpp: Value of: chain.loop.until([&] { return t.ended != GNIO_END_OPEN; })' \
  '  enter(h);
  sync_timer(h);
  leave(h);' \
  '  (void)h;'

# A connection with nothing to wait for outlives its loop.
plant hop-loop-end-unheard src/dial/hop.c testDial_route \
  'DialRoute.NoRoomForATimerEndsTheConnection' \
  'assert: tests/unit/test_dial_route.cpp: Value of: loop.until([&] { return t.ended != GNIO_END_OPEN; })' \
  '  if (!h->loop || h->phase != CARRYING) {
    return;
  }
' \
  '  if (!h->loop || h->phase != CARRYING
      || gnio_conn_next_wakeup(h->out) == GNIO_NEVER) {
    return;
  }
'

# A carried connection that cannot be timed goes on.
plant hop-timer-failure-ignored src/dial/hop.c testDial_route \
  'DialRoute.NoRoomForATimerEndsTheConnection' \
  'assert: tests/unit/test_dial_route.cpp: Value of: loop.until([&] { return t.ended != GNIO_END_OPEN; })' \
  '  if (r == GCU_LOOP_OK) {
    return;
  }
  // A connection' \
  '  if (r == GCU_LOOP_OK || h->loop) {
    return;
  }
  // A connection'

# A carried connection that ends for want of memory says its transport failed.
plant hop-oom-is-an-io-error src/dial/hop.c testDial_route \
  'DialRoute.EveryAllocationMayFail' \
  'assert: tests/unit/test_dial_route.cpp: t.result == GNIO_ERR_OOM' \
  '    (void)gnio_conn_close(h->out, GNIO_END_OOM);
  }
}

static void in_data' \
  '    (void)gnio_conn_close(h->out, GNIO_END_IO);
  }
}

static void in_data'

# A closing connection to a proxy is kept while memory is short.
plant hop-lingers-under-pressure src/dial/hop.c testDial_route \
  'DialRoute.WhatLingersIsBoundedAndCounted' \
  'assert: tests/unit/test_dial_route.cpp: Expected: (took) < (1000u)' \
  '  if (gnio_budget_pressed(h->budget)
      || start_timer' \
  '  if (start_timer'

# What lingered stays counted as lingering.
plant hop-linger-not-counted-off src/dial/hop.c testDial_route \
  'DialRoute.WhatLingersIsBoundedAndCounted' \
  'assert: tests/unit/test_dial_route.cpp: Value of: gnio_budget_linger_begin(budget, 262144)' \
  '  gnio_budget_linger_end(h->budget, h->linger_bytes);
' \
  ''

# An IPv6 address is sent as a name.
plant socks-ipv6-as-a-name src/dial/socks5.c testDial_route \
  'Socks5.AsksForAPlaceAtEveryCut' \
  'assert: tests/unit/test_dial_route.cpp: s.said == std::string("050100 ") + p.asked' \
  '(a.family == GCU_SOCKET_IPV4 || a.family == GCU_SOCKET_IPV6)' \
  'a.family == GCU_SOCKET_IPV4'

# Octets after the proxy's answer are taken for part of it.
plant socks-rest-taken src/dial/socks5.c testDial_route \
  'Socks5.AsksForAPlaceAtEveryCut' \
  'assert: tests/unit/test_dial_route.cpp: s.hear(all, cut) == GNIO_HOP_OPEN' \
  '  *out_used = at;' \
  '  *out_used = at < len ? len : at;'

# A proxy is offered a password that it cannot choose.
plant socks-password-offer-only src/dial/socks5.c testDial_route \
  'Socks5.SaysWhoAsks' \
  'assert: tests/unit/test_dial_route.cpp: s.said == "05020002 01026d6506736563726574 05010003016101bb"' \
  '  add_octet(s, hop->username_len ? 2 : 1);' \
  '  add_octet(s, 1);'

# A refused password is taken for accepted.
plant socks-status-ignored src/dial/socks5.c testDial_route \
  'Socks5.WhatAProxyMayNotSay' \
  'assert: tests/unit/test_dial_route.cpp: s.hear(a.said, cut) == a.step' \
  '    if (s->in[1] != 0) {
      return GNIO_HOP_AUTH;
    }
' \
  ''

# A refused place is taken for reached.
plant socks-reply-ignored src/dial/socks5.c testDial_route \
  'Socks5.WhatAProxyMayNotSay' \
  'assert: tests/unit/test_dial_route.cpp: s.hear(a.said, cut) == a.step' \
  '  if (s->have >= 2 && s->in[1] != 0) {' \
  '  if (s->have >= 2 && s->in[1] == 0xFF) {'

# A refused place is taken for reached.
plant fuzz-tunnel-step src/dial/socks5.c fuzz-replay \
  'step' \
  'assert: fuzz_net_tunnel: invariant: step' \
  '  if (s->have >= 2 && s->in[1] != 0) {' \
  '  if (s->have >= 2 && s->in[1] == 0xFF) {'

# Octets after the proxy's answer are taken for part of it.
plant fuzz-tunnel-used src/dial/socks5.c fuzz-replay \
  'step' \
  'assert: fuzz_net_tunnel: invariant: step' \
  '  *out_used = at;' \
  '  *out_used = at < len ? len : at;'

# The proxy's reason is not told.
plant fuzz-tunnel-reply src/dial/socks5.c fuzz-replay \
  'reply' \
  'assert: fuzz_net_tunnel: invariant: reply' \
  '    s->reply = s->in[1];
' \
  ''

# The port is sent with its octets swapped.
plant fuzz-tunnel-said src/dial/socks5.c fuzz-replay \
  'said' \
  'assert: fuzz_net_tunnel: invariant: said' \
  '  add_octet(s, (uint8_t)(s->port >> 8));
  add_octet(s, (uint8_t)s->port);' \
  '  add_octet(s, (uint8_t)s->port);
  add_octet(s, (uint8_t)(s->port >> 8));'

# A write says that less was taken than was.
plant fuzz-tunnel-invented src/dial/hop.c fuzz-replay \
  'invented' \
  'assert: fuzz_net_tunnel: invariant: invented' \
  '  if (r == GNIO_OK) {
    *out_n = n;' \
  '  if (r == GNIO_OK) {
    *out_n = n > 1 ? n - 1 : n;'

# The connection is not told that it can write again.
plant fuzz-tunnel-lost src/dial/hop.c fuzz-replay \
  'lost' \
  'assert: fuzz_net_tunnel: invariant: lost' \
  '    (void)gnio_conn_writable(h->out);
  }
  leave(h);
}

static void in_end' \
  '    (void)0;
  }
  leave(h);
}

static void in_end'

# The end of the stream waits for a turn that does not come.
plant fuzz-tunnel-end-lost src/dial/hop.c fuzz-replay \
  'lost' \
  'assert: fuzz_net_tunnel: invariant: lost' \
  '  gnio_conn_finish_now(h->in);' \
  '  (void)gnio_conn_shutdown_write(h->in);'

# What the connection did not read at once is dropped.
plant fuzz-tunnel-early-end src/dial/hop.c fuzz-replay \
  'order' \
  'assert: fuzz_net_tunnel: invariant: order' \
  '  if (len > 0 && h->phase == CARRYING' \
  '  if (len > 0 && !h->loop) {
      len = 0;
    }
    if (len > 0 && h->phase == CARRYING'

# The hop is not freed when its connection to the proxy is gone.
plant fuzz-tunnel-freed src/dial/hop.c fuzz-replay \
  'freed' \
  'assert: fuzz_net_tunnel: invariant: freed' \
  '  if (h->phase == CLOSING) {
    drop_in(h);
    done(h);
  }
  leave(h);
}

// ---- For' \
  '  if (h->phase == CLOSING) {
    drop_in(h);
  }
  leave(h);
}

// ---- For'

# Early data: it goes while the handshake runs, and only what the session permits.
plant early-write-goes src/conn/conn.c testDial_tls \
  'TlsSession.EarlyDataIsWrittenWhileTheHandshakeRuns' \
  'assert: tests/unit/test_dial_tls.cpp: got.taken == k.taken' \
  'gtls_conn_write_early(c->tls, data, len, &taken)' \
  'gtls_conn_write_early(c->tls, data, 0, &taken)'

plant early-offered-unasked src/conn/conn.c testDial_tls \
  'TlsSession.EarlyDataIsOfferedOnlyWhenAsked' \
  'assert: tests/unit/test_dial_tls.cpp: got.wrote == GNIO_ERR_REFUSED' \
  'r = gtls_conn_offer_early_data(c->tls, 0);' \
  'r = GTLS_OK;'

# A method that was not offered is gone along with.
plant socks-method-not-offered src/dial/socks5.c testDial_route \
  'Socks5.WhatAProxyMayNotSay' \
  'assert: tests/unit/test_dial_route.cpp: s.hear(a.said, cut) == a.step' \
  '    if (!h->username_len) {
      return GNIO_HOP_BROKEN; // It was not offered.
    }
' \
  ''

# ---- Run what was queued above ---------------------------------------------------

run_queued

# ---- The verdict: the last thing in this file ------------------------------------
#
# EVERY PLANT BELONGS ABOVE THIS BLOCK, on a line that starts with `plant` or
# with one of the functions that write a family of them. This is the only
# place `fail` is read, and it ends the script with `exit`: a plant written
# below it never runs, and the count below, of those lines in this file against
# the plants that ran, turns the gate red for it.
expected=$(grep -cE '^(plant|count_leak|count_leak_on) ' "$0")
if [ "$total" -ne "$expected" ]; then
  printf 'check-defects: %s plant lines in %s, %s of them run: a plant below the verdict, or one that did not run\n' \
    "$expected" "$0" "$total" >&2
  fail=1
fi
if [ "$skipped" -eq "$total" ]; then
  printf 'check-defects: GHOTI_PLANT_ONLY=%s matches no plant: nothing was run\n' \
    "${GHOTI_PLANT_ONLY:-}" >&2
  fail=1
fi
if [ $((caught + skipped + failed_plants)) -ne "$total" ]; then
  printf 'check-defects: %s plants run, %s caught, %s skipped, %s failed: the counts do not add up\n' \
    "$total" "$caught" "$skipped" "$failed_plants" >&2
  fail=1
fi
if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED (%s plants, %s caught, %s failed)\033[0m\n' \
    "$total" "$caught" "$failed_plants" >&2
  exit 1
fi
printf 'check-defects: %s plants run, %s caught by their named test\n' \
  "$((total - skipped))" "$caught"
if [ $skipped -gt 0 ]; then
  printf 'check-defects: a partial run: %d plants did not match GHOTI_PLANT_ONLY\n' \
    "$skipped"
  exit 0
fi
printf '\033[0;32mEvery planted defect turns the tests red.\033[0m\n'
exit 0
