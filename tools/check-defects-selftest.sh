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
# check-defects-selftest: show that check-defects.sh can fail.
#
# check-defects.sh is a gate, and a gate that has never been seen to fail is
# not known to be one. This drives the real script, with a `make` that is a
# stand-in (nothing is built, so it takes seconds), through the ways a plant
# can go wrong, and requires the exit status and the message each time:
#
#   caught       the stand-in fails as the plant's row says: exit 0
#   passed       the stand-in passes with the defect planted: exit 1
#   elsewhere    the stand-in fails, and not in the named test: exit 1
#   assertion    the named test fails at an assertion not recorded: exit 1
#   unrecorded   a row with no assertion, though not asked for: exit 1
#   hang         the run passes its time limit: exit 1
#   replay       a fuzz replay's plant, caught, and passing: exit 0, exit 1
#   counters     a source gate's plant, caught, and passing: exit 0, exit 1
#   stale        a plant of the last block, its anchor edited: exit 1
#   after        a plant written after the verdict: exit 1
#   miscount     a plant that never runs: exit 1
#
# and through the ways running them side by side can go wrong:
#
#   parallel       several plants on four workers, all caught: exit 0, one
#                  result line each, in the order listed
#   parallel-pass  one of them passes with its defect planted: exit 1
#   flaky-control  the unpatched copy fails under load: exit 1
#   lost-worker    a worker is killed holding a plant: exit 1
#   all-lost       every worker is killed: exit 1, and the gate still ends
#   lost-result    a plant's result never arrives: exit 1
#   dead-worker    every result arrives and a worker still ends badly: exit 1
#   unrun          a plant queued after the queue was run: exit 1
#   twins          two plants of one name, which would share a tree: exit 1
#
# The plant used is the last one in the file, so that the position of the last
# block is the thing under test. The stand-in reads what a plant expects from
# the queue the script made for it. Usage (from the library root):
#   tools/check-defects-selftest.sh

set -u

ROOT=$(pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/check-defects-selftest.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/lib"
for d in src include tests tools pkgconfig documentation examples; do
  [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$WORK/lib/"
done
cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$WORK/lib/"
rm -rf "$WORK/lib/tools/oracle"

# The stand-in for make. FAKE_MODE=pass succeeds at everything; FAKE_MODE=fail
# fails a planted run the way its row expects; FAKE_MODE=elsewhere fails it
# saying nothing; FAKE_MODE=assertion fails the named test somewhere else;
# FAKE_MODE=hang sleeps. FAKE_PASS names a plant whose run passes all the same,
# and FAKE_CONTROL=fail fails the unpatched copy's runs among the plants.
cat > "$WORK/fakemake" <<'FAKE'
#!/bin/sh
me=${PWD##*/}
mode=${FAKE_MODE:-pass}
case $me in
  control) exit 0 ;;
  control-load-*) [ "${FAKE_CONTROL:-pass}" = fail ] && exit 1; exit 0 ;;
  "${FAKE_PASS:-}") exit 0 ;;
esac
case $mode in
  pass) exit 0 ;;
  elsewhere) exit 1 ;;
  hang) sleep 30; exit 1 ;;
esac
for meta in ../.queue/*/meta; do
  [ "$(sed -n 1p "$meta")" = "$me" ] && break
done
exe=$(sed -n 3p "$meta")
expect=$(sed -n 4p "$meta")
want=$(sed -n 5p "$meta")
[ "$mode" = assertion ] && want="${want%%: *}: another assertion"
case $exe in
  check-counters) echo "check-counters: $want" ;;
  fuzz-replay) echo "$want" ;;
  *)
    printf '[ RUN      ] %s\n%s:1: Failure\n%s\n[  FAILED  ] %s (0 ms)\n' \
      "$expect" "${want%%: *}" "${want#*: }" "$expect"
    ;;
esac
exit 1
FAKE
chmod +x "$WORK/fakemake"

last=$(grep '^plant ' "$ROOT/tools/check-defects.sh" | tail -1 | cut -d' ' -f2)
[ -n "$last" ] || { echo "selftest: no plant found" >&2; exit 2; }

status=0
# run <label> <script> <mode> <expected exit> <expected text> [only [workers]]
# FAKE_PASS and FAKE_CONTROL are read from the environment.
run() {
  label=$1 script=$2 mode=$3 want=$4 text=$5 only=${6:-"^$last\$"} workers=${7:-1}
  ( cd "$WORK/lib" && FAKE_MODE=$mode GHOTI_PLANT_ONLY="$only" \
      GHOTI_PLANT_WORKERS=$workers \
      sh "$script" "$WORK/fakemake" build/linux/release "" ) > "$WORK/$label.out" 2>&1
  got=$?
  if [ "$got" -ne "$want" ] || ! grep -q -- "$text" "$WORK/$label.out"; then
    printf 'check-defects-selftest: %s: exit %s (wanted %s), text "%s" %s\n' \
      "$label" "$got" "$want" "$text" \
      "$(grep -q -- "$text" "$WORK/$label.out" && echo present || echo ABSENT)" >&2
    tail -15 "$WORK/$label.out" >&2
    status=1
  else
    printf 'check-defects-selftest: %s ok (exit %s)\n' "$label" "$got"
  fi
}

S=tools/check-defects.sh

run caught "$S" fail 0 "$last: caught by"
run passed "$S" pass 1 "PASSED with the defect planted"
run unmatched "$S" fail 1 "matches no plant" "^no-such-plant\$"
run elsewhere "$S" elsewhere 1 "$last: the run failed, but not in"
GHOTI_PLANT_TIMEOUT=1 run hang "$S" hang 1 "did not finish in 1s"
run assertion "$S" assertion 1 "failed, but not at its recorded assertion"

replay=$(sed -n 's/^plant \([a-z0-9-]*\) [^ ]* fuzz-replay .*/\1/p' "$ROOT/$S" | tail -1)
run replay-caught "$S" fail 0 "$replay: caught by" "^$replay\$"
run replay-passed "$S" pass 1 "$replay: fuzz-replay PASSED" "^$replay\$"

counters=$(sed -n 's/^plant \([a-z0-9-]*\) [^ ]* check-counters .*/\1/p' "$ROOT/$S" | tail -1)
run counters-caught "$S" fail 0 "$counters: caught by" "^$counters\$"
run counters-passed "$S" pass 1 "$counters: check-counters PASSED" "^$counters\$"

# mutate <new script> <line of check-defects.sh> <what replaces it>
mutate() {
  python3 - "$WORK/lib/$S" "$WORK/lib/$1" "$2" "$3" <<'PY'
import sys
src, dst, old, new = sys.argv[1:5]
t = open(src).read()
assert t.count(old + "\n") == 1, old
open(dst, "w").write(t.replace(old + "\n", new + "\n"))
PY
}

mutate tools/unrecorded.sh run_queued "plant selftest-unrecorded src/core/core.c testLimits 'Stand.In' 'x' 'y'
run_queued"
run unrecorded tools/unrecorded.sh fail 1 "selftest-unrecorded: NO FAILING ASSERTION RECORDED"

# The last plant with its anchor edited so that it matches nothing.
python3 - "$WORK/lib/$S" "$WORK/lib/tools/stale.sh" "$last" <<'PY'
import sys
src, dst, name = sys.argv[1:4]
t = open(src).read()
i = t.index("\nplant %s " % name)
j = i
for _ in range(3):  # the expected test, its assertion, then the anchor
    j = t.index("\n  '", j) + len("\n  '")
open(dst, "w").write(t[:j] + "~stale~" + t[j:])
PY
run stale tools/stale.sh fail 1 "THE PATCH DID NOT APPLY"

# A plant after the verdict: never run, and counted.
cp "$WORK/lib/$S" "$WORK/lib/tools/after.sh"
cat >> "$WORK/lib/tools/after.sh" <<AFTER
plant selftest-after-verdict src/core/core.c testLimits 'Stand.In' 'assert: x' 'x' 'y'
AFTER
run after tools/after.sh fail 1 "plant below the verdict"

# A plant the gate ran but did not count as caught: the counts must add up.
python3 - "$WORK/lib/$S" "$WORK/lib/tools/miscount.sh" <<'PY'
import sys
t = open(sys.argv[1]).read()
old = "    caught=$((caught + 1))\n"
assert t.count(old) == 1
open(sys.argv[2], "w").write(t.replace(old, "    :\n"))
PY
run miscount tools/miscount.sh fail 1 "the counts do not add up"

# Several plants side by side: the last six.
names=$(sed -n 's/^plant \([a-z0-9-]*\) .*/\1/p' "$ROOT/$S" | tail -6)
many="^($(echo $names | tr ' ' '|'))\$"
first=${names%%"
"*}

run parallel "$S" fail 0 "6 caught by their named test" "$many" 4
got=$(sed -n 's/^check-defects: \([a-z0-9-]*\): caught by .*/\1/p' "$WORK/parallel.out")
if [ "$got" != "$names" ]; then
  printf 'check-defects-selftest: parallel: the result lines are not one per plant in the order listed:\n%s\n' \
    "$got" >&2
  status=1
fi

FAKE_PASS=$first run parallel-pass "$S" fail 1 "$first: .* PASSED with the defect planted" "$many" 4
FAKE_CONTROL=fail run flaky-control "$S" fail 1 "fails with no defect planted" "$many" 4

claim='    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue'
publish='    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"'
victim="case \$(sed -n 1p \"\$QUEUE/\$item/meta\") in"

mutate tools/lost-worker.sh "$claim" "$claim
    $victim $first) sh -c 'kill -9 \$PPID' ;; esac"
run lost-worker tools/lost-worker.sh fail 1 "$first: DID NOT RUN" "$many" 4

mutate tools/all-lost.sh "$claim" "$claim
    sh -c 'kill -9 \$PPID'"
run all-lost tools/all-lost.sh fail 1 "0 caught, 6 failed" "$many" 4

mutate tools/lost-result.sh "$publish" "$publish
    $victim $first) rm \"\$QUEUE/\$item/status\" ;; esac"
run lost-result tools/lost-result.sh fail 1 "$first: DID NOT RUN" "$many" 4

spawn='    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &'
mutate tools/dead-worker.sh "$spawn" \
  '    ( ( worker; exit 3 ); echo $? > "$QUEUE/exit.$w" ) &'
run dead-worker tools/dead-worker.sh fail 1 "was lost (exit status 3)" "$many" 4

mutate tools/unrun.sh run_queued "run_queued
plant selftest-unrun src/core/core.c testLimits 'Stand.In' 'assert: x' 'x' 'y'"
run unrun tools/unrun.sh fail 1 "the counts do not add up" "$many|^selftest-unrun\$" 4

mutate tools/twins.sh run_queued "plant $first src/core/core.c testLimits 'Stand.In' 'assert: x' 'x' 'y'
run_queued"
run twins tools/twins.sh fail 1 "$first: two plants have this name" "$many" 4

exit $status
