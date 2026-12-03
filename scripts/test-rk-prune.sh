#!/bin/bash
# Hermetic test for scripts/rk-prune.sh (no runner needed).
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)/rk-prune.sh
T=$(mktemp -d); trap 'rm -rf -- "$T"' EXIT
mk() { # name rc_age_min [norc]
  mkdir -p "$T/$1/src" "$T/$1/out"; echo log >"$T/$1/out/serial.log"
  [[ ${3:-} == norc ]] || { echo 0 >"$T/$1/out/rc"; touch -d "-$2 min" "$T/$1/out/rc"; }
}
mk old 180; mk mid 50; mk new 10; mk running 300 norc
fail() { echo "FAIL: $*"; exit 1; }
# Free space grows 30G per pruned src/ (counts src/ dirs gone), base 5G.
export RK_PRUNE_FREE_CMD="echo \$(( 5 + 30 * (4 - \$(ls -d $T/*/src | wc -l)) ))"

out=$(MIN_FREE_GB=0 "$P" --dry-run "$T")
[[ $out == "rk-prune: idle old" ]] || fail "dry-run: $out"
[[ -d $T/old/src ]] || fail "dry-run deleted"

# idle prunes old (free 35G), floor 40G then takes the oldest remaining (mid).
out=$(MIN_FREE_GB=40 "$P" "$T")
[[ $out == $'rk-prune: idle old\nrk-prune: floor mid' ]] || fail "prune: $out"
[[ ! -d $T/old/src && ! -d $T/mid/src ]] || fail "src kept"
[[ -d $T/new/src && -d $T/running/src ]] || fail "pruned too much"
for j in old mid new running; do [[ -f $T/$j/out/serial.log ]] || fail "out/ lost: $j"; done
echo "test-rk-prune: PASS"
