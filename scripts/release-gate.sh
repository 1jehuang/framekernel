#!/usr/bin/env bash
# Release gate: a candidate revision is releasable only if every proof and
# boot gate is green on a CLEAN tree of exactly that revision (no working-tree
# overlay, no local edits, no cached evidence from another revision).
#
#   scripts/release-gate.sh [REV]          default REV=HEAD
#   scripts/release-gate.sh --selftest     verdict logic rejects any red/missing gate
#
# Gates (all required, all run, verdict printed per gate):
#   light-gates        scripts/light-gates.sh               local, git archive of REV
#   check-proof-wiring scripts/check-proof-wiring.py        local, git archive of REV
#   run-qemu           scripts/run-qemu.sh                  local QEMU, git archive of REV
#   verify-verus       cloud-qemu.sh --mem64 --rev REV scripts/verify-verus.sh
#   kani-safety        RK_IMAGE=rk-kani cloud-qemu.sh --mem64 --rev REV scripts/kani-safety-harnesses.sh
# Cloud gates always run with RK_NO_LAUNCH=1: if no runner exists they are
# RED (rc 3), never silently skipped and never a reason to launch one. No
# AWS bare-metal acceptance is run or implied: that remains a separate row in
# docs/SERVERLESS-RELEASE-CONTRACT.md.
# A receipt (rev, tree, per-gate rc) is written to target/release-gate/<rev>.txt.
# RELEASE_GATE_SKIP_CLOUD=1 is for dry runs only: skipped gates count as RED.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
ROOT=$PWD
GATES=(light-gates check-proof-wiring run-qemu verify-verus kani-safety)

# verdict <receipt>: 0 iff every gate in GATES has exactly one "gate rc=0" line.
verdict() {
  local f=$1 g bad=0 n
  for g in "${GATES[@]}"; do
    n=$(grep -c "^$g rc=" "$f")
    if [[ $n != 1 ]] || ! grep -qx "$g rc=0" "$f"; then
      echo "release-gate: RED $g ($(grep "^$g rc=" "$f" | tr '\n' ' ' || true)${n/#0/missing})"
      bad=1
    fi
  done
  return $bad
}

if [[ ${1:-} == --selftest ]]; then
  t=$(mktemp); good=$(printf '%s rc=0\n' "${GATES[@]}")
  echo "$good" >"$t"; verdict "$t" >/dev/null || { echo "selftest: green receipt rejected"; exit 1; }
  for g in "${GATES[@]}"; do
    for m in "s/^$g rc=0\$/$g rc=1/" "/^$g rc=/d" "s/^$g rc=0\$/$g rc=0\n$g rc=1/" "s/^$g rc=0\$/$g rc=skipped/"; do
      echo "$good" | sed "$m" >"$t"
      if verdict "$t" >/dev/null; then echo "selftest: mutant survived: $g $m"; exit 1; fi
    done
    echo "release-gate: mutants KILLED for $g (red, missing, duplicate, skipped)"
  done
  rm -f "$t"; echo "release-gate: selftest PASS"; exit 0
fi

REV=$(git rev-parse --verify "${1:-HEAD}^{commit}") || exit 2
SHORT=${REV:0:12}
mkdir -p target/release-gate
R="$ROOT/target/release-gate/$SHORT.txt"
# Outside target/: tree walkers skip any path containing /target.
D=$(mktemp -d "${TMPDIR:-/tmp}/rk-release-gate.XXXXXXXX")
git archive "$REV" | tar -x -C "$D" || exit 2
{ echo "rev $REV"; echo "tree $(git rev-parse "$REV^{tree}")"; echo "date $(date -u +%FT%TZ)"; } >"$R"
echo "release-gate: $REV in clean archive $D"

gate() { # name, dir, cmd...
  local name=$1 dir=$2; shift 2
  local log="$ROOT/target/release-gate/$SHORT.$name.log" rc
  echo "release-gate: running $name"
  (cd "$dir" && "$@") >"$log" 2>&1; rc=$?
  echo "$name rc=$rc" >>"$R"
  [[ $rc == 0 ]] || { tail -n 15 "$log"; echo "release-gate: $name rc=$rc (log $log)"; }
}

gate light-gates "$D" ./scripts/light-gates.sh
gate check-proof-wiring "$D" python3 scripts/check-proof-wiring.py
gate run-qemu "$D" ./scripts/run-qemu.sh
if [[ ${RELEASE_GATE_SKIP_CLOUD:-0} == 1 ]]; then
  echo "verify-verus rc=skipped" >>"$R"; echo "kani-safety rc=skipped" >>"$R"
else
  gate verify-verus "$ROOT" env RK_NO_LAUNCH=1 scripts/cloud-qemu.sh --mem64 --rev "$REV" scripts/verify-verus.sh
  gate kani-safety "$ROOT" env RK_NO_LAUNCH=1 RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 --rev "$REV" scripts/kani-safety-harnesses.sh
fi

if verdict "$R"; then
  echo "verdict GREEN" >>"$R"; echo "release-gate: GREEN $REV (receipt $R)"; exit 0
fi
echo "verdict RED" >>"$R"; echo "release-gate: RED $REV (receipt $R)"; exit 1
